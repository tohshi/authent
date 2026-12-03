package authent

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/jwt"
)

const (
	oauthTokenTTL      = 5 * time.Minute
	oauthCodeTTL       = 5 * time.Minute
	clientAssertionTTL = 5 * time.Minute
)

func (t *Tenant) logoutHintLeeway() time.Duration {
	return min(t.absolute, time.Duration(1<<63-1)-time.Minute) + time.Minute
}

func (t *Tenant) retiredKeyDeadline(retired time.Time) time.Time {
	return retired.Add(t.logoutHintLeeway()).Add(maxOAuthTokenTTL)
}

// OAuthKeys manages the tenant's OpenID signing keys.
type OAuthKeys struct{ t *Tenant }

// Keys returns the signing key manager for t.
func (t *Tenant) Keys() *OAuthKeys { return &OAuthKeys{t} }

// SigningKey describes a public OpenID signing key.
type SigningKey struct {
	ID, Algorithm, State string
	RetiredAt            time.Time
}

type storedSigningKey struct {
	SigningKey
	Public    json.RawMessage
	Private   []byte
	KeepUntil time.Time `json:",omitzero"`
}

func (k *OAuthKeys) read(ctx context.Context) ([]storedSigningKey, core.OAuthRecord, error) {
	var keys []storedSigningKey
	r, err := k.t.a.core.OAuth(ctx, k.t.id, "keys", "ring")
	if errors.Is(err, core.ErrNotFound) {
		return keys, core.OAuthRecord{Kind: "keys", Key: "ring"}, nil
	}
	if err == nil {
		err = json.Unmarshal(r.Data, &keys)
	}
	return keys, r, err
}

func oauthWrite(ctx context.Context, t *Tenant, r core.OAuthRecord, data any) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	r.Data = b
	return t.a.core.WriteOAuth(ctx, t.id, r)
}

func keyChange(err error) error {
	if errors.Is(err, core.ErrOAuthChanged) {
		return reject(ErrConflict, CodeOAuthChanged)
	}
	return err
}

// Stage generates the next key and publishes its public key in JWKS.
// algorithm is RS256 (the default) or ES256. Each algorithm has its own
// staged and active key: a client gets ID tokens signed with its
// IDTokenSigningAlg, RS256 by default, so a tenant whose clients do not
// all register ES256 needs an active RS256 key.
func (k *OAuthKeys) Stage(ctx context.Context, algorithm string) (SigningKey, error) {
	ctx = adminOperation(ctx, "admin")
	t := k.t
	if t.a.secrets == nil || t.settings.Issuer == "" {
		return SigningKey{}, errors.New("authent: OpenID keys require an issuer and Config.Secrets")
	}
	keys, r, err := k.read(ctx)
	if err != nil {
		return SigningKey{}, err
	}
	if algorithm == "" {
		algorithm = "RS256"
	}
	if slices.ContainsFunc(keys, func(s storedSigningKey) bool { return s.State == "next" && s.Algorithm == algorithm }) || len(keys) >= 32 {
		return SigningKey{}, reject(ErrConflict, CodeOAuthChanged)
	}
	var key crypto.Signer
	switch algorithm {
	case "RS256":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ES256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		return SigningKey{}, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	if err != nil {
		return SigningKey{}, err
	}
	id, err := randomToken()
	if err != nil {
		return SigningKey{}, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return SigningKey{}, err
	}
	private, err = t.a.secrets.Seal(private, secretAAD("op-signing-key", t.id, id, algorithm))
	if err != nil {
		return SigningKey{}, err
	}
	public, err := json.Marshal(jwt.JWK{Key: key.Public(), KeyID: id, Algorithm: jwt.Algorithm(algorithm), Use: "sig"})
	if err != nil {
		return SigningKey{}, err
	}
	info := SigningKey{ID: id, Algorithm: algorithm, State: "next"}
	return info, keyChange(oauthWrite(adminWrite(ctx, AdminStageSigningKey, id), t, r, append(keys, storedSigningKey{SigningKey: info, Public: public, Private: private})))
}

// Activate promotes the staged key and retires the previously active key
// of the same algorithm.
func (k *OAuthKeys) Activate(ctx context.Context, id string) error {
	ctx = adminOperation(ctx, "admin")
	keys, r, err := k.read(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(keys, func(s storedSigningKey) bool { return s.ID == id && s.State == "next" })
	if i < 0 {
		return reject(ErrNotFound, CodeOAuthKeyNotFound)
	}
	op := core.AdminOperationFrom(adminWrite(ctx, AdminActivateSigningKey, id))
	for j := range keys {
		if keys[j].State == "active" && keys[j].Algorithm == keys[i].Algorithm {
			op.RelatedID = keys[j].ID
			keys[j].State = "retired"
			keys[j].RetiredAt = k.t.a.now()
			keys[j].Private = nil
			keys[j].KeepUntil = k.t.retiredKeyDeadline(keys[j].RetiredAt)
		}
	}
	keys[i].State = "active"
	return keyChange(oauthWrite(core.WithAdminOperation(ctx, op), k.t, r, keys))
}

// Remove removes a staged key or a retired key whose tokens have expired.
func (k *OAuthKeys) Remove(ctx context.Context, id string) error {
	ctx = adminOperation(ctx, "admin")
	keys, r, err := k.read(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(keys, func(s storedSigningKey) bool { return s.ID == id })
	if i < 0 {
		return reject(ErrNotFound, CodeOAuthKeyNotFound)
	}
	key := keys[i]
	if key.State == "active" || key.State == "retired" && (k.t.a.now().Before(key.KeepUntil) || k.t.a.now().Before(k.t.retiredKeyDeadline(key.RetiredAt))) {
		return reject(ErrConflict, CodeOAuthChanged)
	}
	return keyChange(oauthWrite(adminWrite(ctx, AdminRemoveSigningKey, id), k.t, r, slices.Delete(keys, i, i+1)))
}

// List returns signing keys without their private material.
func (k *OAuthKeys) List(ctx context.Context) ([]SigningKey, error) {
	keys, _, err := k.read(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]SigningKey, 0, len(keys))
	for _, key := range keys {
		out = append(out, key.SigningKey)
	}
	return out, nil
}

// oauthSigner returns the active key for algorithm. Unless exact, it
// falls back to another active key, RS256 first.
func (t *Tenant) oauthSigner(ctx context.Context, algorithm string, exact bool) (storedSigningKey, any, error) {
	keys, _, err := t.Keys().read(ctx)
	if err != nil {
		return storedSigningKey{}, nil, err
	}
	order := []string{algorithm}
	if !exact {
		order = append(order, "RS256", "ES256")
	}
	for _, alg := range order {
		i := slices.IndexFunc(keys, func(k storedSigningKey) bool { return k.State == "active" && k.Algorithm == alg })
		if i >= 0 {
			k := keys[i]
			if t.a.secrets == nil {
				return k, nil, errors.New("authent: OpenID signing requires Config.Secrets")
			}
			b, err := t.a.secrets.Open(k.Private, secretAAD("op-signing-key", t.id, k.ID, k.Algorithm))
			if err != nil {
				return k, nil, err
			}
			p, err := x509.ParsePKCS8PrivateKey(b)
			return k, p, err
		}
	}
	return storedSigningKey{}, nil, fmt.Errorf("authent: no active %s OpenID signing key", algorithm)
}

// JWKS returns the public JSON Web Key Set of the tenant.
func (t *Tenant) JWKS(ctx context.Context) (map[string][]json.RawMessage, error) {
	if err := t.openID(); err != nil {
		return nil, err
	}
	keys, _, err := t.Keys().read(ctx)
	if err != nil {
		return nil, err
	}
	public := make([]json.RawMessage, 0, len(keys))
	for _, k := range keys {
		public = append(public, k.Public)
	}
	return map[string][]json.RawMessage{"keys": public}, nil
}
