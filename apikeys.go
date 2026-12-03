package authent

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tohshi/authent/internal/apikey"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/rebac"
)

// APIKeyPolicy enables API keys: long-lived secrets with which programs
// act as a user or an organization. Keys have the form
// "<prefix>_<id>_<secret>" with a checksum, so that secret scanners can
// recognize them and mistyped keys fail before a store lookup; authent
// keeps only the SHA-256 hash of the secret.
type APIKeyPolicy struct {
	// Prefix starts every key: 2 to 16 lowercase letters and digits,
	// starting with a letter. The default is "authent".
	Prefix string
	// MaxLifetime is the longest a key may last. The default is one
	// year.
	MaxLifetime time.Duration
}

const defaultAPIKeyLifetime = 365 * 24 * time.Hour

func checkAPIKeys(p *APIKeyPolicy) (*APIKeyPolicy, error) {
	out := *p
	if out.Prefix == "" {
		out.Prefix = "authent"
	}
	if !apikey.ValidPrefix(out.Prefix) {
		return nil, fmt.Errorf("authent: invalid API key prefix %q", out.Prefix)
	}
	if out.MaxLifetime < 0 {
		return nil, errors.New("authent: negative APIKeyPolicy.MaxLifetime")
	}
	if out.MaxLifetime == 0 {
		out.MaxLifetime = defaultAPIKeyLifetime
	}
	return &out, nil
}

// APIKey describes an API key. The key itself is shown only once, when
// it is created.
type APIKey struct {
	ID string
	// Owner is the user ("user:<id>") or organization
	// ("organization:<id>") that the key acts as.
	Owner rebac.Object
	// Name describes the key for its owner.
	Name string
	// Scopes are the scopes the key was created with. authent stores them
	// for the application, which decides what they allow.
	Scopes    []string
	CreatedAt time.Time
	ExpiresAt time.Time
	// RevokedAt is zero unless the key was revoked.
	RevokedAt time.Time
}

// HasScope reports whether the key has scope.
func (k *APIKey) HasScope(scope string) bool { return slices.Contains(k.Scopes, scope) }

// NewAPIKey is a request for a key.
type NewAPIKey struct {
	// Owner is "user:<id>" of a user, or "organization:<id>" of an
	// organization with Config.Organizations.
	Owner rebac.Object
	// Name is at most 200 bytes of UTF-8 without control characters.
	Name string
	// Scopes are at most 50 scope tokens as in RFC 6749 §3.3.
	Scopes []string
	// ExpiresAt is when the key stops working: after now, and at most
	// APIKeyPolicy.MaxLifetime from now.
	ExpiresAt time.Time
}

type storedAPIKey struct {
	Name   string   `json:"name,omitempty"`
	Scopes []string `json:"scopes,omitempty"`
}

// APIKeys manages the API keys of a tenant. Its methods are for trusted
// application code: check that the signed-in user may manage the owner's
// keys first. Every method fails with CodeMethodDisabled without
// Config.APIKeys.
type APIKeys struct {
	t *Tenant
}

// APIKeys returns the API key management of the tenant.
func (t *Tenant) APIKeys() *APIKeys { return &APIKeys{t} }

func (k *APIKeys) policy() (*APIKeyPolicy, error) {
	if k.t.a.apiKeys == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	return k.t.a.apiKeys, nil
}

func (k *APIKeys) describe(c core.APIKey) (*APIKey, error) {
	var st storedAPIKey
	if err := json.Unmarshal(c.Data, &st); err != nil {
		return nil, fmt.Errorf("authent: reading API key %q: %w", c.ID, err)
	}
	return &APIKey{
		ID: c.ID, Owner: rebac.Obj(c.OwnerType, c.OwnerID), Name: st.Name, Scopes: st.Scopes,
		CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt, RevokedAt: c.RevokedAt,
	}, nil
}

// ownerNotFound is the rejection of an owner that does not exist.
func ownerNotFound(owner rebac.Object) error {
	if owner.Type == OrganizationType {
		return reject(ErrNotFound, CodeOrganizationNotFound)
	}
	return reject(ErrNotFound, CodeUserNotFound)
}

// Create creates a key and returns it with the key itself, which the
// owner must store: authent keeps only a hash. An owner that does not
// exist fails with CodeUserNotFound or CodeOrganizationNotFound, and
// invalid fields with CodeInvalidRequest.
func (k *APIKeys) Create(ctx context.Context, in NewAPIKey) (*APIKey, string, error) {
	ctx = adminOperation(ctx, "admin")
	o := k.t.observe(OpCreateAPIKey)
	key, secret, err := k.create(ctx, in)
	return key, secret, o.done(ctx, "", err)
}

func (k *APIKeys) create(ctx context.Context, in NewAPIKey) (*APIKey, string, error) {
	p, err := k.policy()
	if err != nil {
		return nil, "", err
	}
	invalid := reject(ErrInvalidInput, CodeInvalidRequest)
	switch in.Owner.Type {
	case core.UserType:
	case OrganizationType:
		if k.t.policy.orgs == nil {
			return nil, "", invalid
		}
	default:
		return nil, "", invalid
	}
	if in.Owner.ID == "" {
		return nil, "", ownerNotFound(in.Owner)
	}
	if len(in.Name) > 200 || !utf8.ValidString(in.Name) || strings.ContainsFunc(in.Name, isControl) || len(in.Scopes) > 50 {
		return nil, "", invalid
	}
	for _, s := range in.Scopes {
		if s == "" || len(s) > 128 || strings.ContainsAny(s, "\"\\") || !printableASCII(s) {
			return nil, "", invalid
		}
	}
	now := k.t.a.now()
	if !in.ExpiresAt.After(now) || in.ExpiresAt.Sub(now) > p.MaxLifetime {
		return nil, "", invalid
	}
	scopes := slices.Compact(slices.Sorted(slices.Values(in.Scopes)))
	raw, err := json.Marshal(storedAPIKey{Name: in.Name, Scopes: scopes})
	if err != nil {
		return nil, "", err
	}
	secret, id, hash, err := apikey.Generate(p.Prefix)
	if err != nil {
		return nil, "", err
	}
	c := core.APIKey{
		ID: id, OwnerType: in.Owner.Type, OwnerID: in.Owner.ID, SecretHash: hex.EncodeToString(hash[:]),
		Data: raw, CreatedAt: now, ExpiresAt: in.ExpiresAt,
	}
	switch err := k.t.a.core.CreateAPIKey(ctx, k.t.id, c); {
	case errors.Is(err, core.ErrNotFound):
		return nil, "", ownerNotFound(in.Owner)
	case err != nil:
		return nil, "", fmt.Errorf("authent: creating API key: %w", err)
	}
	key, err := k.describe(c)
	return key, secret, err
}

// Get returns key id. An unknown key fails with CodeAPIKeyNotFound.
func (k *APIKeys) Get(ctx context.Context, id string) (*APIKey, error) {
	if _, err := k.policy(); err != nil {
		return nil, err
	}
	c, err := k.t.a.core.APIKey(ctx, k.t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeAPIKeyNotFound)
	case err != nil:
		return nil, fmt.Errorf("authent: loading API key: %w", err)
	}
	return k.describe(c)
}

// List returns the keys of owner, revoked and expired ones included,
// oldest first.
func (k *APIKeys) List(ctx context.Context, owner rebac.Object) ([]APIKey, error) {
	if _, err := k.policy(); err != nil {
		return nil, err
	}
	list, err := k.t.a.core.APIKeys(ctx, k.t.id, owner.Type, owner.ID)
	if err != nil {
		return nil, fmt.Errorf("authent: listing API keys: %w", err)
	}
	out := make([]APIKey, 0, len(list))
	for _, c := range list {
		key, err := k.describe(c)
		if err != nil {
			return nil, err
		}
		out = append(out, *key)
	}
	return out, nil
}

// Revoke revokes key id at once. Revoking a revoked key has no effect;
// an unknown key fails with CodeAPIKeyNotFound.
func (k *APIKeys) Revoke(ctx context.Context, id string) error {
	ctx = adminOperation(ctx, "admin")
	o := k.t.observe(OpRevokeAPIKey)
	err := k.revoke(ctx, id)
	return o.done(ctx, "", err)
}

func (k *APIKeys) revoke(ctx context.Context, id string) error {
	if _, err := k.policy(); err != nil {
		return err
	}
	switch err := k.t.a.core.RevokeAPIKey(ctx, k.t.id, id, k.t.a.now()); {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeAPIKeyNotFound)
	case err != nil:
		return fmt.Errorf("authent: revoking API key: %w", err)
	}
	return nil
}

// AuthenticateAPIKey returns the key that secret is. A key that is
// malformed, unknown, revoked or expired, or whose owner no longer
// exists or is a disabled user, fails with CodeInvalidAPIKey. Event
// codes tell these cases apart.
func (t *Tenant) AuthenticateAPIKey(ctx context.Context, secret string) (*APIKey, error) {
	o := t.observe(OpAuthenticateAPIKey)
	key, code, err := t.authenticateAPIKey(ctx, secret)
	o.code = code
	subject := ""
	if key != nil {
		subject = key.Owner.String()
	}
	return key, o.done(ctx, subject, err)
}

func (t *Tenant) authenticateAPIKey(ctx context.Context, secret string) (*APIKey, Code, error) {
	if err := t.usable(); err != nil {
		return nil, "", err
	}
	k := t.APIKeys()
	p, err := k.policy()
	if err != nil {
		return nil, "", err
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidAPIKey)
	id, hash, ok := apikey.Parse(p.Prefix, secret)
	if !ok {
		return nil, "", invalid
	}
	c, err := t.a.core.APIKey(ctx, t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil, CodeAPIKeyNotFound, invalid
	case err != nil:
		return nil, "", fmt.Errorf("authent: loading API key: %w", err)
	}
	want, err := hex.DecodeString(c.SecretHash)
	if err != nil || c.ID != id || subtle.ConstantTimeCompare(want, hash[:]) != 1 {
		return nil, "", invalid
	}
	switch now := t.a.now(); {
	case !c.RevokedAt.IsZero():
		return nil, CodeAPIKeyRevoked, invalid
	case !now.Before(c.ExpiresAt):
		return nil, CodeAPIKeyExpired, invalid
	}
	if err := t.checkAPIKeyOwner(ctx, c.OwnerType, c.OwnerID); err != nil {
		if CodeOf(err) != "" {
			return nil, CodeAccountDisabled, invalid
		}
		return nil, "", err
	}
	key, err := k.describe(c)
	return key, "", err
}

// checkAPIKeyOwner fails with CodeInvalidAPIKey if the owner no longer
// exists, or is a disabled user.
func (t *Tenant) checkAPIKeyOwner(ctx context.Context, ownerType, ownerID string) error {
	invalid := reject(ErrUnauthenticated, CodeInvalidAPIKey)
	switch ownerType {
	case core.UserType:
		u, err := t.a.core.Identity(ctx, t.id, ownerID)
		switch {
		case errors.Is(err, core.ErrNotFound):
			return invalid
		case err != nil:
			return fmt.Errorf("authent: loading key owner: %w", err)
		case u.Disabled || u.ID != ownerID:
			return invalid
		}
	case OrganizationType:
		if t.policy.orgs == nil {
			return invalid
		}
		switch _, err := t.a.core.Organization(ctx, t.id, ownerID); {
		case errors.Is(err, core.ErrNotFound):
			return invalid
		case err != nil:
			return fmt.Errorf("authent: loading key owner: %w", err)
		}
	default:
		return invalid
	}
	return nil
}

// CheckAPIKey reports whether the owner of key, just returned by
// AuthenticateAPIKey, has permission on object, with the owner as the
// subject: "user:<id>", or "organization:<id>", which the schema must
// allow where organizations get access. A key of a user has no access
// through organizations whose OrganizationSettings require their
// provider or two factors, since a key is neither. Scopes are not
// checked; use APIKey.HasScope. A key whose owner no longer exists, or is
// a disabled user, fails with CodeInvalidAPIKey; a denial returns false,
// nil.
func (t *Tenant) CheckAPIKey(ctx context.Context, key *APIKey, permission string, object rebac.Object, opts ...rebac.QueryOption) (bool, error) {
	o := t.observe(OpCheckPermission)
	allowed, err := t.checkAPIKey(ctx, key, permission, object, opts)
	switch {
	case err != nil:
		return false, o.done(ctx, "", err)
	case !allowed:
		_ = o.done(ctx, "", reject(ErrForbidden, CodeForbidden))
		return false, nil
	default:
		return true, o.done(ctx, key.Owner.String(), nil)
	}
}

func (t *Tenant) checkAPIKey(ctx context.Context, key *APIKey, permission string, object rebac.Object, opts []rebac.QueryOption) (bool, error) {
	if err := t.usable(); err != nil {
		return false, err
	}
	if key == nil || !t.a.now().Before(key.ExpiresAt) || !key.RevokedAt.IsZero() {
		return false, reject(ErrUnauthenticated, CodeInvalidAPIKey)
	}
	e := t.relationships.engine
	if e == nil {
		return false, reject(ErrForbidden, CodeForbidden)
	}
	if err := t.checkAPIKeyOwner(ctx, key.Owner.Type, key.Owner.ID); err != nil {
		return false, err
	}
	if key.Owner.Type == core.UserType && t.policy.orgs != nil {
		// A key passed no provider and no second factor.
		return t.checkWithPolicies(ctx, &Session{ACR: acrSingle}, key.Owner.ID, permission, object, opts)
	}
	return e.Check(ctx, object, permission, rebac.Sub(key.Owner.Type, key.Owner.ID), opts...)
}
