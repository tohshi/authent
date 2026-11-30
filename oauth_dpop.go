package authent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/tohshi/authent/internal/dpop"
	"github.com/tohshi/authent/internal/jwt"
	"github.com/tohshi/authent/store"
)

// CodeInvalidDPoPProof is a DPoP proof that is malformed, replayed, or
// for another request or key, or a missing proof that the client or
// token needs (RFC 9449 section 5).
const CodeInvalidDPoPProof Code = "invalid_dpop_proof"

// dpopAlgorithms are the algorithms of DPoP proofs that authent accepts.
var dpopAlgorithms = []jwt.Algorithm{jwt.ES256, jwt.RS256, jwt.PS256, jwt.EdDSA}

// verifyDPoP checks the proof in proofs for a request with method to
// url, with the hash of accessToken and signed by the key jkt if they
// are set, and returns the thumbprint of its key.
func (t *Tenant) verifyDPoP(ctx context.Context, proofs []string, method, url, accessToken, jkt string) (string, error) {
	if t.a.pending == nil {
		return "", errors.New("authent: DPoP needs a PendingStore")
	}
	v, err := dpop.NewVerifier(dpop.WithAlgorithms(dpopAlgorithms...), dpop.WithReplayCache(dpopReplay{t}), dpop.WithClock(t.a.now))
	if err != nil {
		return "", err
	}
	p, err := v.Verify(ctx, dpop.Request{Method: method, URL: url, Proofs: proofs, AccessToken: accessToken, JKT: jkt})
	if errors.Is(err, ErrUnauthenticated) {
		return "", &Error{Code: CodeInvalidDPoPProof, Kind: ErrInvalidInput, Err: err}
	}
	if err != nil {
		return "", err
	}
	return p.JKT, nil
}

// dpopReplay records the proofs that the tenant has seen.
type dpopReplay struct{ t *Tenant }

func (r dpopReplay) Add(ctx context.Context, id string, ttl time.Duration) (bool, error) {
	t := r.t
	key := pendingHash("op-dpop\x00" + id)
	err := t.a.pending.PutPending(ctx, t.id, key, store.Pending{Kind: "op-dpop", ExpiresAt: t.a.now().Add(max(ttl, time.Second))})
	if errors.Is(err, store.ErrConflict) {
		return false, nil
	}
	return err == nil, err
}

// tokenJKT returns the thumbprint of the DPoP key that an access token
// is bound to, if any.
func tokenJKT(c *jwt.Claims) string {
	cnf, _ := c.Extra["cnf"].(map[string]any)
	jkt, _ := cnf["jkt"].(string)
	return jkt
}

// validJKT reports whether s can be a JWK SHA-256 thumbprint.
func validJKT(s string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == sha256.Size
}
