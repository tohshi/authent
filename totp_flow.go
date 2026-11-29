package authent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/store"
)

const pendingTTL = 5 * time.Minute

func pendingHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
func (t *Tenant) newPending(ctx context.Context, kind, subject string, data []byte) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	err := t.a.pending.PutPending(ctx, t.id, pendingHash(token), store.Pending{Kind: kind, Subject: subject, Data: data, ExpiresAt: t.a.now().Add(pendingTTL)})
	if err != nil {
		return "", fmt.Errorf("authent: storing pending flow: %w", err)
	}
	return token, nil
}
func (t *Tenant) takePending(ctx context.Context, token, kind string) (store.Pending, error) {
	if len(token) != 43 {
		return store.Pending{}, reject(ErrUnauthenticated, CodeInvalidPending)
	}
	p, err := t.a.pending.TakePending(ctx, t.id, pendingHash(token))
	if errors.Is(err, store.ErrNotFound) {
		return store.Pending{}, reject(ErrUnauthenticated, CodeInvalidPending)
	}
	if err != nil {
		return store.Pending{}, fmt.Errorf("authent: consuming pending flow: %w", err)
	}
	if p.Kind != kind || !p.ExpiresAt.After(t.a.now()) {
		return store.Pending{}, reject(ErrUnauthenticated, CodeInvalidPending)
	}
	return p, nil
}

// TOTPEnrollment is the secret shown once to an authenticator app.
type TOTPEnrollment struct {
	Pending string `json:"pending"`
	URI     string `json:"uri"`
	Secret  string `json:"secret"`
}

// BeginTOTP starts enrollment for a signed-in user. ConfirmTOTP must be
// called with a fresh code before the key becomes active. The session must
// have authenticated within the last 10 minutes, with a passkey if the
// user has one; otherwise it fails with CodeReauthenticationRequired.
func (t *Tenant) BeginTOTP(ctx context.Context, sessionToken string) (*TOTPEnrollment, error) {
	if t.a.totp == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	s, err := t.recentSession(ctx, sessionToken)
	if err != nil {
		return nil, err
	}
	if _, err = t.a.core.TOTP(ctx, t.id, s.Subject); err == nil {
		return nil, reject(ErrConflict, CodeFactorAlreadyEnrolled)
	} else if !errors.Is(err, core.ErrNotFound) {
		return nil, err
	}
	id, err := t.a.core.Identity(ctx, t.id, s.Subject)
	if err != nil {
		return nil, err
	}
	key, err := totp.GenerateKey()
	if err != nil {
		return nil, err
	}
	uri, err := key.URI(t.a.totp.Issuer, id.Email)
	if err != nil {
		return nil, err
	}
	data, err := totp.EncodeKey(key)
	if err != nil {
		return nil, err
	}
	pending, err := t.newPending(ctx, "enroll_totp", s.Subject, data)
	if err != nil {
		return nil, err
	}
	return &TOTPEnrollment{Pending: pending, URI: uri, Secret: key.EncodedSecret()}, nil
}

// ConfirmTOTP activates a key and returns ten recovery codes, which must
// be shown once and stored by the user.
func (t *Tenant) ConfirmTOTP(ctx context.Context, pending, code string) ([]string, error) {
	if t.a.totp == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	p, err := t.takePending(ctx, pending, "enroll_totp")
	if err != nil {
		return nil, err
	}
	key, err := totp.DecodeKey(p.Data)
	if err != nil {
		return nil, fmt.Errorf("authent: pending TOTP key: %w", err)
	}
	counter, err := key.Verify(code, t.a.now(), totp.DefaultSkew)
	if errors.Is(err, totp.ErrInvalidCode) {
		return nil, reject(ErrUnauthenticated, CodeInvalidSecondFactor)
	}
	if err != nil {
		return nil, err
	}
	id, err := t.a.core.Identity(ctx, t.id, p.Subject)
	if err != nil {
		return nil, err
	}
	if id.Disabled {
		return nil, reject(ErrUnauthenticated, CodeInvalidSession)
	}
	codes, hashes, err := totp.GenerateRecoveryCodes(10)
	if err != nil {
		return nil, err
	}
	if err = t.a.core.EnrollTOTP(ctx, t.id, p.Subject, key, counter, hashes); err != nil {
		if errors.Is(err, core.ErrExists) {
			return nil, reject(ErrConflict, CodeFactorAlreadyEnrolled)
		}
		return nil, err
	}
	if err = t.sessions.RevokeAll(ctx, p.Subject); err != nil {
		return nil, fmt.Errorf("authent: revoking sessions after TOTP enrollment: %w", err)
	}
	return codes, nil
}

type totpAdapter struct{ t *Tenant }

func (a totpAdapter) LookupCredential(ctx context.Context, subject string) (totp.Credential, error) {
	c, err := a.t.a.core.TOTP(ctx, a.t.id, subject)
	if errors.Is(err, core.ErrNotFound) {
		return totp.Credential{}, totp.ErrNotEnrolled
	}
	return c, err
}
func (a totpAdapter) AdvanceCounter(ctx context.Context, subject string, counter uint64) error {
	return a.t.a.core.AdvanceTOTP(ctx, a.t.id, subject, counter)
}
func (a totpAdapter) ConsumeRecoveryCode(ctx context.Context, subject string, h totp.RecoveryCodeHash) error {
	return a.t.a.core.ConsumeRecovery(ctx, a.t.id, subject, h)
}

// Continue completes a password sign-in with a TOTP or recovery code.
func (t *Tenant) Continue(ctx context.Context, pending string, c Credential) (*Result, error) {
	if assertion, ok := c.(PasskeyAssertion); ok && t.rp != nil {
		res, _, err := t.finishPasskey(ctx, assertion, pending, "")
		return res, err
	}
	if t.a.totp == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	p, err := t.takePending(ctx, pending, "mfa")
	if err != nil {
		return nil, err
	}
	id, err := t.a.core.Identity(ctx, t.id, p.Subject)
	if errors.Is(err, core.ErrNotFound) {
		return nil, reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	if err != nil {
		return nil, err
	}
	if id.Disabled {
		return nil, reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	adapter := totpAdapter{t}
	var principal authn.Principal
	switch c := c.(type) {
	case TOTPCode:
		a, err := totp.NewAuthenticator(adapter, totp.WithClock(t.a.now))
		if err != nil {
			return nil, err
		}
		principal, err = a.Authenticate(ctx, p.Subject, string(c))
		if errors.Is(err, totp.ErrInvalidCode) || errors.Is(err, totp.ErrNotEnrolled) {
			return nil, reject(ErrUnauthenticated, CodeInvalidSecondFactor)
		}
		if err != nil {
			return nil, err
		}
	case RecoveryCode:
		a, err := totp.NewRecoveryAuthenticator(adapter)
		if err != nil {
			return nil, err
		}
		principal, err = a.Authenticate(ctx, p.Subject, string(c))
		if errors.Is(err, totp.ErrInvalidRecoveryCode) {
			return nil, reject(ErrUnauthenticated, CodeInvalidSecondFactor)
		}
		if err != nil {
			return nil, err
		}
	default:
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	now := t.a.now()
	token, s, err := t.sessions.CreateFactors(ctx, authn.Principal{Subject: p.Subject, Method: authn.MethodPassword, AuthTime: now}, principal)
	if err != nil {
		return nil, fmt.Errorf("authent: creating MFA session: %w", err)
	}
	return &Result{Next: StepDone, Session: &IssuedSession{Token: token, ExpiresAt: s.CreatedAt().Add(t.absolute)}}, nil
}
