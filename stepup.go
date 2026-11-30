package authent

import (
	"context"
	"errors"
	"fmt"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/session"
	"github.com/tohshi/authent/internal/totp"
)

// StepUp authenticates the owner of token again with a password and rotates
// the session token. The previous token is invalid after success. A
// credential for another account is rejected without changing the session.
func (t *Tenant) StepUp(ctx context.Context, token string, c Credential) (*Result, error) {
	o := t.observe(OpStepUp)
	res, subject, code, err := t.stepUp(ctx, token, c)
	o.code = code
	return res, o.result(ctx, res, subject, err)
}

func (t *Tenant) stepUp(ctx context.Context, token string, c Credential) (*Result, string, Code, error) {
	if err := t.usable(); err != nil {
		return nil, "", "", err
	}
	if assertion, ok := c.(PasskeyAssertion); ok && t.rp != nil {
		res, subject, err := t.finishPasskey(ctx, assertion, "", token)
		return res, subject, "", err
	}
	s, err := t.session(ctx, token, t.observe(OpSession))
	if err != nil {
		return nil, "", "", err
	}
	var subject string
	var code Code
	var principal authn.Principal
	switch c := c.(type) {
	case Password:
		subject, code, err = t.authenticatePassword(ctx, c)
		principal = authn.Principal{Subject: subject, Method: authn.MethodPassword, AuthTime: t.a.now()}
	case TOTPCode:
		if t.a.totp == nil {
			return nil, "", "", reject(ErrInvalidInput, CodeMethodDisabled)
		}
		a, e := totp.NewAuthenticator(totpAdapter{t}, totp.WithClock(t.a.now))
		if e != nil {
			return nil, "", "", e
		}
		principal, err = a.Authenticate(ctx, s.Subject, string(c))
		subject = principal.Subject
		if errors.Is(err, totp.ErrInvalidCode) || errors.Is(err, totp.ErrNotEnrolled) {
			return nil, "", "", reject(ErrUnauthenticated, CodeInvalidSecondFactor)
		}
	case RecoveryCode:
		if t.a.totp == nil {
			return nil, "", "", reject(ErrInvalidInput, CodeMethodDisabled)
		}
		a, e := totp.NewRecoveryAuthenticator(totpAdapter{t})
		if e != nil {
			return nil, "", "", e
		}
		principal, err = a.Authenticate(ctx, s.Subject, string(c))
		subject = principal.Subject
		if errors.Is(err, totp.ErrInvalidRecoveryCode) {
			return nil, "", "", reject(ErrUnauthenticated, CodeInvalidSecondFactor)
		}
	default:
		return nil, "", "", reject(ErrInvalidInput, CodeInvalidRequest)
	}
	if err != nil {
		return nil, "", code, err
	}
	if subject != s.Subject {
		return nil, "", "", reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	newToken, updated, err := t.sessions.StepUp(ctx, token, principal)
	switch {
	case errors.Is(err, session.ErrInvalidSession):
		return nil, "", "", reject(ErrUnauthenticated, CodeInvalidSession)
	case err != nil:
		return nil, "", "", fmt.Errorf("authent: stepping up session: %w", err)
	}
	return &Result{Next: StepDone, Session: &IssuedSession{Token: newToken, ExpiresAt: updated.CreatedAt().Add(t.absolute)}}, subject, "", nil
}
