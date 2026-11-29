package authent

import (
	"context"
	"errors"
	"fmt"
	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/session"
)

// StepUp authenticates the owner of token again with a password and rotates
// the session token. The previous token is invalid after success. A
// credential for another account is rejected without changing the session.
func (t *Tenant) StepUp(ctx context.Context, token string, c Credential) (*Result, error) {
	o := t.observe(OpStepUp)
	res, subject, code, err := t.stepUp(ctx, token, c)
	o.code = code
	return res, o.done(ctx, subject, err)
}

func (t *Tenant) stepUp(ctx context.Context, token string, c Credential) (*Result, string, Code, error) {
	s, err := t.session(ctx, token, t.observe(OpSession))
	if err != nil {
		return nil, "", "", err
	}
	var subject string
	var code Code
	switch c := c.(type) {
	case Password:
		subject, code, err = t.authenticatePassword(ctx, c)
	default:
		return nil, "", "", reject(ErrInvalidInput, CodeInvalidRequest)
	}
	if err != nil {
		return nil, "", code, err
	}
	if subject != s.Subject {
		return nil, "", "", reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	newToken, updated, err := t.sessions.StepUp(ctx, token, authn.Principal{Subject: subject, Method: authn.MethodPassword, AuthTime: t.a.now()})
	switch {
	case errors.Is(err, session.ErrInvalidSession):
		return nil, "", "", reject(ErrUnauthenticated, CodeInvalidSession)
	case err != nil:
		return nil, "", "", fmt.Errorf("authent: stepping up session: %w", err)
	}
	return &Result{Next: StepDone, Session: &IssuedSession{Token: newToken, ExpiresAt: updated.CreatedAt().Add(t.absolute)}}, subject, "", nil
}
