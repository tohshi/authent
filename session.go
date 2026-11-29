package authent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/session"
)

// Session is a signed-in user's session.
type Session struct {
	// ID identifies the session without revealing its token. It changes
	// when the token does.
	ID      string
	Tenant  string
	Subject string
	// AuthTime is when the user last authenticated in this session.
	AuthTime time.Time
	// AMR lists the authentication methods the user passed in this
	// session, as the values of RFC 8176, such as "pwd".
	AMR []string
	// ACR is "urn:authent:acr:mfa" when the session has two distinct
	// authentication methods, otherwise "urn:authent:acr:single".
	ACR       string
	CreatedAt time.Time
	// ExpiresAt is when the session ends at the latest.
	ExpiresAt time.Time
}

// amrValues maps methods to the values of RFC 8176.
var amrValues = map[authn.Method]string{
	authn.MethodPassword: "pwd",
	authn.MethodTOTP:     "otp",
	authn.MethodRecovery: "rcc",
	authn.MethodWebAuthn: "hwk",
}

// Session returns the session for token. A token that is malformed,
// unknown or expired, or whose user no longer exists or is disabled, fails
// with CodeInvalidSession. Using a session extends its idle timeout.
func (t *Tenant) Session(ctx context.Context, token string) (*Session, error) {
	o := t.observe(OpSession)
	s, err := t.session(ctx, token, o)
	subject := ""
	if s != nil {
		subject = s.Subject
	}
	return s, o.done(ctx, subject, err)
}

func (t *Tenant) session(ctx context.Context, token string, o *observation) (*Session, error) {
	invalid := reject(ErrUnauthenticated, CodeInvalidSession)
	s, err := t.sessions.Get(ctx, token)
	switch {
	case errors.Is(err, session.ErrInvalidSession):
		return nil, invalid
	case err != nil:
		return nil, fmt.Errorf("authent: loading session: %w", err)
	}
	id, err := t.a.core.Identity(ctx, t.id, s.Subject())
	switch {
	case errors.Is(err, core.ErrNotFound):
		// The user was deleted; the session can never become valid again.
		if err := t.sessions.Destroy(ctx, token); err != nil {
			return nil, fmt.Errorf("authent: ending session of deleted user: %w", err)
		}
		o.code = CodeUnknownUser
		return nil, invalid
	case err != nil:
		return nil, fmt.Errorf("authent: loading user of session: %w", err)
	case id.Disabled:
		o.code = CodeAccountDisabled
		return nil, invalid
	}
	out := &Session{
		ID:        s.Handle(),
		Tenant:    t.id,
		Subject:   s.Subject(),
		AuthTime:  s.Principal().AuthTime,
		CreatedAt: s.CreatedAt(),
		ExpiresAt: s.CreatedAt().Add(t.absolute),
	}
	for _, f := range s.Factors() {
		if v, ok := amrValues[f.Method]; ok {
			out.AMR = append(out.AMR, v)
		}
	}
	out.ACR = "urn:authent:acr:single"
	if len(out.AMR) > 1 {
		out.ACR = "urn:authent:acr:mfa"
	}
	return out, nil
}

// SignOut ends the session for token. Signing out an invalid or unknown
// token is not an error.
func (t *Tenant) SignOut(ctx context.Context, token string) error {
	o := t.observe(OpSignOut)
	err := t.sessions.Destroy(ctx, token)
	if err != nil {
		err = fmt.Errorf("authent: ending session: %w", err)
	}
	return o.done(ctx, "", err)
}
