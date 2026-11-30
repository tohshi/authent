package authent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/session"
)

// Session is a signed-in user's session.
type Session struct {
	// ID identifies the session without revealing its token. It is
	// random, created with the session, and stays the same when the token
	// is rotated, as by StepUp. ID tokens carry it as the "sid" claim.
	ID      string
	Tenant  string
	Subject string
	// AuthTime is when the user last authenticated in this session.
	AuthTime time.Time
	// AMR lists the authentication methods the user passed in this
	// session, as the values of RFC 8176, such as "pwd", and "fed" for
	// a social login provider.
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
	// Not in RFC 8176; Microsoft Entra ID uses it for federated sign-in.
	authn.MethodSocial: "fed",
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
	out, _, err := t.sessionState(ctx, token, o)
	return out, err
}

// sessionState is session that also returns the stored session, for the
// factor times that Session does not expose.
func (t *Tenant) sessionState(ctx context.Context, token string, o *observation) (*Session, *session.Session, error) {
	if err := t.usable(); err != nil {
		return nil, nil, err
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidSession)
	s, err := t.sessions.Get(ctx, token)
	switch {
	case errors.Is(err, session.ErrInvalidSession):
		return nil, nil, invalid
	case err != nil:
		return nil, nil, fmt.Errorf("authent: loading session: %w", err)
	}
	id, err := t.a.core.Identity(ctx, t.id, s.Subject())
	switch {
	case errors.Is(err, core.ErrNotFound):
		// The user was deleted; the session can never become valid again.
		if err := t.sessions.Destroy(ctx, token); err != nil {
			return nil, nil, fmt.Errorf("authent: ending session of deleted user: %w", err)
		}
		o.code = CodeUnknownUser
		return nil, nil, invalid
	case err != nil:
		return nil, nil, fmt.Errorf("authent: loading user of session: %w", err)
	case id.Disabled:
		o.code = CodeAccountDisabled
		return nil, nil, invalid
	}
	out := t.describeSession(s)
	return &out, s, nil
}

func (t *Tenant) describeSession(s *session.Session) Session {
	out := Session{
		ID:        s.ID(),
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
	return out
}

// reauthWindow is how recently a session must have authenticated to
// enroll a factor.
const reauthWindow = 10 * time.Minute

// secondFactors are the methods that count as a second factor.
var secondFactors = []authn.Method{authn.MethodTOTP, authn.MethodRecovery, authn.MethodWebAuthn}

// recentSession returns the session for token if its user authenticated
// within reauthWindow. A user who already has a TOTP key or a passkey must
// have used one of them, not only a password, so that a stolen session or
// a stolen password alone cannot add a factor. Otherwise it fails with
// CodeReauthenticationRequired, and StepUp makes the session recent.
func (t *Tenant) recentSession(ctx context.Context, token string) (*Session, error) {
	out, _, err := t.recentSessionState(ctx, token)
	return out, err
}

// recentSessionState is recentSession that also returns the stored
// session, whose handle an enrollment records.
func (t *Tenant) recentSessionState(ctx context.Context, token string) (*Session, *session.Session, error) {
	o := t.observe(OpSession)
	out, s, err := t.sessionState(ctx, token, o)
	subject := ""
	if out != nil {
		subject = out.Subject
	}
	if err := o.done(ctx, subject, err); err != nil {
		return nil, nil, err
	}
	var methods []authn.Method
	enrolled, err := t.hasSecondFactor(ctx, out.Subject)
	if err != nil {
		return nil, nil, err
	}
	if enrolled {
		methods = secondFactors
	}
	cutoff := t.a.now().Add(-reauthWindow)
	for _, f := range s.Factors() {
		if !f.Time.Before(cutoff) && (methods == nil || slices.Contains(methods, f.Method)) {
			return out, s, nil
		}
	}
	return nil, nil, reject(ErrForbidden, CodeReauthenticationRequired)
}

// hasSecondFactor reports whether subject has a TOTP key or a passkey.
func (t *Tenant) hasSecondFactor(ctx context.Context, subject string) (bool, error) {
	_, err := t.a.core.TOTP(ctx, t.id, subject)
	switch {
	case err == nil:
		return true, nil
	case !errors.Is(err, core.ErrNotFound):
		return false, fmt.Errorf("authent: checking second factor: %w", err)
	}
	creds, err := t.a.core.ListPasskeys(ctx, t.id, subject)
	if err != nil {
		return false, fmt.Errorf("authent: listing passkeys: %w", err)
	}
	return len(creds) > 0, nil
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
