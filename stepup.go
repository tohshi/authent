package authent

import (
	"context"
	"errors"
	"fmt"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/session"
	"github.com/tohshi/authent/internal/totp"
)

// StepUp authenticates the owner of token again and rotates the session
// token. The credential is a Password, a TOTPCode, a RecoveryCode or a
// PasskeyAssertion. The previous token is invalid after success. A
// credential for another account is rejected without changing the
// session.
//
// A session may fail a step-up with a password, TOTP code or recovery
// code at most the tenant's StepUpAttempts between successful step-ups
// (MaxStepUpFailures by default). The
// last failure ends the session and fails with CodeInvalidSession, so
// that a stolen session cannot guess a TOTP code. Each attempt is counted
// in the session before its credential is checked, so concurrent requests
// cannot exceed the limit.
// For a Password credential, only Password.Password is used.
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
	if assertion, ok := c.(PasskeyAssertion); ok {
		if token == "" {
			return nil, "", "", reject(ErrUnauthenticated, CodeInvalidSession)
		}
		res, subject, err := t.finishPasskey(ctx, assertion, "", token)
		return res, subject, "", err
	}
	s, err := t.session(ctx, token, t.observe(OpSession))
	if err != nil {
		return nil, "", "", err
	}
	failures, err := t.reserveStepUp(ctx, token)
	if err != nil {
		return nil, "", "", err
	}
	res, subject, code, err := t.stepUpWith(ctx, token, s, c)
	switch {
	case err == nil:
		// The rotated session carries the count of this attempt.
		t.clearStepUpFailures(ctx, res.Session.Token)
	case errors.Is(err, ErrUnauthenticated) && failures+1 >= t.policy.StepUpAttempts:
		if destroyErr := t.endSession(ctx, token); destroyErr != nil {
			return nil, "", code, errors.Join(err, fmt.Errorf("authent: ending session after failed step-ups: %w", destroyErr))
		}
		return nil, "", code, &Error{Code: CodeInvalidSession, Kind: ErrUnauthenticated, Err: err}
	}
	return res, subject, code, err
}

// MaxStepUpFailures is how many times a session may fail StepUp with a
// password, TOTP code or recovery code before it is ended.
const MaxStepUpFailures = 5

// stepUpFailures counts the attempts of a session to step up since its
// last successful step-up. It carries over when the session rotates.
var stepUpFailures = session.Key[int]("authent.step_up_attempts")

// reserveStepUp counts an attempt to step up the session of token before
// its credential is checked, and returns the count before it. Each
// attempt is a compare-and-swap of the session, so concurrent attempts
// are all counted. A session that has used up its attempts is ended.
func (t *Tenant) reserveStepUp(ctx context.Context, token string) (int, error) {
	for range 5 {
		s, err := t.sessions.Get(ctx, token)
		if errors.Is(err, session.ErrInvalidSession) {
			return 0, reject(ErrUnauthenticated, CodeInvalidSession)
		}
		if err != nil {
			return 0, fmt.Errorf("authent: loading session: %w", err)
		}
		n, _, err := stepUpFailures.Get(s)
		if err != nil {
			return 0, fmt.Errorf("authent: reading step-up attempts: %w", err)
		}
		if n >= t.policy.StepUpAttempts {
			if err := t.endSession(ctx, token); err != nil {
				return 0, fmt.Errorf("authent: ending session after failed step-ups: %w", err)
			}
			return 0, reject(ErrUnauthenticated, CodeInvalidSession)
		}
		if err := stepUpFailures.Set(s, n+1); err != nil {
			return 0, err
		}
		err = t.sessions.Save(ctx, s)
		switch {
		case err == nil:
			return n, nil
		case errors.Is(err, session.ErrInvalidSession):
			return 0, reject(ErrUnauthenticated, CodeInvalidSession)
		case !errors.Is(err, session.ErrConflict):
			return 0, fmt.Errorf("authent: counting step-up attempt: %w", err)
		}
	}
	// The session keeps changing under this request, as it does when
	// many attempts run at once. Refuse rather than check uncounted.
	return 0, reject(ErrRateLimited, CodeRateLimited)
}

// clearStepUpFailures resets the attempts of the session that a step-up
// has just rotated to token. It is best effort: the step-up has
// succeeded, and a count left behind only leaves fewer attempts.
func (t *Tenant) clearStepUpFailures(ctx context.Context, token string) {
	s, err := t.sessions.Get(ctx, token)
	if err != nil {
		return
	}
	stepUpFailures.Delete(s)
	_ = t.sessions.Save(ctx, s)
}

// stepUpWith checks c for the session s of token and rotates it.
func (t *Tenant) stepUpWith(ctx context.Context, token string, s *Session, c Credential) (*Result, string, Code, error) {
	var err error
	var subject string
	var code Code
	var principal authn.Principal
	switch c := c.(type) {
	case Password:
		subject, code, err = t.authenticateSubjectPassword(ctx, s.Subject, c.Password)
		principal = authn.Principal{Subject: subject, Method: authn.MethodPassword, AuthTime: t.a.now()}
	case TOTPCode:
		if !t.policy.totpEnabled {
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
		if !t.policy.totpEnabled {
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
