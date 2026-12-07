package authent

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/tohshi/authent/internal/core"
)

const (
	passwordFailureLimit  = 10
	passwordFailureWindow = 15 * time.Minute
	unlockKind            = "account_unlock"
)

func (t *Tenant) lockKey(email string) string {
	return pendingHash("password-failures:" + email)
}

// passwordAttempt reserves a slot before verifying a password. Successful
// attempts and non-credential failures release their reservation.
func (t *Tenant) passwordAttempt(ctx context.Context, c Password) (verifiedPassword, Code, error) {
	email, err := NormalizeEmail(c.Email)
	if err != nil || !t.policy.passwordEnabled {
		return t.checkPassword(ctx, c, false)
	}
	if !boolOverride(t.policy.PasswordLockout, true) {
		return t.checkPassword(ctx, c, true)
	}
	key := t.lockKey(email)
	window, err := t.a.core.ReadAttempt(ctx, t.id, key, t.a.now())
	if err != nil {
		return verifiedPassword{}, "", err
	}
	if window.Count >= int64(t.policy.PasswordFailures) {
		return verifiedPassword{}, "", reject(ErrRateLimited, CodeAccountLocked)
	}
	window, err = t.a.incrementAttempt(ctx, t.id, key, t.policy.PasswordFailureWindow)
	if err != nil {
		return verifiedPassword{}, "", err
	}
	if window.Count > int64(t.policy.PasswordFailures) {
		if err := t.a.core.ReleaseAttempt(ctx, t.id, key, window.ID, t.a.now()); err != nil {
			return verifiedPassword{}, "", err
		}
		return verifiedPassword{}, "", reject(ErrRateLimited, CodeAccountLocked)
	}
	verified, code, err := t.checkPassword(ctx, c, true)
	if CodeOf(err) != CodeInvalidCredentials {
		if releaseErr := t.a.core.ReleaseAttempt(ctx, t.id, key, window.ID, t.a.now()); releaseErr != nil {
			return verifiedPassword{}, "", releaseErr
		}
	}
	return verified, code, err
}

type unlockState struct {
	Email  string
	Window string
}

// RequestAccountUnlock mails a single-use token if the address has a
// verified account and its password attempts are locked. The caller
// receives the same response for other addresses. See Mailer.
func (t *Tenant) RequestAccountUnlock(ctx context.Context, email string) error {
	o := t.observe(OpRequestAccountUnlock)
	subject, err := t.requestAccountUnlock(ctx, email)
	return hideMailError(ctx, o, subject, err)
}

func (t *Tenant) requestAccountUnlock(ctx context.Context, email string) (string, error) {
	if err := t.usable(); err != nil {
		return "", err
	}
	if t.a.mailer == nil || !t.policy.passwordEnabled || t.a.pending == nil {
		return "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	email, err := NormalizeEmail(email)
	if err != nil {
		return "", err
	}
	if !boolOverride(t.policy.PasswordLockout, true) {
		return "", nil
	}
	window, err := t.a.core.ReadAttempt(ctx, t.id, t.lockKey(email), t.a.now())
	if err != nil || window.Count < int64(t.policy.PasswordFailures) {
		return "", err
	}
	id, err := t.a.core.IdentityByEmail(ctx, t.id, email)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return "", nil
	case err != nil:
		return "", err
	case id.Disabled || !id.EmailVerified:
		return "", nil
	}
	data, err := json.Marshal(unlockState{Email: email, Window: window.ID})
	if err != nil {
		return "", err
	}
	token, err := t.putPending(ctx, unlockKind, id.ID, data, window.ExpiresAt)
	if err != nil {
		return "", err
	}
	return id.ID, t.sendMail(ctx, Mail{Tenant: t.id, To: email, Kind: MailAccountUnlock, Token: token, ExpiresAt: window.ExpiresAt})
}

// UnlockAccount clears the password lock that caused the mail to be sent.
// It issues no session. Serve links on a page that asks the user to
// confirm with a POST, so that opening the link has no side effects.
func (t *Tenant) UnlockAccount(ctx context.Context, token string) error {
	o := t.observe(OpUnlockAccount)
	return o.done(ctx, "", t.unlockAccount(ctx, token))
}

func (t *Tenant) unlockAccount(ctx context.Context, token string) error {
	if err := t.usable(); err != nil {
		return err
	}
	if t.a.mailer == nil || !t.policy.passwordEnabled || t.a.pending == nil {
		return reject(ErrInvalidInput, CodeMethodDisabled)
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidFlowToken)
	p, err := t.takePending(ctx, token, unlockKind)
	if CodeOf(err) == CodeInvalidPending {
		return invalid
	}
	if err != nil {
		return err
	}
	var state unlockState
	if err := json.Unmarshal(p.Data, &state); err != nil {
		return err
	}
	id, err := t.a.core.Identity(ctx, t.id, p.Subject)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return invalid
	case err != nil:
		return err
	case id.Disabled || !id.EmailVerified || id.Email != state.Email:
		return invalid
	}
	if !boolOverride(t.policy.PasswordLockout, true) {
		return invalid
	}
	window, err := t.a.core.ReadAttempt(ctx, t.id, t.lockKey(state.Email), t.a.now())
	if err != nil {
		return err
	}
	if window.Count < int64(t.policy.PasswordFailures) || window.ID != state.Window {
		return invalid
	}
	cleared, err := t.a.core.ClearAttempt(ctx, t.id, t.lockKey(state.Email), state.Window, t.a.now())
	if err == nil && !cleared {
		return invalid
	}
	return err
}
