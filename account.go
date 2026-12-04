package authent

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/password"
	"github.com/tohshi/authent/internal/session"
)

// ClientInfo describes the device that a request comes from.
type ClientInfo struct {
	// IP is the client's address, as the application determines it
	// behind its proxies.
	IP string
	// UserAgent is the User-Agent header of the request.
	UserAgent string
}

// WithClientInfo returns a ctx for the requests of c. Sessions record the
// ClientInfo of the request that creates them, and of the latest request
// that updates their Session.LastUsedAt, so that a user can tell them
// apart. The IP is kept to 64 bytes and the user agent to 512. authhttp
// calls it for every request. Observer events and SQL account events
// also include these details.
func WithClientInfo(ctx context.Context, c ClientInfo) context.Context {
	return session.WithClient(ctx, session.Client{IP: c.IP, UserAgent: c.UserAgent})
}

// notify sends a security notification of kind to the verified address
// of user id, or to to if it is not empty. A failure of the Mailer is
// reported to the Observer as OpNotify and does not change the result of
// the operation that sent it.
func (t *Tenant) notify(ctx context.Context, id, to string, kind MailKind, factor FactorKind) {
	if t.a.mailer == nil {
		return
	}
	o := t.observe(OpNotify)
	user, err := t.a.core.Identity(ctx, t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return
	case err != nil:
		_ = o.done(ctx, id, fmt.Errorf("authent: loading user to notify: %w", err))
		return
	case !user.EmailVerified || user.Disabled:
		return
	}
	if to == "" {
		to = user.Email
	}
	err = t.a.mailer.Send(ctx, Mail{Tenant: t.id, To: to, Kind: kind, Factor: factor})
	if err != nil {
		err = fmt.Errorf("authent: sending %s mail: %w", kind, err)
	}
	_ = o.done(ctx, id, err)
}

// PasswordChange is a request to change the password of a signed-in
// user.
type PasswordChange struct {
	// Current is the user's password.
	Current string
	// New is the new password. It must satisfy the PasswordPolicy.
	New string
	// SignOutOthers ends the user's other sessions. The session of the
	// request stays.
	SignOutOthers bool
}

// ChangePassword changes the password of the owner of sessionToken. The
// session must be recent (see BeginTOTP), and in.Current must be the
// password; a wrong one fails with CodeInvalidCredentials and counts as a
// failed StepUp, so that a stolen session cannot guess it. A user without
// a password fails with CodeNoPassword. With a Mailer, the user gets a
// MailPasswordChanged notice.
func (t *Tenant) ChangePassword(ctx context.Context, sessionToken string, in PasswordChange) error {
	o := t.observe(OpChangePassword)
	subject, err := t.changePassword(ctx, sessionToken, in)
	return o.done(ctx, subject, err)
}

func (t *Tenant) changePassword(ctx context.Context, token string, in PasswordChange) (string, error) {
	if err := t.usable(); err != nil {
		return "", err
	}
	a := t.a
	if !t.policy.passwordEnabled {
		return "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	s, state, err := t.observedSessionState(ctx, token)
	if err != nil {
		return "", err
	}
	if err := t.checkReauthentication(ctx, state, ReauthenticatePassword); err != nil {
		return "", err
	}
	current, err := a.core.Password(ctx, t.id, s.Subject)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return "", reject(ErrConflict, CodeNoPassword)
	case err != nil:
		return "", fmt.Errorf("authent: loading password: %w", err)
	}
	if len(in.New) > t.policy.newPasswordBytes {
		return "", reject(ErrInvalidInput, CodePasswordTooLong)
	}
	if err := t.verifyCurrentPassword(ctx, token, current, in.Current); err != nil {
		return "", err
	}
	user, err := a.core.Identity(ctx, t.id, s.Subject)
	if err != nil {
		return "", fmt.Errorf("authent: loading password owner: %w", err)
	}
	hash, err := t.hashPassword(ctx, user.Email, in.New)
	if err != nil {
		return "", err
	}
	writeCtx, err := t.checkPasswordReuse(ctx, s.Subject, in.New)
	if err != nil {
		return "", err
	}
	changed, err := a.core.ReplacePassword(writeCtx, t.id, s.Subject, current, hash)
	switch {
	case err != nil:
		return "", fmt.Errorf("authent: changing password: %w", err)
	case !changed:
		// The password changed meanwhile, so in.Current is no longer
		// the user's password.
		return "", reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	t.notify(ctx, s.Subject, "", MailPasswordChanged, "")
	if in.SignOutOthers {
		if err := t.revokeOtherSessions(ctx, s); err != nil {
			return "", err
		}
	}
	return s.Subject, nil
}

// verifyCurrentPassword checks that given, which the owner of the
// session of token presents, matches the hash of their password, as an
// attempt of StepUp.
func (t *Tenant) verifyCurrentPassword(ctx context.Context, token, hash, given string) error {
	a := t.a
	return t.guessLimited(ctx, token, func() error {
		if len(given) > a.verificationBytes {
			return reject(ErrUnauthenticated, CodeInvalidCredentials)
		}
		switch err := t.policy.hasher.Verify(ctx, given, hash); {
		case errors.Is(err, password.ErrMismatch):
			return reject(ErrUnauthenticated, CodeInvalidCredentials)
		case err != nil:
			return fmt.Errorf("authent: verifying password: %w", err)
		}
		return nil
	})
}

// guessLimited runs check, which checks a secret that the owner of the
// session of token presents, as an attempt of StepUp: at most
// MaxStepUpFailures attempts may fail between successful ones, and the
// last ends the session.
func (t *Tenant) guessLimited(ctx context.Context, token string, check func() error) error {
	failures, err := t.reserveStepUp(ctx, token)
	if err != nil {
		return err
	}
	err = check()
	switch {
	case err == nil:
		t.clearStepUpFailures(ctx, token)
	case errors.Is(err, ErrUnauthenticated) && failures+1 >= t.policy.StepUpAttempts:
		if destroyErr := t.endSession(ctx, token); destroyErr != nil {
			return errors.Join(err, fmt.Errorf("authent: ending session after failed attempts: %w", destroyErr))
		}
		return &Error{Code: CodeInvalidSession, Kind: ErrUnauthenticated, Err: err}
	}
	return err
}

// AddPassword sets a password for the owner of sessionToken, who has
// none, such as a user who signed up with a social login provider. The
// session must be recent (see BeginTOTP). A user with a password fails
// with CodePasswordExists. With a Mailer, the user gets a
// MailPasswordChanged notice.
func (t *Tenant) AddPassword(ctx context.Context, sessionToken, newPassword string) error {
	o := t.observe(OpAddPassword)
	subject, err := t.addPassword(ctx, sessionToken, newPassword)
	return o.done(ctx, subject, err)
}

func (t *Tenant) addPassword(ctx context.Context, token, newPassword string) (string, error) {
	if err := t.usable(); err != nil {
		return "", err
	}
	a := t.a
	if !t.policy.passwordEnabled {
		return "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	s, err := t.recentSession(ctx, token, ReauthenticateAddPassword)
	if err != nil {
		return "", err
	}
	if len(newPassword) > t.policy.newPasswordBytes {
		return "", reject(ErrInvalidInput, CodePasswordTooLong)
	}
	switch _, err := a.core.Password(ctx, t.id, s.Subject); {
	case err == nil:
		// Refuse before the costly hash; ReplacePassword checks again.
		return "", reject(ErrConflict, CodePasswordExists)
	case !errors.Is(err, core.ErrNotFound):
		return "", fmt.Errorf("authent: loading password: %w", err)
	}
	user, err := a.core.Identity(ctx, t.id, s.Subject)
	if err != nil {
		return "", fmt.Errorf("authent: loading password owner: %w", err)
	}
	hash, err := t.hashPassword(ctx, user.Email, newPassword)
	if err != nil {
		return "", err
	}
	writeCtx, err := t.checkPasswordReuse(ctx, s.Subject, newPassword)
	if err != nil {
		return "", err
	}
	switch set, err := a.core.ReplacePassword(writeCtx, t.id, s.Subject, "", hash); {
	case err != nil:
		return "", fmt.Errorf("authent: adding password: %w", err)
	case !set:
		return "", reject(ErrConflict, CodePasswordExists)
	}
	t.notify(ctx, s.Subject, "", MailPasswordChanged, "")
	return s.Subject, nil
}

// emailChange is the pending data of an email change.
type emailChange struct {
	Old string `json:"old"`
	// OldVerified reports whether the old address was verified, and so
	// gets the notice of the change.
	OldVerified bool   `json:"old_verified,omitempty"`
	New         string `json:"new"`
	// Session is the ID of the session that requested the change.
	Session string `json:"session"`
}

// EmailChange is a request to change the email address of a signed-in
// user.
type EmailChange struct {
	// Email is the new address.
	Email string
	// Password is the user's password. It is required if the user has
	// one, so that a stolen session alone cannot move the account to
	// another address and reset its password there.
	Password string
}

// RequestEmailChange mails a token to in.Email that changes the address
// of the owner of sessionToken to it, with ConfirmEmailChange. It requires
// a Mailer, and the session must be recent (see BeginTOTP). A user with a
// password must give it; a wrong one fails with CodeInvalidCredentials
// and counts as a failed StepUp.
//
// An address that has an account, the user's own included, gets no mail,
// and the result is the same; see Mailer for how to keep the duration of
// the call from revealing the difference. A failing Mailer does not
// change the result either.
func (t *Tenant) RequestEmailChange(ctx context.Context, sessionToken string, in EmailChange) error {
	o := t.observe(OpRequestEmailChange)
	subject, err := t.requestEmailChange(ctx, sessionToken, in)
	return hideMailError(ctx, o, subject, err)
}

func (t *Tenant) requestEmailChange(ctx context.Context, token string, in EmailChange) (string, error) {
	if err := t.usable(); err != nil {
		return "", err
	}
	if t.a.mailer == nil {
		return "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	s, err := t.recentSession(ctx, token, ReauthenticateEmail)
	if err != nil {
		return "", err
	}
	norm, err := NormalizeEmail(in.Email)
	if err != nil {
		return "", err
	}
	switch hash, err := t.a.core.Password(ctx, t.id, s.Subject); {
	case err == nil:
		if !boolOverride(t.policy.PasswordEnabled, true) {
			break // The tenant explicitly disabled this credential.
		}
		if t.a.hasher == nil {
			// A password that authent cannot check cannot be skipped.
			return "", reject(ErrInvalidInput, CodeMethodDisabled)
		}
		if err := t.verifyCurrentPassword(ctx, token, hash, in.Password); err != nil {
			return "", err
		}
	case !errors.Is(err, core.ErrNotFound):
		return "", fmt.Errorf("authent: loading password: %w", err)
	}
	user, err := t.a.core.Identity(ctx, t.id, s.Subject)
	if err != nil {
		return "", fmt.Errorf("authent: loading user: %w", err)
	}
	switch _, err := t.a.core.IdentityByEmail(ctx, t.id, norm); {
	case err == nil:
		return s.Subject, nil
	case !errors.Is(err, core.ErrNotFound):
		return "", fmt.Errorf("authent: looking up email: %w", err)
	}
	data, err := json.Marshal(emailChange{Old: user.Email, OldVerified: user.EmailVerified, New: norm, Session: s.ID})
	if err != nil {
		return "", fmt.Errorf("authent: encoding email change: %w", err)
	}
	expires := t.a.now().Add(t.policy.EmailChangeTTL)
	pending, err := t.putPending(ctx, "change_email", s.Subject, data, expires)
	if err != nil {
		return "", err
	}
	if err := t.a.mailer.Send(ctx, Mail{Tenant: t.id, To: norm, Kind: MailConfirmEmailChange, Token: pending, ExpiresAt: expires}); err != nil {
		return s.Subject, &mailError{fmt.Errorf("authent: sending %s mail: %w", MailConfirmEmailChange, err)}
	}
	return s.Subject, nil
}

// ConfirmEmailChange consumes a token from RequestEmailChange and changes
// the user's address to the one it was mailed to, which counts as
// verified. The user's password reset and email verification tokens,
// mailed to the old address, stop working; the user's sessions and
// linked accounts stay. With a Mailer, the old address gets a
// MailEmailChanged notice.
//
// The token is single-use and fails with CodeInvalidFlowToken once it has
// expired, the session that requested the change has ended, or the
// user's address has changed since. An address that another account has
// taken meanwhile fails with CodeAccountExists.
func (t *Tenant) ConfirmEmailChange(ctx context.Context, token string) error {
	o := t.observe(OpConfirmEmailChange)
	subject, err := t.confirmEmailChange(ctx, token)
	return o.done(ctx, subject, err)
}

func (t *Tenant) confirmEmailChange(ctx context.Context, token string) (string, error) {
	if err := t.usable(); err != nil {
		return "", err
	}
	if t.a.mailer == nil {
		return "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidFlowToken)
	p, err := t.takePending(ctx, token, "change_email")
	if CodeOf(err) == CodeInvalidPending {
		return "", invalid
	}
	if err != nil {
		return "", err
	}
	var change emailChange
	if err := json.Unmarshal(p.Data, &change); err != nil {
		return "", fmt.Errorf("authent: decoding email change: %w", err)
	}
	if live, err := t.sessionLive(ctx, p.Subject, change.Session); err != nil {
		return "", err
	} else if !live {
		return "", invalid
	}
	switch user, err := t.a.core.Identity(ctx, t.id, p.Subject); {
	case errors.Is(err, core.ErrNotFound):
		return "", invalid
	case err != nil:
		return "", fmt.Errorf("authent: loading user: %w", err)
	case user.Disabled || t.requireVerifiedSession() && !user.EmailVerified:
		return "", invalid
	}
	switch err := t.a.core.ChangeEmail(ctx, t.id, p.Subject, change.Old, change.New); {
	case errors.Is(err, core.ErrExists):
		return "", reject(ErrConflict, CodeAccountExists)
	case errors.Is(err, core.ErrNotFound):
		return "", invalid
	case err != nil:
		return "", fmt.Errorf("authent: changing email: %w", err)
	}
	if change.OldVerified {
		t.notify(ctx, p.Subject, change.Old, MailEmailChanged, "")
	}
	return p.Subject, nil
}

// sessionLive reports whether subject has an unexpired session with the
// given Session.ID, which, unlike its handle, survives a step-up.
func (t *Tenant) sessionLive(ctx context.Context, subject, id string) (bool, error) {
	sessions, err := t.sessions.List(ctx, subject)
	if err != nil {
		return false, fmt.Errorf("authent: listing sessions: %w", err)
	}
	return id != "" && slices.ContainsFunc(sessions, func(s *session.Session) bool {
		if s.ID() != id {
			return false
		}
		out := t.describeSession(s)
		return t.applySessionPolicy(&out)
	}), nil
}

// DeleteAccount deletes the owner of sessionToken as Users.Delete does,
// with their credentials, sessions and relationships. The session must be
// recent (see BeginTOTP). With sqlstore.Users.Table, it deletes
// the application's row of the user too.
func (t *Tenant) DeleteAccount(ctx context.Context, sessionToken string) error {
	o := t.observe(OpDeleteAccount)
	subject, err := t.deleteAccount(ctx, sessionToken)
	return o.done(ctx, subject, err)
}

func (t *Tenant) deleteAccount(ctx context.Context, token string) (string, error) {
	if err := t.usable(); err != nil {
		return "", err
	}
	s, err := t.recentSession(ctx, token, ReauthenticateDeleteAccount)
	if err != nil {
		return "", err
	}
	writeCtx, targets, err := t.prepareUserDeletion(ctx, s.Subject)
	if err != nil {
		return "", err
	}
	switch err := t.a.core.DeleteIdentity(writeCtx, t.id, s.Subject); {
	case errors.Is(err, core.ErrNotFound):
		return "", reject(ErrUnauthenticated, CodeInvalidSession)
	case err != nil:
		return "", fmt.Errorf("authent: deleting user: %w", err)
	}
	// The sessions may be kept in another store than the user.
	if err := t.sessions.RevokeAll(ctx, s.Subject); err != nil {
		return "", fmt.Errorf("authent: ending sessions of deleted user: %w", err)
	}
	t.sendLogouts(ctx, s.Subject, targets)
	return s.Subject, nil
}
