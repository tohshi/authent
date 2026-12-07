package authent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
)

// MailKind names an email flow.
type MailKind string

const (
	// MailEmailCode carries an eight-digit proof in Token.
	MailEmailCode MailKind = "email_code"
	// MailMagicLink carries the proof for a magic link in Token.
	MailMagicLink MailKind = "magic_link"
	// MailAccountUnlock carries the token for a password lockout.
	MailAccountUnlock MailKind = "account_unlock"
	// MailMFAEnrollment carries the proof for first-factor enrollment.
	MailMFAEnrollment MailKind = "mfa_enrollment"
	MailPasswordReset MailKind = "reset"
	MailVerifyEmail   MailKind = "verify"
	// MailAccountExists answers a sign-up with an address that already
	// has a verified account. Its Token is a password reset token, so
	// that the owner can sign in again if they forgot their password.
	MailAccountExists MailKind = "account_exists"
	// MailConfirmEmailChange goes to the new address of an email change.
	// Its Token confirms the change with Tenant.ConfirmEmailChange.
	MailConfirmEmailChange MailKind = "confirm_email_change"
	// MailInvitation invites the address to Mail.Organization with
	// Mail.Role. Its Token accepts the invitation with
	// Tenant.AcceptInvitation.
	MailInvitation MailKind = "invitation"
)

// The security notifications. They go to a user's verified address after
// a change that the user made from a session, so that the owner learns
// of a change they did not make. They carry no Token.
const (
	// MailPasswordChanged follows ChangePassword and AddPassword.
	MailPasswordChanged MailKind = "password_changed"
	// MailEmailChanged goes to the old address after ConfirmEmailChange.
	MailEmailChanged MailKind = "email_changed"
	// MailFactorAdded follows the enrollment of a TOTP key or a passkey,
	// and new recovery codes. Mail.Factor names the factor.
	MailFactorAdded MailKind = "factor_added"
	// MailFactorRemoved follows RemovePasskey and RemoveTOTP. Mail.Factor
	// names the factor.
	MailFactorRemoved MailKind = "factor_removed"
)

// Mail is a message for a user. A Token, if it has one, is a short-lived
// bearer token: a Mailer must deliver it only to To, over a private
// channel, and must not log it.
type Mail struct {
	// Tenant is the ID of the tenant whose flow sent the mail, for
	// example to choose the link that carries Token.
	Tenant    string
	To        string
	Kind      MailKind
	Token     string
	ExpiresAt time.Time
	// Purpose selects the email flow for MailEmailCode and MailMagicLink.
	Purpose EmailPurpose
	// Factor is the factor of MailFactorAdded and MailFactorRemoved.
	Factor FactorKind
	// Organization and Role are the ID of the organization and the role
	// of MailInvitation.
	Organization string
	Role         string
}

// Mailer delivers account and security email.
//
// Some flows, including StartEmail and RequestAccountUnlock, call Send only
// for eligible addresses depending on their accounts, and return the same
// result either way. Send should therefore hand the mail to a queue and
// return without waiting for its delivery, so that the duration of these
// calls does not reveal whether an address has an account. They return
// success when Send fails, and report the failure to the Observer.
type Mailer interface {
	Send(ctx context.Context, mail Mail) error
}

const flowTokenTTL = 30 * time.Minute

// mailError is a failure of the Mailer.
type mailError struct{ err error }

func (e *mailError) Error() string { return e.err.Error() }
func (e *mailError) Unwrap() error { return e.err }

// hideMailError reports a failure to send mail to the Observer and hides
// it from the caller, who must not learn that the address has an account.
func hideMailError(ctx context.Context, o *observation, subject string, err error) error {
	if _, ok := errors.AsType[*mailError](err); ok {
		_ = o.done(ctx, subject, err)
		return nil
	}
	return o.done(ctx, subject, err)
}

// sendFlowToken stores a new token of kind for the identity and mails it.
// A sign-up token carries passwordHash.
func (t *Tenant) sendFlowToken(ctx context.Context, id core.Identity, kind string, mailKind MailKind, passwordHash string) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	ttl := t.policy.EmailVerificationTTL
	if kind == "reset" {
		ttl = t.policy.PasswordResetTTL
	}
	expires := t.a.now().Add(ttl)
	var err error
	if passwordHash != "" {
		err = t.a.core.IssueSignUpToken(ctx, t.id, id.ID, pendingHash(token), passwordHash, expires)
	} else {
		err = t.a.core.IssueToken(ctx, t.id, id.ID, kind, pendingHash(token), expires)
	}
	if err != nil {
		return fmt.Errorf("authent: storing flow token: %w", err)
	}
	return t.sendMail(ctx, Mail{Tenant: t.id, To: id.Email, Kind: mailKind, Token: token, ExpiresAt: expires})
}

func (t *Tenant) sendMail(ctx context.Context, mail Mail) error {
	if err := t.a.mailer.Send(ctx, mail); err != nil {
		return &mailError{fmt.Errorf("authent: sending %s mail: %w", mail.Kind, err)}
	}
	return nil
}

// RequestPasswordReset sends a reset token if the address has an account.
// Unknown addresses receive the same successful result. See Mailer for
// how to keep the duration of the call from revealing the difference.
func (t *Tenant) RequestPasswordReset(ctx context.Context, email string) error {
	o := t.observe(OpRequestPasswordReset)
	subject, err := t.requestPasswordReset(ctx, email)
	return hideMailError(ctx, o, subject, err)
}

func (t *Tenant) requestPasswordReset(ctx context.Context, email string) (string, error) {
	if err := t.usable(); err != nil {
		return "", err
	}
	if t.a.mailer == nil || !t.policy.passwordEnabled {
		return "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	norm, err := NormalizeEmail(email)
	if err != nil {
		return "", err
	}
	id, err := t.a.core.IdentityByEmail(ctx, t.id, norm)
	if errors.Is(err, core.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if id.Disabled {
		return "", nil
	}
	return id.ID, t.sendFlowToken(ctx, id, "reset", MailPasswordReset, "")
}

// RequestEmailVerification sends a token to an existing unverified account.
// Unknown and already verified addresses receive the same result.
//
// The token verifies the address but sets no password. To resend the
// mail of a self-service sign-up, call SignUp again: a password from
// SignUp is set only by the token that SignUp mails.
func (t *Tenant) RequestEmailVerification(ctx context.Context, email string) error {
	o := t.observe(OpRequestEmailVerification)
	subject, err := t.requestEmailVerification(ctx, email)
	return hideMailError(ctx, o, subject, err)
}

func (t *Tenant) requestEmailVerification(ctx context.Context, email string) (string, error) {
	if err := t.usable(); err != nil {
		return "", err
	}
	if t.a.mailer == nil {
		return "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	norm, err := NormalizeEmail(email)
	if err != nil {
		return "", err
	}
	id, err := t.a.core.IdentityByEmail(ctx, t.id, norm)
	if errors.Is(err, core.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if id.Disabled || id.EmailVerified {
		return "", nil
	}
	return id.ID, t.sendFlowToken(ctx, id, "verify", MailVerifyEmail, "")
}

// ResetPassword consumes a reset token, sets a new hash, revokes old
// sessions, and signs the user in. The other reset tokens of the user stop
// working, and the email counts as verified, since the token was mailed
// to it. A user with a second factor gets StepSecondFactor, and a
// tenant that requires MFA or enforces adaptive MFA can return StepEnrollFactor.
// A disabled user's tokens fail with CodeInvalidFlowToken and change nothing.
func (t *Tenant) ResetPassword(ctx context.Context, token, newPassword string) (*Result, error) {
	o := t.observe(OpResetPassword)
	res, subject, err := t.resetPassword(ctx, token, newPassword)
	return res, o.result(ctx, res, subject, err)
}

func (t *Tenant) resetPassword(ctx context.Context, token, newPassword string) (*Result, string, error) {
	if err := t.usable(); err != nil {
		return nil, "", err
	}
	a := t.a
	if a.mailer == nil || !t.policy.passwordEnabled {
		return nil, "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	if len(token) != 43 {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	if len(newPassword) > t.policy.newPasswordBytes {
		// Sign-in rejects longer input, whatever its normal form.
		return nil, "", reject(ErrInvalidInput, CodePasswordTooLong)
	}
	// Check the token before the costly hash and breach check, so that
	// guessed tokens cost little. ResetWithToken checks it again.
	tokenHash := pendingHash(token)
	owner, err := t.flowTokenOwner(ctx, tokenHash, "reset")
	if err != nil {
		return nil, "", err
	}
	hash, err := t.hashPassword(ctx, owner.Email, newPassword)
	if err != nil {
		return nil, "", err
	}
	writeCtx, err := t.checkPasswordReuse(ctx, owner.ID, newPassword)
	if err != nil {
		return nil, "", err
	}
	targets, targetErr := t.userLogoutTargets(ctx, owner.ID)
	id, err := a.core.ResetWithToken(writeCtx, t.id, tokenHash, hash, a.now())
	if errors.Is(err, core.ErrNotFound) {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	if err != nil {
		return nil, "", fmt.Errorf("authent: resetting password: %w", err)
	}
	if err = t.sessions.RevokeAll(core.WithSessionEvent(ctx, core.AccountSessionRevoked), id); err != nil {
		return nil, "", fmt.Errorf("authent: revoking sessions after reset: %w", err)
	}
	if targetErr != nil {
		_ = t.observe(OpBackchannelLogout).done(ctx, id, targetErr)
	}
	t.sendLogouts(ctx, id, targets)
	user, err := a.core.Identity(ctx, t.id, id)
	if err != nil {
		return nil, "", err
	}
	if user.Disabled {
		// The user was disabled after the check above.
		return nil, "", reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	mfa, err := t.secondFactorResultWithDevice(ctx, id, mfaState{Method: authn.MethodPassword}, "", t.settings.AdaptiveMFA == AdaptiveMFAEnforce)
	if err != nil {
		return nil, "", err
	}
	if mfa != nil {
		return mfa, id, nil
	}
	res, err := t.issue(ctx, id, authn.MethodPassword)
	return res, id, err
}

// flowTokenOwner checks that the token with hash is an unexpired token
// of kind whose user exists and is not disabled. Users.SetDisabled
// deletes the tokens of the user it disables; this check also covers a
// token issued concurrently with it.
func (t *Tenant) flowTokenOwner(ctx context.Context, hash, kind string) (core.Identity, error) {
	id, err := t.a.core.FlowToken(ctx, t.id, hash, kind, t.a.now())
	switch {
	case errors.Is(err, core.ErrNotFound):
		return core.Identity{}, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	case err != nil:
		return core.Identity{}, fmt.Errorf("authent: reading %s token: %w", kind, err)
	}
	user, err := t.a.core.Identity(ctx, t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return core.Identity{}, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	case err != nil:
		return core.Identity{}, fmt.Errorf("authent: loading user of %s token: %w", kind, err)
	case user.Disabled:
		return core.Identity{}, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	return user, nil
}

// VerifyEmail consumes a verification token once. The first token that
// verifies an address ends the other verification tokens of its account.
// A token mailed by SignUp also sets the password given to SignUp, so
// that a password counts only once its owner has proven the address. A
// disabled user's tokens fail with CodeInvalidFlowToken.
func (t *Tenant) VerifyEmail(ctx context.Context, token string) error {
	o := t.observe(OpVerifyEmail)
	return o.done(ctx, "", t.verifyEmail(ctx, token))
}

func (t *Tenant) verifyEmail(ctx context.Context, token string) error {
	if err := t.usable(); err != nil {
		return err
	}
	if t.a.mailer == nil {
		return reject(ErrInvalidInput, CodeMethodDisabled)
	}
	if len(token) != 43 {
		return reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	if _, err := t.flowTokenOwner(ctx, pendingHash(token), "verify"); err != nil {
		return err
	}
	err := t.a.core.VerifyWithToken(t.passwordHistory(ctx, nil), t.id, pendingHash(token), t.a.now())
	if errors.Is(err, core.ErrNotFound) {
		return reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	if err != nil {
		return fmt.Errorf("authent: verifying email: %w", err)
	}
	return nil
}
