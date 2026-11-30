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
	MailPasswordReset MailKind = "reset"
	MailVerifyEmail   MailKind = "verify"
)

// Mail contains a short-lived bearer token. A Mailer must deliver it only
// to To, over a private channel, and must not log it.
type Mail struct {
	// Tenant is the ID of the tenant whose flow sent the mail, for
	// example to choose the link that carries Token.
	Tenant    string
	To        string
	Kind      MailKind
	Token     string
	ExpiresAt time.Time
}

// Mailer delivers password reset and email verification messages.
type Mailer interface {
	Send(ctx context.Context, mail Mail) error
}

const flowTokenTTL = 30 * time.Minute

func (t *Tenant) sendFlowToken(ctx context.Context, id, email, kind string) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	expires := t.a.now().Add(flowTokenTTL)
	if err := t.a.core.IssueToken(ctx, t.id, id, kind, pendingHash(token), expires); err != nil {
		return fmt.Errorf("authent: storing flow token: %w", err)
	}
	if err := t.a.mailer.Send(ctx, Mail{Tenant: t.id, To: email, Kind: MailKind(kind), Token: token, ExpiresAt: expires}); err != nil {
		return fmt.Errorf("authent: sending %s mail: %w", kind, err)
	}
	return nil
}

// RequestPasswordReset sends a reset token if the address has an account.
// Unknown addresses receive the same successful result.
func (t *Tenant) RequestPasswordReset(ctx context.Context, email string) error {
	if err := t.usable(); err != nil {
		return err
	}
	if t.a.mailer == nil || t.a.hasher == nil {
		return reject(ErrInvalidInput, CodeMethodDisabled)
	}
	norm, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	id, err := t.a.core.IdentityByEmail(ctx, t.id, norm)
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if id.Disabled {
		return nil
	}
	return t.sendFlowToken(ctx, id.ID, id.Email, "reset")
}

// RequestEmailVerification sends a token to an existing unverified account.
// Unknown and already verified addresses receive the same result.
func (t *Tenant) RequestEmailVerification(ctx context.Context, email string) error {
	if err := t.usable(); err != nil {
		return err
	}
	if t.a.mailer == nil {
		return reject(ErrInvalidInput, CodeMethodDisabled)
	}
	norm, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	id, err := t.a.core.IdentityByEmail(ctx, t.id, norm)
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if id.Disabled || id.EmailVerified {
		return nil
	}
	return t.sendFlowToken(ctx, id.ID, id.Email, "verify")
}

// ResetPassword consumes a reset token, sets a new hash, revokes old
// sessions, and signs the user in. The other reset tokens of the user stop
// working, and the email counts as verified, since the token was mailed
// to it. A user with a second factor gets StepSecondFactor.
func (t *Tenant) ResetPassword(ctx context.Context, token, newPassword string) (*Result, error) {
	if err := t.usable(); err != nil {
		return nil, err
	}
	a := t.a
	if a.mailer == nil || a.hasher == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	if len(token) != 43 {
		return nil, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	if len(newPassword) > a.maxBytes {
		// Sign-in rejects longer input, whatever its normal form.
		return nil, reject(ErrInvalidInput, CodePasswordTooLong)
	}
	// Check the token before the costly hash and breach check, so that
	// guessed tokens cost little. ResetWithToken checks it again.
	tokenHash := pendingHash(token)
	switch _, err := a.core.FlowToken(ctx, t.id, tokenHash, "reset", a.now()); {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	case err != nil:
		return nil, fmt.Errorf("authent: reading reset token: %w", err)
	}
	hash, err := a.policy.Hash(ctx, a.hasher, newPassword)
	if err != nil {
		return nil, policyError(err)
	}
	id, err := a.core.ResetWithToken(ctx, t.id, tokenHash, hash, a.now())
	if errors.Is(err, core.ErrNotFound) {
		return nil, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	if err != nil {
		return nil, fmt.Errorf("authent: resetting password: %w", err)
	}
	if err = t.sessions.RevokeAll(ctx, id); err != nil {
		return nil, fmt.Errorf("authent: revoking sessions after reset: %w", err)
	}
	user, err := a.core.Identity(ctx, t.id, id)
	if err != nil {
		return nil, err
	}
	if user.Disabled {
		return nil, reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	mfa, err := t.secondFactorResult(ctx, id, mfaState{Method: authn.MethodPassword})
	if err != nil {
		return nil, err
	}
	if mfa != nil {
		return mfa, nil
	}
	return t.issue(ctx, id, authn.MethodPassword)
}

// VerifyEmail consumes a verification token once.
func (t *Tenant) VerifyEmail(ctx context.Context, token string) error {
	if err := t.usable(); err != nil {
		return err
	}
	if t.a.mailer == nil {
		return reject(ErrInvalidInput, CodeMethodDisabled)
	}
	if len(token) != 43 {
		return reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	err := t.a.core.VerifyWithToken(ctx, t.id, pendingHash(token), t.a.now())
	if errors.Is(err, core.ErrNotFound) {
		return reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	if err != nil {
		return fmt.Errorf("authent: verifying email: %w", err)
	}
	return nil
}
