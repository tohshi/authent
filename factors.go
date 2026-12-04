package authent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
)

// Factors are the ways a user signs in.
type Factors struct {
	// Password reports whether the user has a password.
	Password bool
	// TOTP reports whether the user has a TOTP key.
	TOTP bool
	// RecoveryCodes is how many unused recovery codes the user has.
	RecoveryCodes int
	// Passkeys are the user's passkeys, oldest first.
	Passkeys []Passkey
	// Links are the user's linked accounts, oldest first.
	Links []Link
}

// Passkey is a registered passkey.
type Passkey struct {
	// ID is the credential ID in unpadded base64url, as browsers show it.
	ID string
	// Name is the name the user gave it, or empty.
	Name string
	// CreatedAt is when it was registered. It is zero for passkeys
	// registered before authent recorded it.
	CreatedAt time.Time
	// Synced reports whether the passkey can be synced between devices.
	Synced bool
}

// Factors returns the factors of the owner of sessionToken.
func (t *Tenant) Factors(ctx context.Context, sessionToken string) (*Factors, error) {
	o := t.observe(OpListFactors)
	s, err := t.session(ctx, sessionToken, t.observe(OpSession))
	if err != nil {
		return nil, o.done(ctx, "", err)
	}
	out, err := t.factors(ctx, s.Subject)
	return out, o.done(ctx, s.Subject, err)
}

// Factors returns the factors of user id. An unknown user fails with
// CodeUserNotFound.
func (u *Users) Factors(ctx context.Context, id string) (*Factors, error) {
	o := u.t.observe(OpListUserFactors)
	subject, err := u.sessionSubject(ctx, id)
	if err != nil {
		return nil, o.done(ctx, "", err)
	}
	out, err := u.t.factors(ctx, subject)
	return out, o.done(ctx, subject, err)
}

func (t *Tenant) factors(ctx context.Context, subject string) (*Factors, error) {
	c := t.a.core
	out := &Factors{}
	switch _, err := c.Password(ctx, t.id, subject); {
	case err == nil:
		out.Password = true
	case !errors.Is(err, core.ErrNotFound):
		return nil, fmt.Errorf("authent: loading password: %w", err)
	}
	switch _, err := c.TOTP(ctx, t.id, subject); {
	case err == nil:
		out.TOTP = true
	case !errors.Is(err, core.ErrNotFound):
		return nil, fmt.Errorf("authent: loading TOTP key: %w", err)
	}
	if out.TOTP {
		n, err := c.RecoveryCodes(ctx, t.id, subject)
		if err != nil {
			return nil, fmt.Errorf("authent: counting recovery codes: %w", err)
		}
		out.RecoveryCodes = n
	}
	creds, err := c.ListPasskeys(ctx, t.id, subject)
	if err != nil {
		return nil, fmt.Errorf("authent: listing passkeys: %w", err)
	}
	for _, cred := range creds {
		out.Passkeys = append(out.Passkeys, Passkey{
			ID:        base64.RawURLEncoding.EncodeToString(cred.ID),
			Name:      cred.Name,
			CreatedAt: cred.CreatedAt,
			Synced:    cred.BackupEligible,
		})
	}
	slices.SortStableFunc(out.Passkeys, func(a, b Passkey) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	links, err := c.Links(ctx, t.id, subject)
	if err != nil {
		return nil, fmt.Errorf("authent: listing links: %w", err)
	}
	for _, l := range links {
		out.Links = append(out.Links, Link(l))
	}
	return out, nil
}

// passkeyID decodes the ID of a Passkey, or fails with
// CodeFactorNotFound.
func passkeyID(id string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(raw) == 0 {
		return nil, reject(ErrNotFound, CodeFactorNotFound)
	}
	return raw, nil
}

// maxPasskeyName is the longest passkey name, in characters.
const maxPasskeyName = 64

// checkPasskeyName fails with CodeInvalidPasskeyName unless name is valid
// UTF-8 of at most 64 characters without control characters.
func checkPasskeyName(name string) error {
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxPasskeyName ||
		slices.ContainsFunc([]rune(name), unicode.IsControl) {
		return reject(ErrInvalidInput, CodeInvalidPasskeyName)
	}
	return nil
}

// RenamePasskey sets the name of a passkey of the owner of sessionToken,
// which shows in Factors. An empty name removes it. A passkey that the
// user does not have fails with CodeFactorNotFound.
func (t *Tenant) RenamePasskey(ctx context.Context, sessionToken, passkey, name string) error {
	o := t.observe(OpRenamePasskey)
	subject, err := t.renamePasskey(ctx, sessionToken, passkey, name)
	return o.done(ctx, subject, err)
}

func (t *Tenant) renamePasskey(ctx context.Context, token, passkey, name string) (string, error) {
	if err := t.usable(); err != nil {
		return "", err
	}
	if err := checkPasskeyName(name); err != nil {
		return "", err
	}
	var s *Session
	var err error
	if _, configured := t.policy.Reauthentication[ReauthenticateRenamePasskey]; configured {
		s, err = t.recentSession(ctx, token, ReauthenticateRenamePasskey)
	} else {
		s, err = t.session(ctx, token, t.observe(OpSession))
	}
	if err != nil {
		return "", err
	}
	id, err := passkeyID(passkey)
	if err != nil {
		return "", err
	}
	switch err := t.a.core.RenamePasskey(ctx, t.id, s.Subject, id, name); {
	case errors.Is(err, core.ErrNotFound):
		return "", reject(ErrNotFound, CodeFactorNotFound)
	case err != nil:
		return "", fmt.Errorf("authent: renaming passkey: %w", err)
	}
	return s.Subject, nil
}

// RemovePasskey removes a passkey of the owner of sessionToken. The
// session must be recent (see BeginTOTP). A passkey that the user does
// not have fails with CodeFactorNotFound, and the user's last password,
// passkey or linked account with CodeLastSignInMethod. With a Mailer, the
// user gets a MailFactorRemoved notice.
func (t *Tenant) RemovePasskey(ctx context.Context, sessionToken, passkey string) error {
	o := t.observe(OpRemovePasskey)
	subject, err := t.removePasskey(ctx, sessionToken, passkey)
	return o.done(ctx, subject, err)
}

func (t *Tenant) removePasskey(ctx context.Context, token, passkey string) (string, error) {
	if err := t.usable(); err != nil {
		return "", err
	}
	s, err := t.recentSession(ctx, token, ReauthenticateRemovePasskey)
	if err != nil {
		return "", err
	}
	id, err := passkeyID(passkey)
	if err != nil {
		return "", err
	}
	switch err := t.a.core.RemovePasskey(ctx, t.id, s.Subject, id); {
	case errors.Is(err, core.ErrNotFound):
		return "", reject(ErrNotFound, CodeFactorNotFound)
	case errors.Is(err, core.ErrLastSignIn):
		return "", reject(ErrConflict, CodeLastSignInMethod)
	case err != nil:
		return "", fmt.Errorf("authent: removing passkey: %w", err)
	}
	t.notify(ctx, s.Subject, "", MailFactorRemoved, FactorPasskey)
	return s.Subject, nil
}

// RemoveTOTP removes the TOTP key and the recovery codes of the owner of
// sessionToken. The session must be recent (see BeginTOTP), which for a
// user with a TOTP key means a second factor. A user without a TOTP key
// fails with CodeFactorNotFound. With a Mailer, the user gets a
// MailFactorRemoved notice.
func (t *Tenant) RemoveTOTP(ctx context.Context, sessionToken string) error {
	o := t.observe(OpRemoveTOTP)
	subject, err := t.removeTOTP(ctx, sessionToken)
	return o.done(ctx, subject, err)
}

func (t *Tenant) removeTOTP(ctx context.Context, token string) (string, error) {
	if err := t.usable(); err != nil {
		return "", err
	}
	s, err := t.recentSession(ctx, token, ReauthenticateRemoveTOTP)
	if err != nil {
		return "", err
	}
	switch err := t.a.core.RemoveTOTP(ctx, t.id, s.Subject); {
	case errors.Is(err, core.ErrNotFound):
		return "", reject(ErrNotFound, CodeFactorNotFound)
	case err != nil:
		return "", fmt.Errorf("authent: removing TOTP key: %w", err)
	}
	t.notify(ctx, s.Subject, "", MailFactorRemoved, FactorTOTP)
	return s.Subject, nil
}

// RegenerateRecoveryCodes replaces the recovery codes of the owner of
// sessionToken with ten new ones, which must be shown once. The session
// must be recent (see BeginTOTP). A user without a TOTP key fails with
// CodeFactorNotFound. With a Mailer, the user gets a MailFactorAdded
// notice.
func (t *Tenant) RegenerateRecoveryCodes(ctx context.Context, sessionToken string) ([]string, error) {
	o := t.observe(OpRegenerateRecovery)
	codes, subject, err := t.regenerateRecoveryCodes(ctx, sessionToken)
	return codes, o.done(ctx, subject, err)
}

func (t *Tenant) regenerateRecoveryCodes(ctx context.Context, token string) ([]string, string, error) {
	if err := t.usable(); err != nil {
		return nil, "", err
	}
	if !t.policy.totpEnabled {
		return nil, "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	s, err := t.recentSession(ctx, token, ReauthenticateRegenerateRecoveryCodes)
	if err != nil {
		return nil, "", err
	}
	codes, hashes, err := totp.GenerateRecoveryCodes(10)
	if err != nil {
		return nil, "", err
	}
	switch err := t.a.core.ReplaceRecovery(ctx, t.id, s.Subject, hashes); {
	case errors.Is(err, core.ErrNotFound):
		return nil, "", reject(ErrNotFound, CodeFactorNotFound)
	case err != nil:
		return nil, "", fmt.Errorf("authent: replacing recovery codes: %w", err)
	}
	t.notify(ctx, s.Subject, "", MailFactorAdded, FactorRecovery)
	return codes, s.Subject, nil
}

// RemoveFactors removes the TOTP key, the recovery codes and the passkeys
// of user id, and ends their sessions, so that support can help a user
// who lost them. The user signs in with a password or a linked account
// and may enroll again. It sends no mail. An unknown user fails with
// CodeUserNotFound.
func (u *Users) RemoveFactors(ctx context.Context, id string) error {
	ctx = adminOperation(ctx, "support")
	o := u.t.observe(OpRemoveUserFactors)
	subject, err := u.sessionSubject(ctx, id)
	if err == nil {
		err = u.t.a.core.RemoveFactors(ctx, u.t.id, subject)
		switch {
		case errors.Is(err, core.ErrNotFound):
			err = reject(ErrNotFound, CodeUserNotFound)
		case err != nil:
			err = fmt.Errorf("authent: removing factors: %w", err)
		default:
			err = u.t.revokeAll(ctx, subject)
		}
	}
	return o.done(ctx, subject, err)
}

// RequirePasswordReset removes the password of user id and ends their
// sessions. The user can no longer sign in with a password until they
// set a new one with RequestPasswordReset and ResetPassword; their
// passkeys and linked accounts still sign them in. Use it after a
// password leak, or with RemoveFactors to recover an account. It sends no
// mail. An unknown user fails with CodeUserNotFound.
func (u *Users) RequirePasswordReset(ctx context.Context, id string) error {
	ctx = adminOperation(ctx, "support")
	o := u.t.observe(OpRequirePasswordReset)
	subject, err := u.sessionSubject(ctx, id)
	if err == nil {
		err = u.t.a.core.RemovePassword(u.t.passwordHistory(adminWrite(ctx, AdminRequirePasswordReset, subject), nil), u.t.id, subject)
		switch {
		case errors.Is(err, core.ErrNotFound):
			err = reject(ErrNotFound, CodeUserNotFound)
		case err != nil:
			err = fmt.Errorf("authent: removing password: %w", err)
		default:
			err = u.t.revokeAll(ctx, subject)
		}
	}
	return o.done(ctx, subject, err)
}
