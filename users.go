package authent

import (
	"context"
	"errors"
	"fmt"

	"github.com/tohshi/authent/internal/core"
)

// Users manages the users of a tenant.
type Users struct {
	t *Tenant
}

// Users returns the user management of the tenant.
func (t *Tenant) Users() *Users { return &Users{t} }

// CreatePassword provisions an unverified password account and returns its
// ID. It requires Config.Password, enforces the password policy, and runs the
// user creation hooks. It does not issue a session or send a verification
// email. With a Mailer, use RequestEmailVerification to verify the address.
// Call this from trusted application code only. An address in use returns
// CodeAccountExists. Use Tenant.SignUp for self-service registration.
func (u *Users) CreatePassword(ctx context.Context, in SignUp) (string, error) {
	t := u.t
	o := t.observe(OpCreatePasswordUser)
	if err := t.usable(); err != nil {
		return "", o.done(ctx, "", err)
	}
	id, err := t.createPasswordUser(ctx, in)
	if errors.Is(err, core.ErrExists) {
		err = reject(ErrConflict, CodeAccountExists)
	}
	return id.ID, o.done(ctx, id.ID, err)
}

// SetDisabled suspends or enables a user. Suspension blocks sign-in and
// use of existing sessions. To end those sessions, call RevokeSessions.
// Suspension also ends the user's password reset and email verification
// tokens, so that enabling the user again does not revive a token mailed
// before; while the user is disabled, no new ones are mailed.
// With sqlstore, the users mapping must have a Disabled flag.
func (u *Users) SetDisabled(ctx context.Context, id string, disabled bool) error {
	o := u.t.observe(OpSetUserDisabled)
	err := u.t.a.core.SetIdentityDisabled(ctx, u.t.id, id, disabled)
	switch {
	case errors.Is(err, core.ErrNotFound):
		err = reject(ErrNotFound, CodeUserNotFound)
	case errors.Is(err, core.ErrNoDisabledFlag):
		err = reject(ErrInvalidInput, CodeMethodDisabled)
	case err != nil:
		err = fmt.Errorf("authent: setting user disabled flag: %w", err)
	}
	return o.done(ctx, id, err)
}

// ListSessions returns the user's unexpired sessions, oldest first.
// Each Session.ID identifies a session without exposing its token.
func (u *Users) ListSessions(ctx context.Context, id string) ([]Session, error) {
	o := u.t.observe(OpListUserSessions)
	subject, err := u.sessionSubject(ctx, id)
	if err != nil {
		return nil, o.done(ctx, "", err)
	}
	sessions, err := u.t.sessions.List(ctx, subject)
	if err != nil {
		return nil, o.done(ctx, "", err)
	}
	out := make([]Session, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, u.t.describeSession(s))
	}
	return out, o.done(ctx, subject, nil)
}

// RevokeSession ends the user's session with the supplied Session.ID.
// If the user exists, an unknown or foreign session ID has no effect.
func (u *Users) RevokeSession(ctx context.Context, id, sessionID string) error {
	o := u.t.observe(OpRevokeUserSession)
	subject, err := u.sessionSubject(ctx, id)
	if err == nil {
		err = u.revokeSession(ctx, subject, sessionID)
	}
	return o.done(ctx, subject, err)
}

func (u *Users) revokeSession(ctx context.Context, subject, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	sessions, err := u.t.sessions.List(ctx, subject)
	if err != nil {
		return err
	}
	// A session being rotated is briefly stored under both tokens; end
	// both. Rotation fails if its old record is deleted underneath it.
	for _, s := range sessions {
		if s.ID() == sessionID {
			if err := u.t.sessions.Revoke(ctx, subject, s.Handle()); err != nil {
				return err
			}
		}
	}
	return nil
}

// RevokeSessions ends all sessions of the user in this tenant.
func (u *Users) RevokeSessions(ctx context.Context, id string) error {
	o := u.t.observe(OpRevokeUserSessions)
	subject, err := u.sessionSubject(ctx, id)
	if err == nil {
		err = u.t.sessions.RevokeAll(ctx, subject)
	}
	return o.done(ctx, subject, err)
}

func (u *Users) sessionSubject(ctx context.Context, id string) (string, error) {
	user, err := u.t.a.core.Identity(ctx, u.t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return "", reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		return "", fmt.Errorf("authent: loading user: %w", err)
	default:
		return user.ID, nil
	}
}

// ImportPasswordHash sets the password of user id to an existing hash, for
// bringing users over from another system. It replaces any password the
// user has.
//
// It accepts Argon2id hashes in the PHC format (including those of
// authent), bcrypt ($2a$, $2b$ and $2y$), Werkzeug scrypt and Django
// PBKDF2-SHA256 hashes. A hash in another format, with costs above the
// limits authent verifies, or keyed with a pepper that the PasswordPolicy
// does not have fails with CodeInvalidPasswordHash. A hash other than a
// current Argon2id hash is only used to verify the password: the next
// successful sign-in replaces it.
//
// The cost limits admit the defaults of common systems: Argon2id with at
// most 1 GiB, 32 passes and 4 GiB of memory times passes; bcrypt cost 14;
// scrypt with N·r·p up to 2^22 and 256 MiB of memory; PBKDF2 with
// 2,000,000 iterations.
//
// The user must exist; otherwise it fails with CodeUserNotFound. To import
// many users in one transaction, pass a context from sqlstore.WithTx.
func (u *Users) ImportPasswordHash(ctx context.Context, id, hash string) error {
	o := u.t.observe(OpImportPasswordHash)
	err := u.importPasswordHash(ctx, id, hash)
	return o.done(ctx, id, err)
}

func (u *Users) importPasswordHash(ctx context.Context, id, hash string) error {
	a := u.t.a
	if a.hasher == nil {
		return reject(ErrInvalidInput, CodeMethodDisabled)
	}
	if _, err := a.hasher.NeedsRehash(hash); err != nil {
		return &Error{Code: CodeInvalidPasswordHash, Kind: ErrInvalidInput, Err: err}
	}
	err := a.core.SetPassword(ctx, u.t.id, id, hash)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		return fmt.Errorf("authent: importing password hash: %w", err)
	}
	return nil
}

// Delete removes the user, their authent credentials, and all live tuples
// that refer to them. With sqlstore.WithTx, the deletion commits with the
// application's writes. An unknown user fails with CodeUserNotFound.
func (u *Users) Delete(ctx context.Context, id string) error {
	o := u.t.observe(OpDeleteUser)
	err := u.t.a.core.DeleteIdentity(ctx, u.t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound):
		err = reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		err = fmt.Errorf("authent: deleting user: %w", err)
	}
	return o.done(ctx, id, err)
}
