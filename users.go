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
