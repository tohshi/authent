package authent

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/tohshi/authent/internal/core"
)

// LegacyAccount is the result of verifying credentials with
// Hooks.MigratePassword. Valid attests that the credentials belong to an
// active account of the requested tenant. Set EmailVerified only if the
// legacy system established ownership of the address.
type LegacyAccount struct {
	Valid         bool
	EmailVerified bool
}

func (t *Tenant) verifyLegacyPassword(ctx context.Context, in Password) LegacyAccount {
	if in.Password == "" || !utf8.ValidString(in.Password) || ctx.Err() != nil {
		return LegacyAccount{}
	}
	account, err := t.a.hooks.MigratePassword(ctx, t.id, in)
	if err != nil || ctx.Err() != nil {
		return LegacyAccount{}
	}
	return account
}

func (t *Tenant) migratePassword(ctx context.Context, in Password, code Code, rejected error) (string, Code, error) {
	account := t.verifyLegacyPassword(ctx, in)
	if !account.Valid || !t.allowSignUp(ctx, in.Email, account.EmailVerified) {
		return "", code, rejected
	}
	if err := t.checkPasswordCompromise(ctx, "", "", in.Password); err != nil {
		return "", code, err
	}
	a := t.a
	hash, err := t.policy.hasher.Hash(ctx, in.Password)
	if err != nil {
		return "", "", fmt.Errorf("authent: hashing migrated password: %w", err)
	}
	id, err := a.core.CreateIdentity(ctx, t.id, core.NewIdentity{Email: in.Email, EmailVerified: account.EmailVerified}, hash, a.coreHooks())
	switch {
	case errors.Is(err, core.ErrExists):
		// A racing migration may have created the user. An existing
		// account can only be signed in with its local credentials.
		return t.authenticatePassword(ctx, in)
	case err != nil:
		return "", "", fmt.Errorf("authent: creating migrated user: %w", err)
	}
	if err := a.ephemeral.DeleteSessions(ctx, t.id, id.ID); err != nil {
		return "", "", fmt.Errorf("authent: clearing sessions of migrated user: %w", err)
	}
	if t.policy.verifiedEmail && !id.EmailVerified {
		return "", "", reject(ErrUnauthenticated, CodeEmailNotVerified)
	}
	return id.ID, "", nil
}
