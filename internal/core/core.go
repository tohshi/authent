// Package core defines the store that holds the durable data of authent:
// tenants, identities and their credentials. Unlike the ephemeral store,
// it is internal, so that its operations can grow with authent without
// breaking outside implementations. sqlstore and memorystore implement it,
// and coretest checks them.
//
// Every operation is scoped to a tenant. Emails are passed in normal form
// (see authent.NormalizeEmail); stores compare them byte by byte.
package core

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"

	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/internal/webauthn"
	"github.com/tohshi/authent/store"
)

var (
	// ErrNotFound is returned for an identity or credential that does not
	// exist in the tenant.
	ErrNotFound = errors.New("authent: not found")
	// ErrExists is returned when an identity with the same email already
	// exists in the tenant, or a tenant with the same ID or domain.
	ErrExists = errors.New("authent: already exists")
	// ErrDomainAmbiguous means multiple organizations have verified a domain.
	ErrDomainAmbiguous = errors.New("authent: ambiguous organization domain")
	// ErrNoDisabledFlag is returned when the store cannot record suspension.
	ErrNoDisabledFlag = errors.New("authent: no user disabled flag")
	// ErrLastSignIn is returned when removing a credential would leave
	// an identity without a password, a passkey or a link to sign in
	// with.
	ErrLastSignIn = errors.New("authent: last way to sign in")
)

// Tenant is a stored tenant. The default tenant is configured in code
// and never stored.
type Tenant struct {
	ID string
	// Domain is empty for a tenant without one. Domains are unique.
	Domain   string
	Disabled bool
	// Settings are the other settings, encoded by authent.
	Settings []byte
}

// TOTP is an enrolled TOTP key. Secret is the key sealed by authent; the
// store keeps it opaque.
type TOTP struct {
	Secret      []byte
	LastCounter uint64
}

// Identity is what authent needs to know about a user to make security
// decisions. The application keeps the profile.
type Identity struct {
	ID            string
	Email         string
	EmailVerified bool
	// Disabled is always false for stores that have no place to record it.
	Disabled bool
}

// NewIdentity is an identity to create.
type NewIdentity struct {
	Email         string
	EmailVerified bool
	// Passkey, if set, is the first passkey, stored in the same transaction.
	// Its subject is assigned from the created identity.
	Passkey *webauthn.Credential
	// Link, if set, links the new identity to an external account in the
	// same transaction.
	Link *Link
}

// Link connects an identity to an account at an external provider, such
// as a social login provider. The account is identified by the issuer of
// the provider and the subject the provider gives it; an account is
// linked to at most one identity of a tenant.
type Link struct {
	Issuer    string
	Subject   string
	CreatedAt time.Time
}

// Hooks let the application take part in creating an identity. Both run
// inside the transaction that creates it, with a ctx that carries the
// transaction. tx is the store's transaction handle, an sqlstore.DBTX, or
// nil for stores without one. An error from either aborts the creation.
type Hooks struct {
	// Insert, if set, creates the identity row instead of the store and
	// returns its ID.
	Insert func(ctx context.Context, tx any, tenant string, n NewIdentity) (string, error)
	// Created, if set, is called after the identity and its credentials
	// are written.
	Created func(ctx context.Context, tx any, tenant string, id Identity) error
}

// Store holds durable data. Implementations must be safe for concurrent
// use.
type Store interface {
	OAuthStore
	OrganizationStore
	AttemptStore
	SCIMStore
	APIKeyStore
	// CreateTenant stores a new tenant. It returns ErrExists if a tenant
	// has the same ID, or the same non-empty domain.
	CreateTenant(ctx context.Context, t Tenant) error
	// Tenant returns the tenant with the given ID or ErrNotFound.
	Tenant(ctx context.Context, id string) (Tenant, error)
	// TenantByDomain returns the tenant with the given non-empty domain
	// or ErrNotFound.
	TenantByDomain(ctx context.Context, domain string) (Tenant, error)
	// UpdateTenant replaces the stored tenant with the ID of t. It
	// returns ErrNotFound if there is none, and ErrExists if another
	// tenant has the domain of t.
	UpdateTenant(ctx context.Context, t Tenant) error

	// CreateIdentity creates an identity and, if passwordHash is not
	// empty, its password, and its link, in one transaction. It returns
	// ErrExists if the tenant has an identity with the same email, or if
	// the account of the link is linked already.
	CreateIdentity(ctx context.Context, tenant string, n NewIdentity, passwordHash string, h Hooks) (Identity, error)
	// Identity returns the identity with the given ID.
	Identity(ctx context.Context, tenant, id string) (Identity, error)
	// SetIdentityDisabled changes the identity's disabled flag. Disabling
	// also deletes the identity's flow tokens in the same transaction, even
	// if it was disabled already, so that no token mailed before survives
	// a later enabling. If the store has no disabled flag, it returns
	// ErrNoDisabledFlag.
	SetIdentityDisabled(ctx context.Context, tenant, id string, disabled bool) error
	// DeleteIdentity deletes an identity, its credentials and API keys,
	// the SCIM users that provisioned it, and its live relationships
	// atomically. It returns ErrNotFound if there is no such identity in
	// the tenant.
	DeleteIdentity(ctx context.Context, tenant, id string) error
	// Relationships returns the tuple store and revision history of tenant.
	Relationships(tenant string) RelationshipStore
	// PasswordByEmail returns the identity with the given email and its
	// password hash. It returns ErrNotFound if there is no such identity
	// or it has no password.
	PasswordByEmail(ctx context.Context, tenant, email string) (Identity, string, error)
	// SetPassword sets the password hash of an identity, replacing any
	// previous one. It returns ErrNotFound if the identity does not exist.
	SetPassword(ctx context.Context, tenant, id, hash string) error
	// ReplacePassword sets the password hash of an identity to hash if it
	// is still old. It reports whether it did. An empty old matches an
	// existing identity that has no password, so that a password is set
	// only once.
	ReplacePassword(ctx context.Context, tenant, id, old, hash string) (bool, error)
	// Password returns the password hash of an identity, or ErrNotFound
	// if the identity does not exist or has no password.
	Password(ctx context.Context, tenant, id string) (string, error)
	// PasswordHistory reads the current and previous hashes for an existing identity.
	PasswordHistory(ctx context.Context, tenant, id string) (current string, previous []string, err error)
	// RemovePassword deletes the password of an identity, if it has one.
	// It returns ErrNotFound if the identity does not exist.
	RemovePassword(ctx context.Context, tenant, id string) error
	// RemovePasswordIf removes the credential only if its hash is still old.
	RemovePasswordIf(ctx context.Context, tenant, id, old string) (bool, error)
	// ChangeEmail replaces the email of identity id with email, if it is
	// still old, and marks it verified. In the same transaction, it
	// deletes the identity's flow tokens, which were mailed to the old
	// address. It returns ErrNotFound if the identity does not exist or
	// its email is no longer old, and ErrExists if another identity of the
	// tenant has email.
	ChangeEmail(ctx context.Context, tenant, id, old, email string) error
	// ListIdentities returns identities of the tenant whose email starts
	// with prefix and sorts after after, in byte order of their emails,
	// at most limit of them. A store may also return rows whose email
	// starts with prefix in another case; the caller filters them.
	ListIdentities(ctx context.Context, tenant, prefix, after string, limit int) ([]Identity, error)
	// TOTP returns the enrolled key or ErrNotFound.
	TOTP(ctx context.Context, tenant, id string) (TOTP, error)
	// EnrollTOTP enrolls a sealed key and replaces the recovery codes in
	// one transaction. The counter is that of the confirmation code, so
	// that the code cannot be reused for sign-in. It returns ErrExists if
	// a key is enrolled, and ErrNotFound if the identity does not exist.
	EnrollTOTP(ctx context.Context, tenant, id string, k TOTP, hashes []totp.RecoveryCodeHash) error
	// AdvanceTOTP atomically accepts a strictly newer counter.
	AdvanceTOTP(ctx context.Context, tenant, id string, counter uint64) error
	// ReplaceRecovery replaces all unused recovery code hashes. It returns
	// ErrNotFound if the identity has no TOTP key, so that recovery codes
	// never outlive the key they belong to.
	ReplaceRecovery(ctx context.Context, tenant, id string, hashes []totp.RecoveryCodeHash) error
	// RecoveryCodes returns how many unused recovery codes an identity
	// has.
	RecoveryCodes(ctx context.Context, tenant, id string) (int, error)
	// RemoveTOTP deletes the TOTP key and the recovery codes of an
	// identity in one transaction. It returns ErrNotFound if there is no
	// key.
	RemoveTOTP(ctx context.Context, tenant, id string) error
	// RemoveFactors deletes the TOTP key, the recovery codes and the
	// passkeys of an identity in one transaction. It returns ErrNotFound
	// if the identity does not exist.
	RemoveFactors(ctx context.Context, tenant, id string) error
	// ConsumeRecovery atomically deletes one unused hash.
	ConsumeRecovery(ctx context.Context, tenant, id string, hash totp.RecoveryCodeHash) error
	// IdentityByEmail returns an identity whether or not it has a password.
	IdentityByEmail(ctx context.Context, tenant, email string) (Identity, error)
	// IssueToken stores a hash of a single-use reset or verification token.
	IssueToken(ctx context.Context, tenant, id, kind, hash string, expires time.Time) error
	// IssueSignUpToken stores a hash of a single-use verification token
	// that carries the password hash of a self-service sign-up. The
	// password is set only when the token verifies the email.
	IssueSignUpToken(ctx context.Context, tenant, id, hash, passwordHash string, expires time.Time) error
	// FlowToken returns the identity ID of an unexpired token of kind
	// without consuming it, or ErrNotFound.
	FlowToken(ctx context.Context, tenant, hash, kind string, now time.Time) (string, error)
	// ConsumeToken consumes a token and returns its current enabled, verified identity.
	ConsumeToken(ctx context.Context, tenant, hash, kind string, now time.Time) (Identity, error)
	// ResetWithToken atomically consumes a reset token, deletes the
	// other reset tokens of its identity, changes the password, marks the
	// email verified, and deletes the identity's sessions. If the email
	// was not verified, it also deletes the identity's links, which
	// whoever registered the address may have made. It returns
	// ErrNotFound for a token that is unknown, expired or already used.
	ResetWithToken(ctx context.Context, tenant, hash, newPasswordHash string, now time.Time) (string, error)
	// VerifyWithToken atomically consumes a verification token and marks
	// the email verified. An email that is already verified stays so, and
	// nothing else changes. If it was not, the identity's other
	// verification tokens and its links are deleted, as by ResetWithToken,
	// and the password hash of a sign-up token becomes the password.
	VerifyWithToken(ctx context.Context, tenant, hash string, now time.Time) error
	ListPasskeys(ctx context.Context, tenant, id string) ([]webauthn.Credential, error)
	Passkey(ctx context.Context, tenant string, credentialID []byte) (webauthn.Credential, error)
	SavePasskey(ctx context.Context, tenant string, c webauthn.Credential) error
	// UpdatePasskey atomically stores the new signature counter of a
	// passkey of c.Subject. A counter that is not 0 must exceed the stored
	// one, and 0 is accepted only while the stored one is 0; otherwise it
	// returns webauthn.ErrSignCount. An unknown passkey, or one of another
	// subject, is webauthn.ErrCredentialNotFound.
	UpdatePasskey(ctx context.Context, tenant string, c webauthn.Credential) error
	// RenamePasskey sets the name of a passkey of identity id. It returns
	// ErrNotFound for an unknown passkey or one of another identity.
	// UpdatePasskey keeps the name.
	RenamePasskey(ctx context.Context, tenant, id string, credentialID []byte, name string) error
	// RemovePasskey deletes a passkey of identity id. It returns
	// ErrNotFound for an unknown passkey or one of another identity, and
	// ErrLastSignIn, deleting nothing, if the identity would have no
	// password, passkey or link left. Concurrent removals cannot together
	// remove the last one.
	RemovePasskey(ctx context.Context, tenant, id string, credentialID []byte) error
	// IdentityByLink returns the identity linked to the account subject
	// at issuer, or ErrNotFound.
	IdentityByLink(ctx context.Context, tenant, issuer, subject string) (Identity, error)
	// AddLink links an external account to identity id. It returns
	// ErrExists if the account is linked to an identity of the tenant,
	// and ErrNotFound if the identity does not exist. A link to an
	// identity that no longer exists is replaced, here and in
	// CreateIdentity.
	AddLink(ctx context.Context, tenant, id string, l Link) error
	// Links returns the links of identity id, oldest first.
	Links(ctx context.Context, tenant, id string) ([]Link, error)
	// RemoveLink removes the link of identity id to the account subject
	// at issuer, or returns ErrNotFound. The ID must be as the store
	// returns it.
	RemoveLink(ctx context.Context, tenant, id, issuer, subject string) error
	// Ephemeral returns the ephemeral store kept in the same backend.
	Ephemeral() store.Store
}

// NewUUIDv7 returns a random UUID of version 7 (RFC 9562 §5.7) in its
// canonical text form. Its first 48 bits are the Unix time in
// milliseconds, so IDs created later sort later in most cases.
func NewUUIDv7() string {
	var u [16]byte
	rand.Read(u[6:])
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(time.Now().UnixMilli()))
	copy(u[:6], ms[2:])
	u[6] = u[6]&0x0f | 0x70
	u[8] = u[8]&0x3f | 0x80
	var b [36]byte
	hex.Encode(b[0:8], u[0:4])
	hex.Encode(b[9:13], u[4:6])
	hex.Encode(b[14:18], u[6:8])
	hex.Encode(b[19:23], u[8:10])
	hex.Encode(b[24:], u[10:])
	b[8], b[13], b[18], b[23] = '-', '-', '-', '-'
	return string(b[:])
}
