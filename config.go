package authent

import (
	"context"
	"net/http"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/password"
	"github.com/tohshi/authent/rebac"
	"github.com/tohshi/authent/store"
)

// Config configures authent. Settings of a tenant, such as its session
// policy, are in TenantSettings: those of the default tenant in
// Config.Tenant, and those of other tenants in the Store. The zero value
// of every optional field is a safe default.
type Config struct {
	// Store keeps users and their credentials. It is required. Use
	// sqlstore.New, or NewMemoryStore for tests and development.
	Store Store
	// Ephemeral, if set, keeps sessions and other short-lived data instead
	// of Store.
	Ephemeral store.Store
	// Password enables passwords. Self-service sign-up also needs Mailer.
	Password *PasswordPolicy
	// PasswordBreachChecker is the checker for tenants that opt in with
	// TenantPolicy.RequireBreachCheck. Password.Breaches is inherited by default.
	PasswordBreachChecker BreachChecker
	// Secrets encrypts the secrets that authent stores, such as TOTP
	// keys. It is required with TOTP. Use AESGCM.
	Secrets Secrets
	// TOTP enables authenticator-app codes and recovery codes.
	TOTP *TOTPPolicy
	// Mailer sends single-use password reset and verification tokens.
	// It is required for self-service sign-up.
	Mailer Mailer
	// RememberDeviceKey signs remembered-device and browser recognition tokens.
	// Use at least 32 random bytes, shared by every instance. Rotation ends trust.
	RememberDeviceKey []byte
	// Passkey enables passkeys, in tenants that have origins.
	Passkey *PasskeyPolicy
	// HTTPClient sends the requests to social login providers:
	// discovery, token, key set, UserInfo and GitHub API requests. The
	// issuer of an OpenID Provider is tenant data, which a tenant
	// administrator may choose, so the default client connects only to
	// public IP addresses, uses no proxy, follows redirects only within
	// the origin of a request, and times out after 10 seconds. A client
	// set here is trusted to make these decisions itself: set one to
	// reach an identity provider on a private network or through a
	// proxy, and restrict it if tenant administrators are less trusted
	// than the operator.
	HTTPClient *http.Client
	// ClientMetadataHTTPClient overrides the HTTPS client for Client ID
	// Metadata Documents. A custom non-http.Transport RoundTripper is
	// trusted to connect only to public addresses. Redirects are refused.
	ClientMetadataHTTPClient *http.Client
	// Hooks let the application take part in flows.
	Hooks Hooks
	// SignInChallenge adds an application verification step to password
	// sign-in. It requires Password and a PendingStore.
	SignInChallenge *SignInChallengePolicy
	// Observer, if set, receives an Event for every flow.
	Observer Observer
	// ReBAC enables relationship-based authorization. The schema applies
	// to every tenant. A signed-in user's subject has type "user".
	ReBAC *rebac.Schema
	// Organizations enables organizations within tenants. It requires
	// ReBAC; see OrganizationPolicy.
	Organizations *OrganizationPolicy
	// APIKeys enables API keys for users and, with Organizations, for
	// organizations.
	APIKeys *APIKeyPolicy
	// Resolver looks up the TXT records that verify the domains of
	// organizations. The default is net.DefaultResolver.
	Resolver Resolver
	// SecurityPolicy controls defaults and bounds for tenant authentication policy.
	SecurityPolicy SecurityPolicy
	// Tenant holds the settings of the default tenant. Nil uses the
	// defaults. They are not stored, and Tenant.UpdateSettings cannot
	// change them.
	Tenant *TenantSettings
	// SAMLIdentityProviders enables outbound SAML SSO for the listed tenant IDs.
	// It requires a PendingStore shared by all instances serving the IdP.
	SAMLIdentityProviders map[string]SAMLIdentityProvider

	// Tests can make hashing cheap and move the clock, and serve GitHub.
	argon2               *password.Params
	now                  func() time.Time
	githubWeb, githubAPI string
}

// Store keeps the durable data of authent: users and their credentials,
// and by default sessions. Use sqlstore.New, or NewMemoryStore for tests
// and development.
//
// Its methods are internal to authent and change between versions, so it
// cannot be implemented outside this module. Only the ephemeral part can
// be replaced, with Config.Ephemeral.
type Store = core.Store

// PasswordPolicy configures passwords. A password-enabled deployment must
// provide a blocklist or breach checker. New passwords are hashed
// with Argon2id using the second recommended option of RFC 9106 (64 MiB, 3
// passes, 4 lanes).
type PasswordPolicy struct {
	// MinLength is the fewest Unicode code points a new password may
	// have, after NFC normalization. The default is 15; it may not be less
	// than 8.
	MinLength int
	// MaxLength is the most code points a new password may have. The default
	// is 1024 and values below 64 are rejected.
	MaxLength int
	// VerificationMaxBytes bounds password verification independently of
	// the rules for new passwords. It defaults to four times the larger
	// of MaxLength and 1024, and must accommodate four bytes per code
	// point of MaxLength. Keep this bound when lowering MaxLength if
	// users may have longer existing passwords.
	VerificationMaxBytes int
	// Blocklist rejects new passwords that equal one of its entries, after
	// NFC normalization. Substrings are not rejected.
	Blocklist []string
	// Breaches, if set, rejects new passwords found in breach data, such
	// as with PwnedPasswords. A failed check rejects the request by default.
	Breaches BreachChecker
	// Context, if set, supplies whole-password candidates for a normalized
	// email. It receives only the address supplied for the operation, which
	// may be unverified. Its results must not depend on whether an account
	// exists. The callback must be safe for concurrent use.
	Context func(email string) PasswordContext
	// ResetCompromised checks Breaches after successful password verification
	// at sign-in and step-up. A confirmed match removes that credential and
	// revokes sessions. An unavailable checker rejects password sign-in and
	// step-up without removing the credential by default.
	ResetCompromised bool
	// History retains this many previous password hashes and rejects reuse
	// of them or the current password. Zero disables history. The maximum is 5.
	History int
	// Pepper, if set, is a server-side secret that new hashes are keyed
	// with, so that a leaked database alone does not allow offline
	// guessing.
	Pepper *Pepper
	// RetiredPeppers verify existing hashes only. A hash keyed with one
	// is replaced after the next successful sign-in.
	RetiredPeppers []Pepper
}

// TOTPPolicy enables TOTP. It requires Config.Secrets, which encrypts the
// keys of users. Authenticator apps show the TenantSettings.Name of the
// tenant, or "authent" for a tenant without one.
type TOTPPolicy struct{}

// PasskeyPolicy enables passkeys. Each tenant names its relying party
// with TenantSettings.Origins and RPID; a tenant without origins has no
// passkeys.
type PasskeyPolicy struct {
	// Attestation profiles can be selected by name in TenantPolicy.
	Attestation map[string]PasskeyAttestation
}

// Pepper is a server-side secret for password hashes.
type Pepper struct {
	// ID is recorded in each hash so that the pepper can be rotated. It is
	// 1 to 16 ASCII letters or digits.
	ID string
	// Key is at least 32 bytes long.
	Key []byte
}

// BreachChecker reports whether a complete password occurs in breach data.
// It must return an error if the check cannot be completed.
type BreachChecker interface {
	Breached(ctx context.Context, password string) (bool, error)
}

// PwnedPasswords returns a BreachChecker that uses the range API of Have I
// Been Pwned. Only the first five hex digits of the SHA-1 digest of a
// password leave the process. If client is nil, requests time out after
// five seconds.
func PwnedPasswords(client *http.Client) BreachChecker {
	return password.NewPwnedPasswordsChecker(client)
}

// Hooks let the application take part in flows. Hooks that receive a DBTX
// run inside authent's transaction: an error from them aborts the flow and
// rolls back what it wrote. Use the DBTX, not another connection, for
// writes that must commit with it. With NewMemoryStore, the DBTX is nil.
type Hooks struct {
	// BeforeSignUp decides whether a self-service registration may proceed.
	// Password sign-up acknowledges a denial with StepVerifyEmail, just
	// like other valid requests, without looking up the account. Other
	// registration flows report a denial after checking the email proof
	// or identity-provider response. The hook may run concurrently.
	BeforeSignUp func(ctx context.Context, user NewUser) bool
	// BeforeSignIn runs after the first credential is checked and before
	// prompting for any second factor or issuing a session. It has no
	// effect on step-up or password recovery.
	BeforeSignIn func(ctx context.Context, attempt SignInAttempt) bool
	// Claims adds application claims to ID tokens, access tokens and
	// UserInfo. An error or reserved claim aborts issuance.
	Claims func(ctx context.Context, request ClaimsRequest) (map[string]any, error)
	// MigratePassword verifies credentials against a legacy system when
	// password sign-in cannot authenticate them locally. See LegacyAccount.
	MigratePassword func(ctx context.Context, tenant string, credentials Password) (LegacyAccount, error)

	// InsertUser, if set, creates the row of a new user instead of
	// authent, for example to fill application columns or to go through
	// an ORM. It must write the email and verification state it is given
	// and return the ID of the new row. sqlstore reads the row back and
	// uses its ID as the database stores it, so an uppercase UUID becomes
	// lowercase on PostgreSQL; an ID that matches no row it wrote fails
	// the creation.
	InsertUser func(ctx context.Context, tx DBTX, u NewUser) (id string, err error)
	// UserCreated, if set, is called after a user and its credentials are
	// written, for example to create the user's profile.
	UserCreated func(ctx context.Context, tx DBTX, u User) error
	// InsertUserWithConnection is InsertUser for a portable SQL connection
	// or a native driver such as pgx. Set only one insert hook.
	InsertUserWithConnection func(ctx context.Context, tx SQLConnection, u NewUser) (id string, err error)
	// UserCreatedWithConnection is UserCreated for a portable SQL
	// connection or a native driver. Set only one creation hook.
	UserCreatedWithConnection func(ctx context.Context, tx SQLConnection, u User) error
}

// NewUser is a user about to be created.
type NewUser struct {
	Tenant string
	// Email is in normal form (see NormalizeEmail).
	Email         string
	EmailVerified bool
}

// User is a user as authent knows it. The application keeps the profile.
type User struct {
	Tenant        string
	ID            string
	Email         string
	EmailVerified bool
	// Disabled reports whether Users.SetDisabled suspended the user.
	Disabled bool
}

// DBTX is the part of *sql.DB and *sql.Tx that database/sql hooks use.
type DBTX = core.SQLDBTX

// SQLConnection is the transaction interface shared by native drivers
// and database/sql. Both row types provide Scan, and query results also
// provide Next, Err and Close.
type SQLConnection = core.Connection
