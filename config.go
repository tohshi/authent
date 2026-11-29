package authent

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/password"
	"github.com/tohshi/authent/store"
)

// Config configures authent. Settings of a tenant, such as its session
// policy, are in TenantSettings. The zero value of every optional field
// is a safe default.
type Config struct {
	// Store keeps users and their credentials. It is required. Use
	// sqlstore.New, or NewMemoryStore for tests and development.
	Store Store
	// Ephemeral, if set, keeps sessions and other short-lived data instead
	// of Store.
	Ephemeral store.Store
	// Password enables sign-up and sign-in with a password. Nil disables
	// passwords.
	Password *PasswordPolicy
	// TOTP enables authenticator-app codes and recovery codes.
	TOTP *TOTPPolicy
	// Mailer sends single-use password reset and verification tokens.
	Mailer  Mailer
	Passkey *PasskeyPolicy
	// Hooks let the application take part in flows.
	Hooks Hooks
	// Observer, if set, receives an Event for every flow.
	Observer Observer
	// Tenant holds the settings of the default tenant. Nil uses the
	// defaults.
	Tenant *TenantSettings

	// Tests can make hashing cheap and move the clock.
	argon2 *password.Params
	now    func() time.Time
}

// Store keeps the durable data of authent: users and their credentials,
// and by default sessions. Use sqlstore.New, or NewMemoryStore for tests
// and development.
//
// Its methods are internal to authent and change between versions, so it
// cannot be implemented outside this module. Only the ephemeral part can
// be replaced, with Config.Ephemeral.
type Store = core.Store

// DefaultTenantID is the ID of the default tenant, the one Auth.Default
// returns. Rows that belong to it, such as users, carry this tenant ID.
const DefaultTenantID = "default"

// TenantSettings are the settings of a tenant.
type TenantSettings struct {
	Session SessionPolicy
}

// SessionPolicy sets how long sessions last.
type SessionPolicy struct {
	// IdleTimeout is how long a session survives without activity. The
	// default is 30 minutes.
	IdleTimeout time.Duration
	// AbsoluteTimeout is the longest a session lasts regardless of
	// activity. The default is 24 hours.
	AbsoluteTimeout time.Duration
}

const (
	defaultIdleTimeout     = 30 * time.Minute
	defaultAbsoluteTimeout = 24 * time.Hour
)

// PasswordPolicy configures passwords. The zero value follows NIST SP
// 800-63B for a password used as a single factor. New passwords are hashed
// with Argon2id using the second recommended option of RFC 9106 (64 MiB, 3
// passes, 4 lanes).
type PasswordPolicy struct {
	// MinLength is the fewest Unicode code points a new password may
	// have, after NFC normalization. The default is 15; it may not be less
	// than 8.
	MinLength int
	// MaxLength is the most code points a password may have. The default
	// is 1024.
	MaxLength int
	// Blocklist rejects new passwords that equal one of its entries, after
	// NFC normalization. Substrings are not rejected.
	Blocklist []string
	// Breaches, if set, rejects new passwords found in breach data, such
	// as with PwnedPasswords. A failed check fails the request; it is
	// never taken as a clean result.
	Breaches BreachChecker
	// Pepper, if set, is a server-side secret that new hashes are keyed
	// with, so that a leaked database alone does not allow offline
	// guessing.
	Pepper *Pepper
	// RetiredPeppers verify existing hashes only. A hash keyed with one
	// is replaced after the next successful sign-in.
	RetiredPeppers []Pepper
}

// TOTPPolicy enables TOTP. Issuer is shown in the otpauth URI; it defaults
// to "authent". A configured HTTP limiter is strongly recommended.
type TOTPPolicy struct{ Issuer string }

// PasskeyPolicy configures the relying party for this single-tenant stage.
type PasskeyPolicy struct {
	RPID    string
	RPName  string
	Origins []string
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
	// InsertUser, if set, creates the row of a new user instead of
	// authent, for example to fill application columns or to go through
	// an ORM. It must write the email and verification state it is given
	// and return the ID of the new row.
	InsertUser func(ctx context.Context, tx DBTX, u NewUser) (id string, err error)
	// UserCreated, if set, is called after a user and its credentials are
	// written, for example to create the user's profile.
	UserCreated func(ctx context.Context, tx DBTX, u User) error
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
}

// DBTX is the part of *sql.DB and *sql.Tx that hooks use.
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}
