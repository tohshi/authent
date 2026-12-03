// Package sqlstore keeps the data of authent in a SQL database through
// database/sql. It works with PostgreSQL, MySQL and SQLite.
//
// The users table can be the application's own: Users names it and its
// columns, and authent reads and writes only the columns it needs. authent
// keeps everything else, such as password hashes and sessions, in tables
// of its own whose names start with Config.Prefix.
//
// sqlstore does not import a driver, and it never changes the schema. Open
// db with the driver of your choice, such as github.com/jackc/pgx/v5/stdlib,
// github.com/go-sql-driver/mysql or modernc.org/sqlite, add the statements
// of Store.Schema to your migrations, and call Store.Check at startup.
//
// With SQLite, open the database with a busy timeout and with transactions
// that take the write lock when they begin (for modernc.org/sqlite, the
// DSN parameters _pragma=busy_timeout(5000) and _txlock=immediate), so
// that concurrent writers wait for each other instead of failing.
package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/store"
)

// Dialect selects the SQL syntax a Store generates.
type Dialect int

const (
	Postgres Dialect = iota + 1
	// MySQL needs version 8.0 or later.
	MySQL
	// SQLite needs version 3.35 or later.
	SQLite
)

func (d Dialect) String() string {
	switch d {
	case Postgres:
		return "Postgres"
	case MySQL:
		return "MySQL"
	case SQLite:
		return "SQLite"
	}
	return "Dialect(" + strconv.Itoa(int(d)) + ")"
}

// DefaultPrefix starts the names of the tables authent keeps.
const DefaultPrefix = "authent_"

// Config configures a Store.
type Config struct {
	// Dialect is the SQL dialect of the database. It is required.
	Dialect Dialect
	// Users maps the users table. The zero value has authent keep its
	// own users table.
	Users Users
	// Prefix starts the names of authent's tables. The default is
	// DefaultPrefix.
	Prefix string
}

// Users maps the logical fields of a user to a table.
//
// authent identifies a user by tenant and ID, finds them by tenant and
// email, and reads whether their email is verified and whether they are
// disabled. The table must have a unique index on exactly the tenant and
// email columns. authent writes emails in normal form (see
// authent.NormalizeEmail) and assumes the email column holds nothing else:
// the application must not write other forms to it.
//
// Table names and column names are spliced into SQL statements, so they
// must consist of ASCII letters, digits and underscores and not start with
// a digit. They are quoted, which makes them case-sensitive in PostgreSQL:
// give them as the database stores them, usually in lowercase.
type Users struct {
	// Table is the application's users table, optionally qualified by a
	// schema ("auth.users"). If it is empty, authent keeps its own table,
	// named Prefix + "users", and the column fields below must be empty.
	Table string
	// TenantID is the column of the tenant ID, a text column. The default
	// is "tenant_id".
	TenantID string
	// ID is the column of the user's ID, unique within a tenant. The
	// default is "id".
	ID string
	// IDType is the type of the ID column. The default is UUID.
	IDType IDType
	// DatabaseID means the database assigns IDs, by a column default or
	// auto-increment. Otherwise NewID assigns them, or authent generates a
	// UUIDv7. A BigInt ID needs DatabaseID or NewID. With MySQL,
	// DatabaseID needs a BigInt AUTO_INCREMENT column.
	DatabaseID bool
	// NewID, if set, returns the ID of a new user.
	//
	// IDs must never be reused, not even those of deleted users: authent
	// keeps passwords and sessions by user ID.
	NewID func() (string, error)
	// Email is the column of the email address, a text column. The
	// default is "email".
	Email string
	// EmailVerified is the column that records whether the email address
	// is verified. The default is a boolean column "email_verified".
	EmailVerified Flag
	// Disabled is the column that records whether the user is disabled.
	// A disabled user can neither sign in nor use a session. If it is
	// empty, no user is ever disabled.
	Disabled Flag
}

// Flag maps a yes-or-no field to a column.
type Flag struct {
	// Column is the column name.
	Column string
	// Time means the column is a nullable timestamp, such as
	// "email_verified_at" or "deleted_at", that is set for yes and NULL
	// for no. Otherwise it is a boolean column, where NULL means no.
	Time bool
}

// IDType is the type of user IDs.
type IDType int

const (
	// UUID IDs are stored as uuid in PostgreSQL and as their 36-character
	// text form elsewhere.
	UUID IDType = iota
	// BigInt IDs are 64-bit integers.
	BigInt
	// Text IDs are strings of at most 255 bytes.
	Text
)

// Store keeps the data of authent in a SQL database. It implements
// authent.Store, and its sessions implement store.Store. It is safe for
// concurrent use.
type Store struct {
	db      Driver
	dialect Dialect
	users   users
	prefix  string
	newID   func() (string, error)
	now     func() time.Time
	stmt    statements
	rebac   relationshipStatements
}

var (
	_ core.Store  = (*Store)(nil)
	_ store.Store = (*Store)(nil)
)

// New returns a Store that keeps data in db. It checks c but does not
// touch the database; see Check.
func New(db *sql.DB, c Config) (*Store, error) {
	if db == nil {
		return nil, errors.New("sqlstore: nil *sql.DB")
	}
	return NewDriver(sqlDriver{SQLConnection: core.SQLConnection{SQLDBTX: db}, db: db}, c)
}

// NewDriver returns a Store backed by a native SQL execution adapter.
// Drivers must implement the semantics of c.Dialect.
func NewDriver(db Driver, c Config) (*Store, error) {
	if db == nil {
		return nil, errors.New("sqlstore: nil Driver")
	}
	if c.Dialect != Postgres && c.Dialect != MySQL && c.Dialect != SQLite {
		return nil, fmt.Errorf("sqlstore: unknown dialect %v", c.Dialect)
	}
	if c.Prefix == "" {
		c.Prefix = DefaultPrefix
	}
	// The longest derived name is the prefix with "sessions_subject_idx".
	if !validIdent(c.Prefix, 40) {
		return nil, fmt.Errorf("sqlstore: invalid table prefix %q", c.Prefix)
	}
	u, err := mapUsers(c.Users, c.Prefix)
	if err != nil {
		return nil, err
	}
	if c.Dialect == MySQL && u.databaseID && u.idType != BigInt {
		// MySQL has no RETURNING, and LastInsertId reports only an
		// auto-increment column.
		return nil, errors.New("sqlstore: with MySQL, Users.DatabaseID needs a BigInt auto-increment ID")
	}
	s := &Store{db: db, dialect: c.Dialect, users: u, prefix: c.Prefix, now: time.Now}
	switch {
	case c.Users.NewID != nil:
		s.newID = c.Users.NewID
	case !u.databaseID:
		s.newID = func() (string, error) { return core.NewUUIDv7(), nil }
	}
	s.stmt = s.buildStatements()
	s.rebac = s.buildRelationshipStatements()
	return s, nil
}

// users is a validated Users with defaults applied.
type users struct {
	managed       bool
	schema, table string
	tenant, id    string
	email         string
	verified      Flag
	disabled      Flag
	idType        IDType
	databaseID    bool
}

func mapUsers(u Users, prefix string) (users, error) {
	m := users{idType: u.IDType, databaseID: u.DatabaseID}
	if u.IDType != UUID && u.IDType != BigInt && u.IDType != Text {
		return m, fmt.Errorf("sqlstore: unknown ID type %d", u.IDType)
	}
	if u.IDType == BigInt && !u.DatabaseID && u.NewID == nil {
		return m, errors.New("sqlstore: a BigInt ID needs Users.DatabaseID or Users.NewID")
	}
	if u.DatabaseID && u.NewID != nil {
		return m, errors.New("sqlstore: Users.DatabaseID and Users.NewID are exclusive")
	}
	if u.Table == "" {
		if u.TenantID != "" || u.ID != "" || u.Email != "" || u.EmailVerified != (Flag{}) || u.Disabled != (Flag{}) {
			return m, errors.New("sqlstore: Users columns are set without Users.Table")
		}
		m.managed = true
		m.table = prefix + "users"
		u.Disabled = Flag{Column: "disabled"}
	} else {
		parts := strings.Split(u.Table, ".")
		switch {
		case len(parts) == 1 && validIdent(parts[0], 63):
			m.table = parts[0]
		case len(parts) == 2 && validIdent(parts[0], 63) && validIdent(parts[1], 63):
			m.schema, m.table = parts[0], parts[1]
		default:
			return m, fmt.Errorf("sqlstore: invalid users table %q", u.Table)
		}
	}
	or := func(s, def string) string {
		if s == "" {
			return def
		}
		return s
	}
	m.tenant, m.id, m.email = or(u.TenantID, "tenant_id"), or(u.ID, "id"), or(u.Email, "email")
	m.verified = u.EmailVerified
	if m.verified.Column == "" {
		if m.verified.Time {
			return m, errors.New("sqlstore: Users.EmailVerified has Time but no Column")
		}
		m.verified.Column = "email_verified"
	}
	m.disabled = u.Disabled
	if m.disabled.Column == "" && m.disabled.Time {
		return m, errors.New("sqlstore: Users.Disabled has Time but no Column")
	}
	cols := []string{m.tenant, m.id, m.email, m.verified.Column}
	if m.disabled.Column != "" {
		cols = append(cols, m.disabled.Column)
	}
	seen := map[string]bool{}
	for _, c := range cols {
		if !validIdent(c, 63) {
			return m, fmt.Errorf("sqlstore: invalid users column %q", c)
		}
		if seen[strings.ToLower(c)] {
			return m, fmt.Errorf("sqlstore: users column %q is mapped twice", c)
		}
		seen[strings.ToLower(c)] = true
	}
	return m, nil
}

// validIdent reports whether s is safe to splice into a statement as a
// quoted identifier.
func validIdent(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_'
		if !letter && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func (s *Store) quote(ident string) string {
	if s.dialect == MySQL {
		return "`" + ident + "`"
	}
	return `"` + ident + `"`
}

// usersTable returns the quoted, qualified name of the users table.
func (s *Store) usersTable() string {
	if s.users.schema != "" {
		return s.quote(s.users.schema) + "." + s.quote(s.users.table)
	}
	return s.quote(s.users.table)
}

// table returns the quoted name of one of authent's tables.
func (s *Store) table(name string) string { return s.quote(s.prefix + name) }

// rebind replaces the ? placeholders of q with the dialect's. Statements
// contain no string literals or identifiers with ?, so every ? is a
// placeholder.
func (s *Store) rebind(q string) string {
	if s.dialect != Postgres {
		return q
	}
	var b strings.Builder
	n := 0
	for _, r := range q {
		if r == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// conn returns the transaction in ctx, or the database.
func (s *Store) conn(ctx context.Context) Connection {
	if tx := txFrom(ctx); tx != nil {
		return tx
	}
	return s.db
}

// inTx runs fn in a new transaction that it commits if fn succeeds. In
// the transaction of ctx, it runs fn in a savepoint instead, so that a
// failure undoes the writes of fn, and only those, and leaves the
// transaction usable. fn receives a ctx that carries the transaction.
func (s *Store) inTx(ctx context.Context, fn func(ctx context.Context, tx Connection) error) error {
	if tx := txFrom(ctx); tx != nil {
		// A hook can call another Store operation in the same transaction.
		// In MySQL, reusing a savepoint name replaces the outer savepoint.
		name := "authent_op_" + strconv.FormatUint(savepoints.Add(1), 10)
		if _, err := tx.ExecContext(ctx, "SAVEPOINT "+name); err != nil {
			return fmt.Errorf("sqlstore: creating savepoint: %w", err)
		}
		if err := fn(ctx, tx); err != nil {
			// The operation context can be canceled while the caller's
			// transaction remains open and can still be committed.
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if _, rbErr := tx.ExecContext(cleanup, "ROLLBACK TO SAVEPOINT "+name); rbErr != nil {
				return errors.Join(err, fmt.Errorf("sqlstore: rolling back to savepoint: %w", rbErr))
			}
			_, _ = tx.ExecContext(cleanup, "RELEASE SAVEPOINT "+name)
			return err
		}
		if _, err := tx.ExecContext(ctx, "RELEASE SAVEPOINT "+name); err != nil {
			return fmt.Errorf("sqlstore: releasing savepoint: %w", err)
		}
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlstore: beginning transaction: %w", err)
	}
	defer rollback(ctx, tx)
	if err := fn(WithConnection(ctx, tx), tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("sqlstore: committing transaction: %w", err)
	}
	return nil
}

var savepoints atomic.Uint64

func unixNano(n int64) time.Time { return time.Unix(0, n) }
