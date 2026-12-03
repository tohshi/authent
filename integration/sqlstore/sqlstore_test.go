package sqlstore_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/integration/testenv"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/core/coretest"
	"github.com/tohshi/authent/sqlstore"
	"github.com/tohshi/authent/store"
	"github.com/tohshi/authent/storetest"
)

var ctx = context.Background()

type backend struct {
	name    string
	dialect sqlstore.Dialect
	open    func(testing.TB) *sql.DB
}

var backends = []backend{
	{"Postgres", sqlstore.Postgres, testenv.Postgres},
	{"MySQL", sqlstore.MySQL, testenv.MySQL},
	{"SQLite", sqlstore.SQLite, testenv.SQLite},
}

func forEach(t *testing.T, fn func(t *testing.T, b backend)) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) { fn(t, b) })
	}
}

// env is a database with names that no other test uses.
type env struct {
	b      backend
	db     *sql.DB
	prefix string
}

func newEnv(t *testing.T, b backend) *env {
	t.Helper()
	e := &env{b: b, db: b.open(t), prefix: "t" + strings.ToLower(rand.Text()[:10]) + "_"}
	t.Cleanup(func() {
		for _, name := range []string{"tenants", "users", "passwords", "sessions", "totp", "recovery_codes", "pending", "attempts", "flow_tokens", "passkeys", "links", "oauth", "account_events", "admin_audit_events", "admin_audit_state", "rebac_tuples", "rebac_revisions", "app_users", "profiles"} {
			e.db.Exec("DROP TABLE IF EXISTS " + e.prefix + name)
		}
	})
	return e
}

// sql rewrites ? placeholders for the backend.
func (e *env) sql(q string) string {
	if e.b.dialect != sqlstore.Postgres {
		return q
	}
	n := 0
	var out strings.Builder
	for _, r := range q {
		if r == '?' {
			n++
			out.WriteString("$" + strconv.Itoa(n))
			continue
		}
		out.WriteRune(r)
	}
	return out.String()
}

func (e *env) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := e.db.ExecContext(ctx, e.sql(strings.ReplaceAll(q, "@", e.prefix)), args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// store returns a Store for c, with the prefix of e, after creating its
// tables.
func (e *env) store(t *testing.T, c sqlstore.Config) *sqlstore.Store {
	t.Helper()
	c.Dialect, c.Prefix = e.b.dialect, e.prefix
	s, err := sqlstore.New(e.db, c)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the statements are idempotent
		for _, q := range s.Schema() {
			if _, err := e.db.ExecContext(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	return s
}

// appUsers creates an application users table with columns authent does
// not know about, a text ID, and timestamps for the flags.
func (e *env) appUsers(t *testing.T) sqlstore.Users {
	t.Helper()
	ts := map[sqlstore.Dialect]string{sqlstore.Postgres: "TIMESTAMPTZ", sqlstore.MySQL: "DATETIME(6)", sqlstore.SQLite: "TIMESTAMP"}[e.b.dialect]
	text := map[sqlstore.Dialect]string{sqlstore.Postgres: "TEXT", sqlstore.MySQL: "VARCHAR(255)", sqlstore.SQLite: "TEXT"}[e.b.dialect]
	e.exec(t, "CREATE TABLE @app_users (org "+text+" NOT NULL, uid "+text+" PRIMARY KEY, mail "+text+" NOT NULL, "+
		"verified_at "+ts+" NULL, deleted_at "+ts+" NULL, plan "+text+" NOT NULL DEFAULT 'free', UNIQUE (org, mail))")
	var n atomic.Int64
	return sqlstore.Users{
		Table: e.prefix + "app_users", TenantID: "org", ID: "uid", IDType: sqlstore.Text, Email: "mail",
		NewID:         func() (string, error) { return fmt.Sprintf("u%d-%s", n.Add(1), rand.Text()[:6]), nil },
		EmailVerified: sqlstore.Flag{Column: "verified_at", Time: true},
		Disabled:      sqlstore.Flag{Column: "deleted_at", Time: true},
	}
}

// envs finds the env of a store, for InsertRow.
var envs sync.Map // *sqlstore.Store -> *env

// coreStore returns a new, empty store whose users are mapped by u, which
// may create tables in its env.
func coreConfig(b backend, users func(t *testing.T, e *env) (sqlstore.Users, string)) coretest.Config {
	c := coretest.Config{
		NewStore: func(t *testing.T) core.Store {
			e := newEnv(t, b)
			u, _ := users(t, e)
			s := e.store(t, sqlstore.Config{Users: u})
			envs.Store(s, e)
			t.Cleanup(func() { envs.Delete(s) })
			return s
		},
		InsertRow: func(ctx context.Context, s core.Store, tx any, tenant, id string, n core.NewIdentity) error {
			v, _ := envs.Load(s)
			e := v.(*env)
			_, insert := users(nil, e)
			_, err := tx.(sqlstore.DBTX).ExecContext(ctx, e.sql(strings.ReplaceAll(insert, "@", e.prefix)), tenant, id, n.Email, verifiedArg(insert, n.EmailVerified))
			return err
		},
	}
	return c
}

// verifiedArg returns the value of the verification column of an insert
// statement that names it as a timestamp or a boolean.
func verifiedArg(insert string, verified bool) any {
	if !strings.Contains(insert, "verified_at") {
		return verified
	}
	if verified {
		return time.Now().UTC()
	}
	return nil
}

func TestCore(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		t.Run("ManagedUUID", func(t *testing.T) {
			coretest.Run(t, coreConfig(b, func(*testing.T, *env) (sqlstore.Users, string) {
				return sqlstore.Users{}, "INSERT INTO @users (tenant_id, id, email, email_verified) VALUES (?, ?, ?, ?)"
			}))
		})
		t.Run("ManagedBigInt", func(t *testing.T) {
			c := coreConfig(b, func(*testing.T, *env) (sqlstore.Users, string) {
				return sqlstore.Users{IDType: sqlstore.BigInt, DatabaseID: true},
					"INSERT INTO @users (tenant_id, id, email, email_verified) VALUES (?, ?, ?, ?)"
			})
			var n atomic.Int64
			c.NewID = func() string { return strconv.FormatInt(1<<40+n.Add(1), 10) }
			coretest.Run(t, c)
		})
		t.Run("ApplicationTable", func(t *testing.T) {
			c := coreConfig(b, func(t *testing.T, e *env) (sqlstore.Users, string) {
				insert := "INSERT INTO @app_users (org, uid, mail, verified_at) VALUES (?, ?, ?, ?)"
				if t == nil {
					return sqlstore.Users{}, insert
				}
				return e.appUsers(t), insert
			})
			c.NewID = func() string { return "hook-" + rand.Text()[:8] }
			coretest.Run(t, c)
		})
	})
}

func TestEphemeral(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		storetest.Run(t, func(t *testing.T) store.Store { return newEnv(t, b).store(t, sqlstore.Config{}) })
	})
}

func TestDeleteExpired(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		s := newEnv(t, b).store(t, sqlstore.Config{})
		for key, exp := range map[string]time.Time{"live": time.Now().Add(time.Hour), "dead": time.Now().Add(-time.Second)} {
			if err := s.SaveSession(ctx, "t", key, store.Session{Subject: "alice", Version: 1, ExpiresAt: exp, Data: []byte("{}")}); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.DeleteExpired(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := s.LoadSession(ctx, "t", "live"); err != nil {
			t.Fatalf("DeleteExpired removed a live session: %v", err)
		}
		if err := s.SaveSession(ctx, "t", "dead", store.Session{Subject: "alice", Version: 1, ExpiresAt: time.Now().Add(time.Hour), Data: []byte("{}")}); err != nil {
			t.Fatalf("SaveSession over a deleted expired key: %v", err)
		}
	})
}

func wantProblem(t *testing.T, err error, substr string) *sqlstore.CheckError {
	t.Helper()
	var ce *sqlstore.CheckError
	if !errors.As(err, &ce) {
		t.Fatalf("Check = %v, want a *CheckError", err)
	}
	for _, p := range ce.Problems {
		if strings.Contains(p, substr) {
			return ce
		}
	}
	t.Errorf("Check problems %q do not mention %q", ce.Problems, substr)
	return ce
}

func TestCheck(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		t.Run("Fresh", func(t *testing.T) {
			e := newEnv(t, b)
			for _, c := range []sqlstore.Config{{}, {Users: sqlstore.Users{IDType: sqlstore.BigInt, DatabaseID: true}}} {
				if err := newEnv(t, b).store(t, c).Check(ctx); err != nil {
					t.Errorf("Check of %+v: %v", c.Users, err)
				}
			}
			if err := e.store(t, sqlstore.Config{Users: e.appUsers(t)}).Check(ctx); err != nil {
				t.Errorf("Check of an application table: %v", err)
			}
		})
		t.Run("MissingTables", func(t *testing.T) {
			e := newEnv(t, b)
			s, err := sqlstore.New(e.db, sqlstore.Config{Dialect: b.dialect, Prefix: e.prefix})
			if err != nil {
				t.Fatal(err)
			}
			err = s.Check(ctx)
			wantProblem(t, err, e.prefix+"sessions")
			wantProblem(t, err, e.prefix+"users")
		})
		t.Run("WrongMapping", func(t *testing.T) {
			e := newEnv(t, b)
			app := e.appUsers(t)
			u := app
			u.EmailVerified = sqlstore.Flag{Column: "verified_at"} // a timestamp, not a boolean
			err := e.store(t, sqlstore.Config{Users: u}).Check(ctx)
			if b.dialect != sqlstore.SQLite { // SQLite columns hold any type
				wantProblem(t, err, "verified_at has type")
			}
			u = app
			u.Email = "plan"
			wantProblem(t, e.store(t, sqlstore.Config{Users: u}).Check(ctx), "no unique index")
			u.Email = "nope"
			wantProblem(t, e.store(t, sqlstore.Config{Users: u}).Check(ctx), "users table")
		})
		t.Run("UnusableUniqueIndexes", func(t *testing.T) {
			// Each table has a unique index that covers the tenant and the
			// email but cannot keep them unique, or that ON CONFLICT
			// cannot use.
			text := map[sqlstore.Dialect]string{sqlstore.Postgres: "TEXT", sqlstore.MySQL: "VARCHAR(255)", sqlstore.SQLite: "TEXT"}[b.dialect]
			ts := map[sqlstore.Dialect]string{sqlstore.Postgres: "TIMESTAMPTZ", sqlstore.MySQL: "DATETIME(6)", sqlstore.SQLite: "TIMESTAMP"}[b.dialect]
			cases := map[string]string{"extra column": "UNIQUE (org, mail, plan)"}
			switch b.dialect {
			case sqlstore.Postgres:
				cases["deferrable"] = "UNIQUE (org, mail) DEFERRABLE"
				cases["include"] = "UNIQUE (org) INCLUDE (mail)"
			case sqlstore.MySQL:
				cases["prefix"] = "UNIQUE (org, mail, plan(10))"
				cases["email prefix"] = "UNIQUE (org, mail(10))"
			}
			for name, index := range cases {
				t.Run(name, func(t *testing.T) {
					e := newEnv(t, b)
					e.exec(t, "CREATE TABLE @idx_users (org "+text+" NOT NULL, uid "+text+" PRIMARY KEY, mail "+text+" NOT NULL, plan "+text+" NOT NULL, "+
						"verified_at "+ts+" NULL, "+index+")")
					u := sqlstore.Users{Table: e.prefix + "idx_users", TenantID: "org", ID: "uid", IDType: sqlstore.Text, Email: "mail",
						EmailVerified: sqlstore.Flag{Column: "verified_at", Time: true},
						NewID:         func() (string, error) { return rand.Text(), nil }}
					wantProblem(t, e.store(t, sqlstore.Config{Users: u}).Check(ctx), "no unique index")
				})
			}
		})
		t.Run("Emails", func(t *testing.T) {
			e := newEnv(t, b)
			s := e.store(t, sqlstore.Config{})
			for _, email := range []string{"alice@example.com", "Alice@Example.com", "ALICE@example.com", "Bob@example.com", "not an email"} {
				e.exec(t, "INSERT INTO @users (tenant_id, id, email) VALUES (?, ?, ?)", "t", core.NewUUIDv7(), email)
			}
			// The same email in another tenant is not a collision.
			e.exec(t, "INSERT INTO @users (tenant_id, id, email) VALUES (?, ?, ?)", "u", core.NewUUIDv7(), "Alice@example.com")
			ce := wantProblem(t, s.Check(ctx), "not in normal form")
			if ce.NonNormalEmails != 5 || ce.EmailCollisions != 2 {
				t.Errorf("NonNormalEmails, EmailCollisions = %d, %d, want 5, 2", ce.NonNormalEmails, ce.EmailCollisions)
			}
		})
	})
}

const pw = "correct horse battery staple"

func newAuth(t *testing.T, s *sqlstore.Store, hooks authent.Hooks) *authent.Tenant {
	t.Helper()
	a, err := authent.New(authent.Config{Store: s, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, Hooks: hooks})
	if err != nil {
		t.Fatal(err)
	}
	return a.Default()
}

func signIn(t *testing.T, tn *authent.Tenant, email, password string) *authent.Session {
	t.Helper()
	res, err := tn.SignIn(ctx, authent.Password{Email: email, Password: password})
	if err != nil {
		t.Fatalf("SignIn(%s): %v", email, err)
	}
	s, err := tn.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatalf("Session: %v", err)
	}
	return s
}

func TestFlows(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		u := e.appUsers(t)
		s := e.store(t, sqlstore.Config{Users: u})
		tn := newAuth(t, s, authent.Hooks{})

		users := tn.Users()
		subject, err := users.CreatePassword(ctx, authent.SignUp{Email: "Alice@Example.com", Password: pw})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tn.SignIn(ctx, authent.Password{Email: "alice@example.com", Password: pw})
		if err != nil {
			t.Fatal(err)
		}
		alice, err := tn.Session(ctx, res.Session.Token)
		if err != nil {
			t.Fatal(err)
		}
		if alice.Subject != subject {
			t.Fatalf("SignIn subject = %q, want %q", alice.Subject, subject)
		}
		var plan, mail string
		if err := e.db.QueryRowContext(ctx, e.sql("SELECT plan, mail FROM "+e.prefix+"app_users WHERE uid = ?"), alice.Subject).Scan(&plan, &mail); err != nil {
			t.Fatal(err)
		}
		if plan != "free" || mail != "alice@example.com" {
			t.Errorf("row = %q, %q", plan, mail)
		}
		_, err = tn.Users().CreatePassword(ctx, authent.SignUp{Email: "ALICE@example.com", Password: pw})
		if authent.CodeOf(err) != authent.CodeAccountExists {
			t.Errorf("second CreatePassword: err = %v", err)
		}

		// An application's rollback leaves the user enabled.
		tx, err := e.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := users.SetDisabled(sqlstore.WithTx(ctx, tx), alice.Subject, true); err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if _, err := tn.Session(ctx, res.Session.Token); err != nil {
			t.Fatal(err)
		}

		if err := users.SetDisabled(ctx, alice.Subject, true); err != nil {
			t.Fatal(err)
		}
		if _, err := tn.Session(ctx, res.Session.Token); authent.CodeOf(err) != authent.CodeInvalidSession {
			t.Errorf("Session of a suspended user: err = %v", err)
		}
		if _, err := tn.SignIn(ctx, authent.Password{Email: "alice@example.com", Password: pw}); authent.CodeOf(err) != authent.CodeInvalidCredentials {
			t.Errorf("SignIn of a suspended user: err = %v", err)
		}

		// A repeated suspension keeps the value of a timestamp flag.
		disabledAt := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
		e.exec(t, "UPDATE @app_users SET deleted_at = ? WHERE uid = ?", disabledAt, alice.Subject)
		if err := users.SetDisabled(ctx, alice.Subject, true); err != nil {
			t.Fatal(err)
		}
		var gotDisabledAt time.Time
		if err := e.db.QueryRowContext(ctx, e.sql("SELECT deleted_at FROM "+e.prefix+"app_users WHERE uid = ?"), alice.Subject).Scan(&gotDisabledAt); err != nil || !gotDisabledAt.Equal(disabledAt) {
			t.Fatalf("disabled timestamp = %v, %v, want %v", gotDisabledAt, err, disabledAt)
		}
		if err := users.SetDisabled(ctx, alice.Subject, false); err != nil {
			t.Fatal(err)
		}
		sessions, err := users.ListSessions(ctx, alice.Subject)
		if err != nil || len(sessions) != 1 || sessions[0].ID != alice.ID {
			t.Fatalf("ListSessions = %+v, %v, want %s", sessions, err, alice.ID)
		}
		if err := users.RevokeSessions(ctx, alice.Subject); err != nil {
			t.Fatal(err)
		}
		if _, err := tn.Session(ctx, res.Session.Token); authent.CodeOf(err) != authent.CodeInvalidSession {
			t.Fatalf("Session after revocation: %v", err)
		}
		if err := s.Check(ctx); err != nil {
			t.Errorf("Check after the flows: %v", err)
		}
	})
}

func TestImport(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		tn := newAuth(t, s, authent.Hooks{})

		// Import users in the transaction of a migration.
		legacy, err := bcrypt.GenerateFromPassword([]byte("legacy password"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := e.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		ids := map[string]string{"carol@example.com": core.NewUUIDv7(), "dave@example.com": core.NewUUIDv7()}
		txCtx := sqlstore.WithTx(ctx, tx)
		for email, id := range ids {
			if _, err := tx.ExecContext(ctx, e.sql("INSERT INTO "+e.prefix+"users (tenant_id, id, email) VALUES (?, ?, ?)"), authent.DefaultTenantID, id, email); err != nil {
				t.Fatal(err)
			}
			if err := tn.Users().ImportPasswordHash(txCtx, id, string(legacy)); err != nil {
				t.Fatalf("ImportPasswordHash: %v", err)
			}
		}
		if err := tn.Users().ImportPasswordHash(txCtx, core.NewUUIDv7(), string(legacy)); authent.CodeOf(err) != authent.CodeUserNotFound {
			t.Errorf("ImportPasswordHash(unknown): err = %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}

		carol := signIn(t, tn, "carol@example.com", "legacy password")
		if !strings.EqualFold(carol.Subject, ids["carol@example.com"]) {
			t.Errorf("subject = %q, want %q", carol.Subject, ids["carol@example.com"])
		}
		var hash string
		if err := e.db.QueryRowContext(ctx, e.sql("SELECT hash FROM "+e.prefix+"passwords WHERE user_id = ?"), carol.Subject).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(hash, "$argon2id$") {
			t.Errorf("hash after sign-in = %s, want Argon2id", hash)
		}
		signIn(t, tn, "carol@example.com", "legacy password")
	})
}

func TestTransactions(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		text := map[sqlstore.Dialect]string{sqlstore.Postgres: "TEXT", sqlstore.MySQL: "VARCHAR(255)", sqlstore.SQLite: "TEXT"}[b.dialect]
		e.exec(t, "CREATE TABLE @profiles (user_id "+text+" PRIMARY KEY, name "+text+" NOT NULL)")
		u := e.appUsers(t)
		u.NewID = nil
		s := e.store(t, sqlstore.Config{Users: u})
		boom := errors.New("profile rejected")
		tn := newAuth(t, s, authent.Hooks{
			InsertUser: func(ctx context.Context, tx authent.DBTX, nu authent.NewUser) (string, error) {
				id := "app-" + strings.ToLower(rand.Text()[:8])
				_, err := tx.ExecContext(ctx, e.sql("INSERT INTO "+e.prefix+"app_users (org, uid, mail, plan) VALUES (?, ?, ?, ?)"), nu.Tenant, id, nu.Email, "pro")
				return id, err
			},
			UserCreated: func(ctx context.Context, tx authent.DBTX, cu authent.User) error {
				if strings.HasPrefix(cu.Email, "reject") {
					return boom
				}
				_, err := tx.ExecContext(ctx, e.sql("INSERT INTO "+e.prefix+"profiles (user_id, name) VALUES (?, ?)"), cu.ID, cu.Email)
				return err
			},
		})
		count := func(table string) int {
			var n int
			if err := e.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+e.prefix+table).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}

		alice, err := tn.Users().CreatePassword(ctx, authent.SignUp{Email: "alice@example.com", Password: pw})
		if err != nil {
			t.Fatal(err)
		}
		if got := signIn(t, tn, "alice@example.com", pw); got.Subject != alice || !strings.HasPrefix(alice, "app-") {
			t.Fatalf("session subject = %q, created ID = %q", got.Subject, alice)
		}
		if count("app_users") != 1 || count("profiles") != 1 || count("passwords") != 1 {
			t.Fatalf("rows after CreatePassword: users %d, profiles %d, passwords %d", count("app_users"), count("profiles"), count("passwords"))
		}

		// A failing hook rolls back the user, its password and the profile.
		if _, err := tn.Users().CreatePassword(ctx, authent.SignUp{Email: "reject@example.com", Password: pw}); !errors.Is(err, boom) {
			t.Fatalf("CreatePassword with a failing hook: err = %v", err)
		}
		if count("app_users") != 1 || count("profiles") != 1 || count("passwords") != 1 {
			t.Fatalf("rows after a failed CreatePassword: users %d, profiles %d, passwords %d", count("app_users"), count("profiles"), count("passwords"))
		}

		// In the application's transaction, a failed user provisioning undoes only
		// its own writes, and the transaction goes on.
		tx, err := e.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, e.sql("INSERT INTO "+e.prefix+"profiles (user_id, name) VALUES (?, ?)"), "before", "x"); err != nil {
			t.Fatal(err)
		}
		if _, err := tn.Users().CreatePassword(sqlstore.WithTx(ctx, tx), authent.SignUp{Email: "reject2@example.com", Password: pw}); !errors.Is(err, boom) {
			t.Fatalf("CreatePassword with a failing hook in a transaction: err = %v", err)
		}
		if _, err := tx.ExecContext(ctx, e.sql("INSERT INTO "+e.prefix+"profiles (user_id, name) VALUES (?, ?)"), "after", "x"); err != nil {
			t.Fatalf("transaction unusable after a failed user provisioning: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if count("app_users") != 1 || count("profiles") != 3 || count("passwords") != 1 {
			t.Fatalf("rows after a failed CreatePassword in a transaction: users %d, profiles %d, passwords %d", count("app_users"), count("profiles"), count("passwords"))
		}

		// In the application's transaction, a rollback undoes the user provisioning.
		tx, err = e.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tn.Users().CreatePassword(sqlstore.WithTx(ctx, tx), authent.SignUp{Email: "bob@example.com", Password: pw}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if count("app_users") != 1 || count("profiles") != 3 || count("sessions") != 1 {
			t.Fatalf("rows after a rolled back CreatePassword: users %d, profiles %d, sessions %d", count("app_users"), count("profiles"), count("sessions"))
		}
		if _, err := tn.SignIn(ctx, authent.Password{Email: "bob@example.com", Password: pw}); authent.CodeOf(err) != authent.CodeInvalidCredentials {
			t.Errorf("SignIn after rollback: err = %v", err)
		}
	})
}
