package sqlstore_test

import (
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/tohshi/authent/sqlstore"
)

// TestPostgresCheckSearchPath checks that Check reads the column types of
// the users table that the search path finds, even when it is not in the
// first schema of the path.
func TestPostgresCheckSearchPath(t *testing.T) {
	b := backends[0]
	e := newEnv(t, b)
	dsn := os.Getenv("AUTHENT_POSTGRES_DSN")
	first, second := e.prefix+"first", e.prefix+"second"
	for _, schema := range []string{first, second} {
		e.exec(t, "CREATE SCHEMA "+schema)
		t.Cleanup(func() { e.db.Exec("DROP SCHEMA " + schema + " CASCADE") })
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = first + "," + second
	db := stdlib.OpenDB(*config)
	defer db.Close()
	if _, err := db.ExecContext(ctx, "CREATE TABLE "+second+".app_users (org TEXT NOT NULL, uid TEXT PRIMARY KEY, mail TEXT NOT NULL, "+
		"verified_at TIMESTAMPTZ NULL, UNIQUE (org, mail))"); err != nil {
		t.Fatal(err)
	}
	newStore := func(u sqlstore.Users) *sqlstore.Store {
		t.Helper()
		s, err := sqlstore.New(db, sqlstore.Config{Dialect: sqlstore.Postgres, Prefix: e.prefix, Users: u})
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range s.Schema() {
			if _, err := db.ExecContext(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		return s
	}
	u := sqlstore.Users{Table: "app_users", TenantID: "org", ID: "uid", IDType: sqlstore.Text, Email: "mail",
		NewID:         func() (string, error) { return "id", nil },
		EmailVerified: sqlstore.Flag{Column: "verified_at"}} // a timestamp, not a boolean
	wantProblem(t, newStore(u).Check(ctx), "verified_at has type")
	u.EmailVerified.Time = true
	if err := newStore(u).Check(ctx); err != nil {
		t.Errorf("Check of a correct mapping: %v", err)
	}
}
