// Package testenv connects integration tests to the databases they need.
// A test skips when its database is not configured, unless
// AUTHENT_REQUIRE_INTEGRATION=1 is set, as it is in CI, so a missing
// database fails the run instead of silently skipping it. SQLite needs no
// configuration.
package testenv

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

const (
	postgresEnv = "AUTHENT_POSTGRES_DSN"
	mysqlEnv    = "AUTHENT_MYSQL_DSN"
	requireEnv  = "AUTHENT_REQUIRE_INTEGRATION"
)

func lookup(t testing.TB, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v != "" {
		return v
	}
	if os.Getenv(requireEnv) == "1" {
		t.Fatalf("%s is not set but %s=1", name, requireEnv)
	}
	t.Skipf("%s is not set", name)
	return ""
}

func open(t testing.TB, driver, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping %s: %v", driver, err)
	}
	return db
}

// Postgres opens a connection pool to the database named by
// AUTHENT_POSTGRES_DSN.
func Postgres(t testing.TB) *sql.DB {
	t.Helper()
	return open(t, "pgx", lookup(t, postgresEnv))
}

// MySQL opens a connection pool to the database named by
// AUTHENT_MYSQL_DSN, a DSN of github.com/go-sql-driver/mysql.
func MySQL(t testing.TB) *sql.DB {
	t.Helper()
	return open(t, "mysql", lookup(t, mysqlEnv))
}

// SQLite opens a new database in a temporary directory, with the settings
// that sqlstore recommends for concurrent writers.
func SQLite(t testing.TB) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authent.db")
	return open(t, "sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_txlock=immediate")
}
