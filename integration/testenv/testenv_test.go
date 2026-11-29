package testenv

import (
	"context"
	"database/sql"
	"testing"
)

func TestReachable(t *testing.T) {
	for name, open := range map[string]func(testing.TB) *sql.DB{"Postgres": Postgres, "MySQL": MySQL, "SQLite": SQLite} {
		t.Run(name, func(t *testing.T) {
			var one int
			if err := open(t).QueryRowContext(context.Background(), "SELECT 1").Scan(&one); err != nil || one != 1 {
				t.Fatalf("SELECT 1 = %d, %v", one, err)
			}
		})
	}
}
