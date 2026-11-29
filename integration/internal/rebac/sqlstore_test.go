package rebac_test

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/tohshi/authent/integration/testenv"
	"github.com/tohshi/authent/internal/rebacsql"
	"github.com/tohshi/authent/internal/rebactest"
	"github.com/tohshi/authent/rebac"
)

func TestSQLStorePostgres(t *testing.T) {
	db := testenv.Postgres(t)
	rebactest.TestTupleStore(t, func(t *testing.T) rebac.TupleStore {
		table := "tuples_" + strings.ToLower(rand.Text()[:12])
		s, err := rebacsql.New(db, rebacsql.PostgreSQL, rebacsql.WithTable(table))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.CreateTable(context.Background()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Exec("DROP TABLE " + table + ", " + table + "_revision") })
		return s
	})
}
