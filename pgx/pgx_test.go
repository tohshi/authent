package pgx_test

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/core/coretest"
	adapter "github.com/tohshi/authent/pgx"
	"github.com/tohshi/authent/sqlstore"
	"github.com/tohshi/authent/store"
	"github.com/tohshi/authent/storetest"
)

func openPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("AUTHENT_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("AUTHENT_REQUIRE_INTEGRATION") == "1" {
			t.Fatal("AUTHENT_POSTGRES_DSN is required")
		}
		t.Skip("AUTHENT_POSTGRES_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	if err := p.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	return p
}

func newStore(t *testing.T, p *pgxpool.Pool) (*sqlstore.Store, string) {
	t.Helper()
	prefix := "p" + strings.ToLower(rand.Text()[:10]) + "_"
	st, err := adapter.New(p, sqlstore.Config{Prefix: prefix})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, table := range []string{"users", "tenants", "passwords", "totp", "recovery_codes", "pending", "flow_tokens", "passkeys", "links", "sessions", "oauth", "rebac_revisions", "rebac_tuples"} {
			if _, err := p.Exec(ctx, "DROP TABLE IF EXISTS "+prefix+table); err != nil {
				t.Error(err)
			}
		}
	})
	for _, q := range st.Schema() {
		if _, err := p.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	return st, prefix
}

func TestNativeStore(t *testing.T) {
	p := openPool(t)
	t.Run("Core", func(t *testing.T) {
		prefixes := make(map[core.Store]string)
		var mutex sync.Mutex
		coretest.Run(t, coretest.Config{
			NewStore: func(t *testing.T) core.Store {
				s, prefix := newStore(t, p)
				mutex.Lock()
				prefixes[s] = prefix
				mutex.Unlock()
				return s
			},
			InsertRow: func(ctx context.Context, s core.Store, tx any, tenant, id string, n core.NewIdentity) error {
				mutex.Lock()
				prefix := prefixes[s]
				mutex.Unlock()
				_, err := tx.(sqlstore.Connection).ExecContext(ctx,
					"INSERT INTO "+prefix+"users (tenant_id, id, email, email_verified) VALUES ($1,$2,$3,$4)",
					tenant, id, n.Email, n.EmailVerified)
				return err
			},
		})
	})
	t.Run("OAuth", func(t *testing.T) {
		s, _ := newStore(t, p)
		coretest.OAuth(t, s)
	})
	t.Run("Ephemeral", func(t *testing.T) {
		storetest.Run(t, func(t *testing.T) store.Store {
			s, _ := newStore(t, p)
			return s.Ephemeral()
		})
	})
}

func TestNativeTransaction(t *testing.T) {
	p := openPool(t)
	st, prefix := newStore(t, p)
	ctx := t.Context()
	_, err := p.Exec(ctx, "CREATE TABLE "+prefix+"profiles (user_id uuid PRIMARY KEY)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = p.Exec(context.Background(), "DROP TABLE "+prefix+"profiles") })
	var calls int
	a, err := authent.New(authent.Config{
		Store: st, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		Hooks: authent.Hooks{
			UserCreatedWithConnection: func(ctx context.Context, conn authent.SQLConnection, user authent.User) error {
				tx, ok := adapter.TxFrom(ctx)
				if !ok || tx == nil || conn == nil {
					return errors.New("missing native transaction")
				}
				calls++
				_, err := conn.ExecContext(ctx, "INSERT INTO "+prefix+"profiles (user_id) VALUES ($1)", user.ID)
				return err
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	signUp := authent.SignUp{Email: "native@example.com", Password: "what a long test password"}
	if _, err := a.Default().Users().CreatePassword(adapter.WithTx(ctx, tx), signUp); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var profiles int
	if err := p.QueryRow(ctx, "SELECT count(*) FROM "+prefix+"profiles").Scan(&profiles); err != nil || profiles != 0 {
		t.Fatalf("profiles after rollback = %d (%v)", profiles, err)
	}
	if _, err := a.Default().Users().CreatePassword(ctx, signUp); err != nil || calls != 2 {
		t.Fatalf("user provisioning after rollback: %v, hook calls=%d", err, calls)
	}
}
