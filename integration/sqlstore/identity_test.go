package sqlstore_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/sqlstore"
)

// TestInsertHookIDForm checks that a user is keyed by the ID the database
// stores, not by another form of it that an InsertUser hook returns.
func TestInsertHookIDForm(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		insert := func(stored, returned string) core.Hooks {
			return core.Hooks{Insert: func(ctx context.Context, tx any, tenant string, n core.NewIdentity) (string, error) {
				_, err := tx.(sqlstore.DBTX).ExecContext(ctx, e.sql("INSERT INTO "+e.prefix+"users (tenant_id, id, email, email_verified) VALUES (?, ?, ?, ?)"),
					tenant, stored, n.Email, n.EmailVerified)
				return returned, err
			}}
		}
		id := core.NewUUIDv7()
		got, err := s.CreateIdentity(ctx, "t", core.NewIdentity{Email: "alice@example.com"}, "h", insert(strings.ToUpper(id), strings.ToUpper(id)))
		if err != nil {
			t.Fatal(err)
		}
		// PostgreSQL stores a uuid in lowercase; the others keep the text.
		want := strings.ToUpper(id)
		if b.dialect == sqlstore.Postgres {
			want = id
		}
		if got.ID != want {
			t.Errorf("CreateIdentity returned ID %q, want %q as stored", got.ID, want)
		}
		if found, hash, err := s.PasswordByEmail(ctx, "t", "alice@example.com"); err != nil || found.ID != want || hash != "h" {
			t.Errorf("PasswordByEmail = %+v, %q, %v", found, hash, err)
		}

		// An ID that only a case-insensitive comparison matches.
		id = core.NewUUIDv7()
		got, err = s.CreateIdentity(ctx, "t", core.NewIdentity{Email: "bob@example.com"}, "h", insert(id, strings.ToUpper(id)))
		if b.dialect == sqlstore.Postgres {
			if err != nil || got.ID != id {
				t.Errorf("CreateIdentity = %+v, %v, want ID %q", got, err, id)
			}
		} else if err == nil {
			t.Errorf("CreateIdentity with an ID the database does not store = %+v, want an error", got)
		}

		// The ID of no user.
		if got, err := s.CreateIdentity(ctx, "t", core.NewIdentity{Email: "carol@example.com"}, "h", insert(core.NewUUIDv7(), core.NewUUIDv7())); err == nil {
			t.Errorf("CreateIdentity with the ID of another row = %+v, want an error", got)
		}
		if _, err := s.IdentityByEmail(ctx, "t", "carol@example.com"); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("IdentityByEmail after a failed creation = %v, want ErrNotFound", err)
		}
	})
}
