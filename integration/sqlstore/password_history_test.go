package sqlstore_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/sqlstore"
)

func TestPasswordHistory(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		id, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "alice@example.com"}, "initial", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		change := core.WithPasswordHistory(ctx, core.PasswordHistory{Keep: 1})
		if ok, err := s.ReplacePassword(change, "tenant", id.ID, "initial", "second"); err != nil || !ok {
			t.Fatalf("ReplacePassword = %v, %v", ok, err)
		}
		rejected := errors.New("candidate rejected")
		check := core.WithPasswordHistory(ctx, core.PasswordHistory{
			Keep: 1,
			Check: func(current string, previous []string) error {
				if current != "second" || !slices.Equal(previous, []string{"initial"}) {
					t.Fatalf("current/history = %q/%v", current, previous)
				}
				return rejected
			},
		})
		if err := s.SetPassword(check, "tenant", id.ID, "third"); !errors.Is(err, rejected) {
			t.Fatalf("SetPassword = %v", err)
		}
		current, previous, err := s.PasswordHistory(ctx, "tenant", id.ID)
		if err != nil || current != "second" || !slices.Equal(previous, []string{"initial"}) {
			t.Fatalf("PasswordHistory = %q, %v, %v", current, previous, err)
		}
		if err := s.DeleteIdentity(ctx, "tenant", id.ID); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.PasswordHistory(ctx, "tenant", id.ID); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("deleted PasswordHistory = %v", err)
		}
	})
}
