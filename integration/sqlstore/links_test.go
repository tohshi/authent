package sqlstore_test

import (
	"errors"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/sqlstore"
)

// TestStaleLinks checks that the link of a user deleted from the users
// table, which authent does not see, does not keep its account from
// being linked again.
func TestStaleLinks(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		l := core.Link{Issuer: "https://idp.example.com", Subject: "sub", CreatedAt: time.Unix(1, 0)}
		old, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "old@example.com", Link: &l}, "", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		e.exec(t, "DELETE FROM @users WHERE id = ?", old.ID)
		if _, err := s.IdentityByLink(ctx, "tenant", l.Issuer, l.Subject); err != core.ErrNotFound {
			t.Fatalf("IdentityByLink of a deleted user: %v", err)
		}
		created, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "new@example.com", Link: &l}, "", core.Hooks{})
		if err != nil {
			t.Fatalf("CreateIdentity with a stale link: %v", err)
		}
		if got, err := s.IdentityByLink(ctx, "tenant", l.Issuer, l.Subject); err != nil || got.ID != created.ID {
			t.Fatalf("IdentityByLink = %+v, %v, want %s", got, err, created.ID)
		}

		e.exec(t, "DELETE FROM @users WHERE id = ?", created.ID)
		other, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "other@example.com"}, "h", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddLink(ctx, "tenant", other.ID, l); err != nil {
			t.Fatalf("AddLink with a stale link: %v", err)
		}
		if got, err := s.IdentityByLink(ctx, "tenant", l.Issuer, l.Subject); err != nil || got.ID != other.ID {
			t.Fatalf("IdentityByLink = %+v, %v, want %s", got, err, other.ID)
		}
	})
}

func TestProviderTokensFollowTheLink(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		s := newEnv(t, b).store(t, sqlstore.Config{})
		link := core.Link{Issuer: "https://provider.example", Subject: "alice"}
		user, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "alice@example.com", Link: &link}, "", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		row := core.OAuthRecord{Kind: core.ProviderTokenKind, Key: core.ProviderTokenKey(user.ID, "provider", link.Issuer, link.Subject),
			Subject: user.ID, Data: []byte("sealed snapshot")}
		write := core.WithProviderTokenChange(ctx, core.ProviderTokenChange{Link: &link})
		if err := s.WriteOAuth(write, "tenant", row); err != nil {
			t.Fatal(err)
		}
		stale := core.WithProviderTokenChange(ctx, core.ProviderTokenChange{Expected: []byte("different snapshot")})
		remove := row
		remove.Version, remove.Data = 1, nil
		if err := s.WriteOAuth(stale, "tenant", remove); !errors.Is(err, core.ErrOAuthChanged) {
			t.Fatalf("deleting a different snapshot = %v", err)
		}
		now := time.Now()
		if err := s.IssueToken(ctx, "tenant", user.ID, "verify", "email-proof", now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := s.VerifyWithToken(ctx, "tenant", "email-proof", now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.OAuth(ctx, "tenant", row.Kind, row.Key); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("provider token after verification = %v", err)
		}
		if err := s.WriteOAuth(write, "tenant", row); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("writing token without a link = %v", err)
		}
	})
}
