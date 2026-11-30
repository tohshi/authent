package coretest

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
)

const issuer = "https://idp.example.com"

func link(subject string, created int64) core.Link {
	return core.Link{Issuer: issuer, Subject: subject, CreatedAt: time.Unix(created, 0)}
}

func wantLinked(t *testing.T, s core.Store, tenant, subject string, want core.Identity) {
	t.Helper()
	if got, err := s.IdentityByLink(ctx, tenant, issuer, subject); err != nil || got != want {
		t.Errorf("IdentityByLink(%s, %s) = %+v, %v, want %+v", tenant, subject, got, err, want)
	}
}

func wantNotLinked(t *testing.T, s core.Store, tenant, iss, subject string) {
	t.Helper()
	if got, err := s.IdentityByLink(ctx, tenant, iss, subject); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("IdentityByLink(%s, %s, %s) = %+v, %v, want ErrNotFound", tenant, iss, subject, got, err)
	}
}

func wantLinks(t *testing.T, s core.Store, tenant, id string, want ...core.Link) {
	t.Helper()
	got, err := s.Links(ctx, tenant, id)
	if err != nil {
		t.Errorf("Links(%s, %s): %v", tenant, id, err)
		return
	}
	ok := len(got) == len(want)
	for i := 0; ok && i < len(got); i++ {
		ok = got[i].Issuer == want[i].Issuer && got[i].Subject == want[i].Subject && got[i].CreatedAt.Equal(want[i].CreatedAt)
	}
	if !ok {
		t.Errorf("Links(%s, %s) = %+v, want %+v", tenant, id, got, want)
	}
}

func testLinks(t *testing.T, _ Config, s core.Store) {
	l1 := link("sub-1", 100)
	alice, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "alice@example.com", EmailVerified: true, Link: &l1}, "", core.Hooks{})
	if err != nil {
		t.Fatalf("CreateIdentity with link: %v", err)
	}
	wantLinked(t, s, tenantA, "sub-1", alice)
	wantNoPassword(t, s, tenantA, alice.Email)

	// Lookups match exactly.
	wantNotLinked(t, s, tenantA, issuer, "SUB-1")
	wantNotLinked(t, s, tenantA, issuer, "sub-1 ")
	wantNotLinked(t, s, tenantA, issuer+"/", "sub-1")
	wantNotLinked(t, s, tenantA, "https://other.example.com", "sub-1")
	wantNotLinked(t, s, tenantB, issuer, "sub-1")

	// A linked account cannot be linked again, not even with a new identity.
	bob := create(t, s, tenantA, "bob@example.com", "hb")
	if err := s.AddLink(ctx, tenantA, bob.ID, l1); !errors.Is(err, core.ErrExists) {
		t.Errorf("AddLink(bob, linked account): err = %v, want ErrExists", err)
	}
	if err := s.AddLink(ctx, tenantA, alice.ID, l1); !errors.Is(err, core.ErrExists) {
		t.Errorf("AddLink(alice, own link): err = %v, want ErrExists", err)
	}
	if _, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "carol@example.com", Link: &l1}, "hc", core.Hooks{}); !errors.Is(err, core.ErrExists) {
		t.Errorf("CreateIdentity with linked account: err = %v, want ErrExists", err)
	}
	if _, err := s.IdentityByEmail(ctx, tenantA, "carol@example.com"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("CreateIdentity with linked account left a user: %v", err)
	}
	wantLinked(t, s, tenantA, "sub-1", alice)

	if err := s.AddLink(ctx, tenantA, core.NewUUIDv7(), link("sub-x", 1)); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("AddLink(unknown user): err = %v, want ErrNotFound", err)
	}
	wantNotLinked(t, s, tenantA, issuer, "sub-x")

	// An identity may have several links, listed oldest first.
	l2, l3 := link("sub-2", 300), core.Link{Issuer: "https://github.com", Subject: "42", CreatedAt: time.Unix(200, 0)}
	for _, l := range []core.Link{l2, l3} {
		if err := s.AddLink(ctx, tenantA, alice.ID, l); err != nil {
			t.Fatalf("AddLink(alice, %s): %v", l.Subject, err)
		}
	}
	wantLinks(t, s, tenantA, alice.ID, l1, l3, l2)
	wantLinks(t, s, tenantA, bob.ID)
	wantLinks(t, s, tenantB, alice.ID)

	// Another tenant has accounts of its own, even under the same key.
	dave := create(t, s, tenantB, "alice@example.com", "hd")
	if err := s.AddLink(ctx, tenantB, dave.ID, l1); err != nil {
		t.Fatalf("AddLink(b, dave, a's account): %v", err)
	}
	wantLinked(t, s, tenantB, "sub-1", dave)
	wantLinked(t, s, tenantA, "sub-1", alice)
	if err := s.AddLink(ctx, tenantB, alice.ID, link("sub-9", 1)); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("AddLink(b, alice): err = %v, want ErrNotFound", err)
	}
	if err := s.RemoveLink(ctx, tenantB, alice.ID, issuer, "sub-1"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemoveLink(b, alice): err = %v, want ErrNotFound", err)
	}

	// Removing needs the identity the account is linked to, by the ID
	// the store returned.
	if err := s.RemoveLink(ctx, tenantA, bob.ID, issuer, "sub-1"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemoveLink(bob, alice's account): err = %v, want ErrNotFound", err)
	}
	if upper := strings.ToUpper(alice.ID); upper != alice.ID {
		if err := s.RemoveLink(ctx, tenantA, upper, issuer, "sub-1"); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("RemoveLink(%s): err = %v, want ErrNotFound", upper, err)
		}
		wantLinked(t, s, tenantA, "sub-1", alice)
	}
	if err := s.RemoveLink(ctx, tenantA, alice.ID, issuer, "sub-1"); err != nil {
		t.Fatalf("RemoveLink(alice): %v", err)
	}
	if err := s.RemoveLink(ctx, tenantA, alice.ID, issuer, "sub-1"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("second RemoveLink: err = %v, want ErrNotFound", err)
	}
	wantNotLinked(t, s, tenantA, issuer, "sub-1")
	wantLinked(t, s, tenantB, "sub-1", dave)
	wantLinks(t, s, tenantA, alice.ID, l3, l2)
	if err := s.AddLink(ctx, tenantA, bob.ID, l1); err != nil {
		t.Errorf("AddLink(bob) after RemoveLink: %v", err)
	}
	wantLinked(t, s, tenantA, "sub-1", bob)
}

// testLinkWithInsertHook checks that a link is written for the ID that an
// Insert hook returns, and rolled back with a failing Created hook.
func testLinkWithInsertHook(t *testing.T, c Config, s core.Store) {
	want := c.NewID()
	var inserts int
	l := link("hooked", 1)
	id, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "alice@example.com", Link: &l}, "", core.Hooks{Insert: insertHook(c, s, want, &inserts)})
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	if id.ID != want || inserts != 1 {
		t.Fatalf("CreateIdentity = %+v after %d inserts, want ID %s", id, inserts, want)
	}
	wantLinked(t, s, tenantA, "hooked", id)

	failed := link("failed", 1)
	errHook := errors.New("hook failed")
	_, err = s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "bob@example.com", Link: &failed}, "", core.Hooks{
		Created: func(context.Context, any, string, core.Identity) error { return errHook },
	})
	if !errors.Is(err, errHook) {
		t.Fatalf("CreateIdentity with failing hook: err = %v", err)
	}
	wantNotLinked(t, s, tenantA, issuer, "failed")
}

// testResetRemovesLinks checks that a password reset or a verification
// removes the links of an identity whose email was not verified, and
// keeps the others.
func testResetRemovesLinks(t *testing.T, _ Config, s core.Store) {
	now := time.Now()
	for _, verified := range []bool{false, true} {
		email := "unverified@example.com"
		if verified {
			email = "verified@example.com"
		}
		l := link(email, 1)
		id, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: email, EmailVerified: verified, Link: &l}, "", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.IssueToken(ctx, tenantA, id.ID, "reset", email, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ResetWithToken(ctx, tenantA, email, "new", now); err != nil {
			t.Fatalf("ResetWithToken(%s): %v", email, err)
		}
		id.EmailVerified = true
		if verified {
			wantLinked(t, s, tenantA, email, id)
		} else {
			wantNotLinked(t, s, tenantA, issuer, email)
			wantLinks(t, s, tenantA, id.ID)
		}
		wantPassword(t, s, tenantA, email, id, "new")
	}

	// Verifying the email removes the links too.
	l := link("mailed", 1)
	id, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "mailed@example.com", Link: &l}, "", core.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.IssueToken(ctx, tenantA, id.ID, "verify", "verify", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyWithToken(ctx, tenantA, "verify", now); err != nil {
		t.Fatal(err)
	}
	wantNotLinked(t, s, tenantA, issuer, "mailed")

	// Once the email is verified, links stay.
	l2 := link("later", 2)
	if err := s.AddLink(ctx, tenantA, id.ID, l2); err != nil {
		t.Fatal(err)
	}
	if err := s.IssueToken(ctx, tenantA, id.ID, "reset", "reset-later", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResetWithToken(ctx, tenantA, "reset-later", "new", now); err != nil {
		t.Fatal(err)
	}
	id.EmailVerified = true
	wantLinked(t, s, tenantA, "later", id)
}

func testConcurrentLink(t *testing.T, _ Config, s core.Store) {
	users := []core.Identity{
		create(t, s, tenantA, "alice@example.com", "ha"),
		create(t, s, tenantA, "bob@example.com", "hb"),
	}
	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() {
			errs[i] = s.AddLink(ctx, tenantA, users[i%2].ID, link("contested", int64(i)))
		})
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, core.ErrExists):
			t.Errorf("AddLink: %v", err)
		}
	}
	if won != 1 {
		t.Errorf("%d concurrent AddLink calls succeeded, want 1", won)
	}
}

func testSignUpToken(t *testing.T, _ Config, s core.Store) {
	now := time.Now()
	const email = "signup@example.com"
	id, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: email}, "", core.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range []struct{ hash, password string }{{"first", "h1"}, {"second", "h2"}} {
		if err := s.IssueSignUpToken(ctx, tenantA, id.ID, tok.hash, tok.password, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.IssueToken(ctx, tenantA, id.ID, "verify", "resent", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.IssueSignUpToken(ctx, tenantB, id.ID, "other-tenant", "h3", now.Add(time.Minute)); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("IssueSignUpToken(b, a's user) = %v, want ErrNotFound", err)
	}
	if got, err := s.FlowToken(ctx, tenantA, "second", "verify", now); err != nil || got != id.ID {
		t.Fatalf("FlowToken(second) = %q, %v", got, err)
	}
	wantNoPassword(t, s, tenantA, email)
	if err := s.VerifyWithToken(ctx, tenantA, "second", now); err != nil {
		t.Fatal(err)
	}
	id.EmailVerified = true
	wantPassword(t, s, tenantA, email, id, "h2")
	// The first verification ends the other verification tokens.
	for _, hash := range []string{"first", "resent", "second"} {
		if err := s.VerifyWithToken(ctx, tenantA, hash, now); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("VerifyWithToken(%s) after verification = %v, want ErrNotFound", hash, err)
		}
	}
	wantPassword(t, s, tenantA, email, id, "h2")

	// A sign-up token for a verified address sets no password.
	if err := s.IssueSignUpToken(ctx, tenantA, id.ID, "late", "h4", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyWithToken(ctx, tenantA, "late", now); err != nil {
		t.Fatal(err)
	}
	wantPassword(t, s, tenantA, email, id, "h2")
}

func testDisableEndsFlowTokens(t *testing.T, _ Config, s core.Store) {
	now := time.Now()
	alice := create(t, s, tenantA, "alice@example.com", "h1")
	bob := create(t, s, tenantA, "bob@example.com", "h2")
	issue := func(id, kind, hash string) {
		t.Helper()
		if err := s.IssueToken(ctx, tenantA, id, kind, hash, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	issue(alice.ID, "reset", "alice-reset")
	issue(alice.ID, "verify", "alice-verify")
	if err := s.IssueSignUpToken(ctx, tenantA, alice.ID, "alice-signup", "h3", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	issue(bob.ID, "reset", "bob-reset")

	err := s.SetIdentityDisabled(ctx, tenantA, alice.ID, true)
	if errors.Is(err, core.ErrNoDisabledFlag) {
		t.Skip("store has no disabled flag")
	}
	if err != nil {
		t.Fatal(err)
	}
	// Disabling an identity that is disabled already ends tokens too.
	issue(alice.ID, "reset", "alice-reset-while-disabled")
	if err := s.SetIdentityDisabled(ctx, tenantA, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIdentityDisabled(ctx, tenantA, alice.ID, false); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []struct{ hash, kind string }{
		{"alice-reset", "reset"}, {"alice-verify", "verify"}, {"alice-signup", "verify"},
		{"alice-reset-while-disabled", "reset"},
	} {
		if _, err := s.FlowToken(ctx, tenantA, tok.hash, tok.kind, now); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("FlowToken(%s) after disabling = %v, want ErrNotFound", tok.hash, err)
		}
	}
	if got, err := s.FlowToken(ctx, tenantA, "bob-reset", "reset", now); err != nil || got != bob.ID {
		t.Errorf("FlowToken(bob-reset) = %q, %v; another user's token must survive", got, err)
	}
	if _, err := s.ResetWithToken(ctx, tenantA, "alice-reset", "h4", now); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("ResetWithToken(alice-reset) after enabling = %v, want ErrNotFound", err)
	}
	wantPassword(t, s, tenantA, "alice@example.com", alice, "h1")
}
