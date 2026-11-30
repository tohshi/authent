package coretest

import (
	"errors"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/internal/webauthn"
)

// testPasswordOnce checks reading, setting once and removing a password.
func testPasswordOnce(t *testing.T, _ Config, s core.Store) {
	alice := create(t, s, tenantA, "alice@example.com", "")
	if hash, err := s.Password(ctx, tenantA, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("Password without one = %q, %v, want ErrNotFound", hash, err)
	}
	if ok, err := s.ReplacePassword(ctx, tenantB, alice.ID, "", "other"); err != nil || ok {
		t.Errorf("ReplacePassword(b, alice, none) = %v, %v, want false", ok, err)
	}
	if ok, err := s.ReplacePassword(ctx, tenantA, core.NewUUIDv7(), "", "h"); err != nil || ok {
		t.Errorf("ReplacePassword(unknown, none) = %v, %v, want false", ok, err)
	}
	const n = 8
	ok, refused := race(t, n, errNotSet, func() error {
		done, err := s.ReplacePassword(ctx, tenantA, alice.ID, "", "h1")
		if err == nil && !done {
			return errNotSet
		}
		return err
	})
	if ok != 1 || refused != n-1 {
		t.Errorf("%d concurrent ReplacePassword(none): %d set it, %d refused", n, ok, refused)
	}
	if hash, err := s.Password(ctx, tenantA, alice.ID); err != nil || hash != "h1" {
		t.Errorf("Password = %q, %v, want h1", hash, err)
	}
	if ok, err := s.ReplacePassword(ctx, tenantA, alice.ID, "", "h2"); err != nil || ok {
		t.Errorf("ReplacePassword(none) with a password = %v, %v, want false", ok, err)
	}
	if hash, err := s.Password(ctx, tenantB, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("Password(b, alice) = %q, %v, want ErrNotFound", hash, err)
	}
	if err := s.RemovePassword(ctx, tenantB, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemovePassword(b, alice) = %v, want ErrNotFound", err)
	}
	if err := s.RemovePassword(ctx, tenantA, alice.ID); err != nil {
		t.Fatal(err)
	}
	wantNoPassword(t, s, tenantA, alice.Email)
	if err := s.RemovePassword(ctx, tenantA, alice.ID); err != nil {
		t.Errorf("RemovePassword without one: %v", err)
	}
	if err := s.RemovePassword(ctx, tenantA, core.NewUUIDv7()); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemovePassword(unknown) = %v, want ErrNotFound", err)
	}
}

// errNotSet is a ReplacePassword that changed nothing.
var errNotSet = errors.New("not set")

// testChangeEmail checks that an email change keeps emails unique, marks
// the address verified and ends the identity's flow tokens.
func testChangeEmail(t *testing.T, _ Config, s core.Store) {
	now := time.Now()
	alice := create(t, s, tenantA, "alice@example.com", "h1")
	bob := create(t, s, tenantA, "bob@example.com", "h2")
	create(t, s, tenantB, "carol@example.com", "")
	for _, tok := range []struct{ id, kind, hash string }{
		{alice.ID, "reset", "alice-reset"},
		{alice.ID, "verify", "alice-verify"},
		{bob.ID, "reset", "bob-reset"},
	} {
		if err := s.IssueToken(ctx, tenantA, tok.id, tok.kind, tok.hash, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}

	if err := s.ChangeEmail(ctx, tenantA, alice.ID, alice.Email, bob.Email); !errors.Is(err, core.ErrExists) {
		t.Errorf("ChangeEmail to bob's address = %v, want ErrExists", err)
	}
	if err := s.ChangeEmail(ctx, tenantA, alice.ID, "old@example.com", "new@example.com"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("ChangeEmail from a stale address = %v, want ErrNotFound", err)
	}
	if err := s.ChangeEmail(ctx, tenantB, alice.ID, alice.Email, "new@example.com"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("ChangeEmail(b, alice) = %v, want ErrNotFound", err)
	}
	if _, err := s.FlowToken(ctx, tenantA, "alice-reset", "reset", now); err != nil {
		t.Errorf("a failed change ended a token: %v", err)
	}

	// Another tenant may have the address.
	if err := s.ChangeEmail(ctx, tenantA, alice.ID, alice.Email, "carol@example.com"); err != nil {
		t.Fatalf("ChangeEmail: %v", err)
	}
	want := core.Identity{ID: alice.ID, Email: "carol@example.com", EmailVerified: true}
	if got, err := s.Identity(ctx, tenantA, alice.ID); err != nil || got != want {
		t.Errorf("Identity after ChangeEmail = %+v, %v, want %+v", got, err, want)
	}
	if got, err := s.IdentityByEmail(ctx, tenantA, "carol@example.com"); err != nil || got != want {
		t.Errorf("IdentityByEmail(new) = %+v, %v, want %+v", got, err, want)
	}
	if _, err := s.IdentityByEmail(ctx, tenantA, "alice@example.com"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("IdentityByEmail(old) = %v, want ErrNotFound", err)
	}
	wantPassword(t, s, tenantA, "carol@example.com", want, "h1")
	for _, hash := range []string{"alice-reset", "alice-verify"} {
		if _, err := s.FlowToken(ctx, tenantA, hash, hash[len("alice-"):], now); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("FlowToken(%s) after ChangeEmail = %v, want ErrNotFound", hash, err)
		}
	}
	if id, err := s.FlowToken(ctx, tenantA, "bob-reset", "reset", now); err != nil || id != bob.ID {
		t.Errorf("FlowToken(bob-reset) = %q, %v, want bob", id, err)
	}
	// The old address is free again.
	if _, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "alice@example.com"}, "", core.Hooks{}); err != nil {
		t.Errorf("CreateIdentity with the old address: %v", err)
	}

	// Two identities race for one address; one gets it.
	dave := create(t, s, tenantA, "dave@example.com", "")
	ids := map[string]string{bob.ID: bob.Email, dave.ID: dave.Email}
	ch := make(chan string, len(ids))
	for id := range ids {
		ch <- id
	}
	ok, taken := race(t, len(ids), core.ErrExists, func() error {
		id := <-ch
		return s.ChangeEmail(ctx, tenantA, id, ids[id], "shared@example.com")
	})
	if ok != 1 || taken != 1 {
		t.Errorf("concurrent ChangeEmail to one address: %d changed, %d taken", ok, taken)
	}
}

// testListIdentities checks the filter, order and pages of
// ListIdentities.
func testListIdentities(t *testing.T, _ Config, s core.Store) {
	emails := []string{"b_x@example.com", "bob@example.com", "b%y@example.com", "anne@example.com", "bo@example.org"}
	byEmail := map[string]core.Identity{}
	for _, e := range emails {
		byEmail[e] = create(t, s, tenantA, e, "")
	}
	create(t, s, tenantB, "bob@example.net", "")
	list := func(prefix, after string, limit int) []string {
		t.Helper()
		got, err := s.ListIdentities(ctx, tenantA, prefix, after, limit)
		if err != nil {
			t.Fatalf("ListIdentities(%q, %q, %d): %v", prefix, after, limit, err)
		}
		var out []string
		for _, id := range got {
			if id != byEmail[id.Email] {
				t.Errorf("ListIdentities returned %+v, want %+v", id, byEmail[id.Email])
			}
			out = append(out, id.Email)
		}
		return out
	}
	wantList := func(got []string, want ...string) {
		t.Helper()
		if len(got) != len(want) {
			t.Errorf("ListIdentities = %q, want %q", got, want)
			return
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("ListIdentities = %q, want %q", got, want)
				return
			}
		}
	}
	wantList(list("", "", 10), "anne@example.com", "b%y@example.com", "b_x@example.com", "bo@example.org", "bob@example.com")
	wantList(list("bo", "", 10), "bo@example.org", "bob@example.com")
	wantList(list("", "anne@example.com", 2), "b%y@example.com", "b_x@example.com")
	wantList(list("", "bo@example.org", 2), "bob@example.com")
	// Wildcards in the prefix match only themselves.
	wantList(list("b_", "", 10), "b_x@example.com")
	wantList(list("b%", "", 10), "b%y@example.com")
	wantList(list("zed", "", 10))
	wantList(list("", "", 0))
}

// testFactorRemoval checks removing TOTP and all second factors, and
// that recovery codes exist only with a TOTP key.
func testFactorRemoval(t *testing.T, _ Config, s core.Store) {
	alice := create(t, s, tenantA, "alice@example.com", "h1")
	if err := s.ReplaceRecovery(ctx, tenantA, alice.ID, []totp.RecoveryCodeHash{recoveryHash(1)}); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("ReplaceRecovery without TOTP = %v, want ErrNotFound", err)
	}
	if n, err := s.RecoveryCodes(ctx, tenantA, alice.ID); err != nil || n != 0 {
		t.Errorf("RecoveryCodes = %d, %v, want 0", n, err)
	}
	if err := s.RemoveTOTP(ctx, tenantA, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemoveTOTP without TOTP = %v, want ErrNotFound", err)
	}
	enroll := func() {
		t.Helper()
		if err := s.EnrollTOTP(ctx, tenantA, alice.ID, core.TOTP{Secret: []byte("sealed")}, []totp.RecoveryCodeHash{recoveryHash(1), recoveryHash(2)}); err != nil {
			t.Fatal(err)
		}
	}
	enroll()
	if n, err := s.RecoveryCodes(ctx, tenantA, alice.ID); err != nil || n != 2 {
		t.Errorf("RecoveryCodes = %d, %v, want 2", n, err)
	}
	if n, err := s.RecoveryCodes(ctx, tenantB, alice.ID); err != nil || n != 0 {
		t.Errorf("RecoveryCodes(b, alice) = %d, %v, want 0", n, err)
	}
	if err := s.ReplaceRecovery(ctx, tenantA, alice.ID, []totp.RecoveryCodeHash{recoveryHash(3), recoveryHash(4), recoveryHash(5)}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.RecoveryCodes(ctx, tenantA, alice.ID); err != nil || n != 3 {
		t.Errorf("RecoveryCodes after ReplaceRecovery = %d, %v, want 3", n, err)
	}
	if err := s.RemoveTOTP(ctx, tenantB, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemoveTOTP(b, alice) = %v, want ErrNotFound", err)
	}
	if err := s.RemoveTOTP(ctx, tenantA, alice.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TOTP(ctx, tenantA, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("TOTP after RemoveTOTP = %v, want ErrNotFound", err)
	}
	if err := s.ConsumeRecovery(ctx, tenantA, alice.ID, recoveryHash(3)); err == nil {
		t.Error("a recovery code outlived its TOTP key")
	}
	wantPassword(t, s, tenantA, alice.Email, alice, "h1")

	// Regenerating codes while the key is removed never leaves codes
	// without a key.
	for range 4 {
		enroll()
		replace := func() error {
			return s.ReplaceRecovery(ctx, tenantA, alice.ID, []totp.RecoveryCodeHash{recoveryHash(6)})
		}
		remove := func() error { return s.RemoveTOTP(ctx, tenantA, alice.ID) }
		fns := make(chan func() error, 2)
		fns <- replace
		fns <- remove
		race(t, 2, core.ErrNotFound, func() error { return (<-fns)() })
		if _, err := s.TOTP(ctx, tenantA, alice.ID); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("TOTP after RemoveTOTP = %v, want ErrNotFound", err)
		}
		if n, err := s.RecoveryCodes(ctx, tenantA, alice.ID); err != nil || n != 0 {
			t.Fatalf("RecoveryCodes after racing RemoveTOTP = %d, %v, want 0", n, err)
		}
	}

	enroll()
	cred := webauthn.Credential{ID: []byte("alice-key"), Subject: alice.ID, UserHandle: []byte("alice"), PublicKey: []byte("key")}
	if err := s.SavePasskey(ctx, tenantA, cred); err != nil {
		t.Fatal(err)
	}
	bob := create(t, s, tenantA, "bob@example.com", "")
	bobCred := webauthn.Credential{ID: []byte("bob-key"), Subject: bob.ID, UserHandle: []byte("bob"), PublicKey: []byte("key")}
	if err := s.SavePasskey(ctx, tenantA, bobCred); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveFactors(ctx, tenantB, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemoveFactors(b, alice) = %v, want ErrNotFound", err)
	}
	if err := s.RemoveFactors(ctx, tenantA, alice.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TOTP(ctx, tenantA, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("TOTP after RemoveFactors = %v, want ErrNotFound", err)
	}
	if n, err := s.RecoveryCodes(ctx, tenantA, alice.ID); err != nil || n != 0 {
		t.Errorf("RecoveryCodes after RemoveFactors = %d, %v, want 0", n, err)
	}
	if got, err := s.ListPasskeys(ctx, tenantA, alice.ID); err != nil || len(got) != 0 {
		t.Errorf("ListPasskeys after RemoveFactors = %+v, %v, want none", got, err)
	}
	if got, err := s.ListPasskeys(ctx, tenantA, bob.ID); err != nil || len(got) != 1 {
		t.Errorf("ListPasskeys(bob) after RemoveFactors(alice) = %+v, %v, want one", got, err)
	}
	wantPassword(t, s, tenantA, alice.Email, alice, "h1")
	if err := s.RemoveFactors(ctx, tenantA, core.NewUUIDv7()); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemoveFactors(unknown) = %v, want ErrNotFound", err)
	}
}

// testRemovePasskey checks renaming and removing passkeys, and that the
// last way to sign in stays.
func testRemovePasskey(t *testing.T, _ Config, s core.Store) {
	alice := create(t, s, tenantA, "alice@example.com", "")
	bob := create(t, s, tenantA, "bob@example.com", "h1")
	created := time.Unix(1_800_000_000, 0)
	save := func(subject, id string) webauthn.Credential {
		t.Helper()
		c := webauthn.Credential{ID: []byte(id), Subject: subject, UserHandle: []byte(subject), PublicKey: []byte("key"), CreatedAt: created, Name: id}
		if err := s.SavePasskey(ctx, tenantA, c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	one, two := save(alice.ID, "one"), save(alice.ID, "two")
	bobKey := save(bob.ID, "bob")

	if err := s.RenamePasskey(ctx, tenantA, bob.ID, one.ID, "mine"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RenamePasskey of another's passkey = %v, want ErrNotFound", err)
	}
	if err := s.RenamePasskey(ctx, tenantB, alice.ID, one.ID, "mine"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RenamePasskey(b) = %v, want ErrNotFound", err)
	}
	if err := s.RenamePasskey(ctx, tenantA, alice.ID, []byte("unknown"), "mine"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RenamePasskey(unknown) = %v, want ErrNotFound", err)
	}
	if err := s.RenamePasskey(ctx, tenantA, alice.ID, one.ID, "Laptop"); err != nil {
		t.Fatal(err)
	}
	// A sign-in that read the passkey before the rename keeps it.
	counted := one
	counted.SignCount = 1
	if err := s.UpdatePasskey(ctx, tenantA, counted); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Passkey(ctx, tenantA, one.ID); err != nil || got.Name != "Laptop" || !got.CreatedAt.Equal(created) || got.SignCount != 1 {
		t.Errorf("Passkey after rename and sign-in = %+v, %v", got, err)
	}

	if err := s.RemovePasskey(ctx, tenantA, bob.ID, one.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemovePasskey of another's passkey = %v, want ErrNotFound", err)
	}
	if err := s.RemovePasskey(ctx, tenantB, alice.ID, one.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemovePasskey(b) = %v, want ErrNotFound", err)
	}
	// Both passkeys are alice's only way to sign in: removing both at
	// once removes one.
	ids := make(chan []byte, 2)
	ids <- one.ID
	ids <- two.ID
	if ok, last := race(t, 2, core.ErrLastSignIn, func() error { return s.RemovePasskey(ctx, tenantA, alice.ID, <-ids) }); ok != 1 || last != 1 {
		t.Errorf("concurrent RemovePasskey of the last two: %d removed, %d refused", ok, last)
	}
	left, err := s.ListPasskeys(ctx, tenantA, alice.ID)
	if err != nil || len(left) != 1 {
		t.Fatalf("ListPasskeys after removal = %+v, %v, want one", left, err)
	}
	if err := s.RemovePasskey(ctx, tenantA, alice.ID, left[0].ID); !errors.Is(err, core.ErrLastSignIn) {
		t.Errorf("RemovePasskey of the last one = %v, want ErrLastSignIn", err)
	}
	// With a link, the passkey can go.
	l := link("alice-at-idp", 1)
	if err := s.AddLink(ctx, tenantA, alice.ID, l); err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePasskey(ctx, tenantA, alice.ID, left[0].ID); err != nil {
		t.Errorf("RemovePasskey with a link: %v", err)
	}
	if err := s.RemovePasskey(ctx, tenantA, alice.ID, left[0].ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemovePasskey again = %v, want ErrNotFound", err)
	}
	// With a password, so can the last one.
	if err := s.RemovePasskey(ctx, tenantA, bob.ID, bobKey.ID); err != nil {
		t.Errorf("RemovePasskey with a password: %v", err)
	}
}

// testOAuthBySubject checks listing the OAuth records of a subject.
func testOAuthBySubject(t *testing.T, _ Config, s core.Store) {
	alice := create(t, s, tenantA, "alice@example.com", "")
	bob := create(t, s, tenantA, "bob@example.com", "")
	expires := time.Unix(2_000_000_000, 0)
	write := func(kind, key, subject string) {
		t.Helper()
		if err := s.WriteOAuth(ctx, tenantA, core.OAuthRecord{Kind: kind, Key: key, Subject: subject, ExpiresAt: expires, Data: []byte(key)}); err != nil {
			t.Fatal(err)
		}
	}
	write("consent", "c2", alice.ID)
	write("consent", "c1", alice.ID)
	write("grant", "g1", alice.ID)
	write("consent", "c3", bob.ID)
	got, err := s.OAuthBySubject(ctx, tenantA, "consent", alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Key != "c1" || got[1].Key != "c2" || string(got[0].Data) != "c1" ||
		got[0].Version != 1 || got[0].Subject != alice.ID || got[0].Kind != "consent" || !got[0].ExpiresAt.Equal(expires) {
		t.Errorf("OAuthBySubject(consent, alice) = %+v", got)
	}
	if got, err := s.OAuthBySubject(ctx, tenantB, "consent", alice.ID); err != nil || len(got) != 0 {
		t.Errorf("OAuthBySubject(b, consent, alice) = %+v, %v, want none", got, err)
	}
}
