package coretest

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/rebac"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/internal/webauthn"
	"github.com/tohshi/authent/store"
)

// race runs fn n times concurrently and counts the calls that succeed
// and those that fail with want. Any other error fails t.
func race(t *testing.T, n int, want error, fn func() error) (ok, rejected int) {
	t.Helper()
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		others []error
	)
	for range n {
		wg.Go(func() {
			err := fn()
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, want):
				rejected++
			default:
				others = append(others, err)
			}
		})
	}
	wg.Wait()
	if len(others) > 0 {
		t.Fatalf("unexpected errors: %v", others)
	}
	return ok, rejected
}

func recoveryHash(b byte) totp.RecoveryCodeHash {
	var h totp.RecoveryCodeHash
	h[0] = b
	return h
}

// testConcurrentTOTP checks that a TOTP counter and a recovery code are
// each accepted once when several requests use them at the same time.
func testConcurrentTOTP(t *testing.T, _ Config, s core.Store) {
	alice := create(t, s, tenantA, "alice@example.com", "")
	h := recoveryHash(1)
	if err := s.EnrollTOTP(ctx, tenantA, alice.ID, core.TOTP{Secret: []byte("sealed"), LastCounter: 10}, []totp.RecoveryCodeHash{h, recoveryHash(2)}); err != nil {
		t.Fatal(err)
	}
	const n = 8
	if ok, replays := race(t, n, totp.ErrReplay, func() error { return s.AdvanceTOTP(ctx, tenantA, alice.ID, 11) }); ok != 1 || replays != n-1 {
		t.Errorf("%d concurrent AdvanceTOTP(11): %d accepted, %d replays", n, ok, replays)
	}
	for _, counter := range []uint64{11, 10, 3} {
		if err := s.AdvanceTOTP(ctx, tenantA, alice.ID, counter); !errors.Is(err, totp.ErrReplay) {
			t.Errorf("AdvanceTOTP(%d) after 11 = %v, want ErrReplay", counter, err)
		}
	}
	if got, err := s.TOTP(ctx, tenantA, alice.ID); err != nil || got.LastCounter != 11 {
		t.Errorf("TOTP = %+v, %v, want LastCounter 11", got, err)
	}
	if ok, used := race(t, n, totp.ErrInvalidRecoveryCode, func() error { return s.ConsumeRecovery(ctx, tenantA, alice.ID, h) }); ok != 1 || used != n-1 {
		t.Errorf("%d concurrent ConsumeRecovery: %d accepted, %d rejected", n, ok, used)
	}
	// The other code is still unused.
	if err := s.ConsumeRecovery(ctx, tenantA, alice.ID, recoveryHash(2)); err != nil {
		t.Errorf("ConsumeRecovery of the other code: %v", err)
	}
}

// testPasskeySignCount checks the compare-and-swap of UpdatePasskey: a
// counter in use must grow, may never drop back to 0, and of racing
// updates to the same value only one succeeds.
func testPasskeySignCount(t *testing.T, _ Config, s core.Store) {
	alice := create(t, s, tenantA, "alice@example.com", "")
	cred := webauthn.Credential{ID: []byte("counted"), Subject: alice.ID, UserHandle: []byte("alice"), PublicKey: []byte("key"), SignCount: 1}
	if err := s.SavePasskey(ctx, tenantA, cred); err != nil {
		t.Fatal(err)
	}
	update := func(count uint32) error {
		c := cred
		c.SignCount = count
		return s.UpdatePasskey(ctx, tenantA, c)
	}
	if err := update(2); err != nil {
		t.Fatalf("UpdatePasskey(2): %v", err)
	}
	for _, count := range []uint32{2, 1, 0} {
		if err := update(count); !errors.Is(err, webauthn.ErrSignCount) {
			t.Errorf("UpdatePasskey(%d) after 2 = %v, want ErrSignCount", count, err)
		}
	}
	const n = 8
	if ok, rejected := race(t, n, webauthn.ErrSignCount, func() error { return update(5) }); ok != 1 || rejected != n-1 {
		t.Errorf("%d concurrent UpdatePasskey(5): %d accepted, %d rejected", n, ok, rejected)
	}
	if got, err := s.Passkey(ctx, tenantA, cred.ID); err != nil || got.SignCount != 5 {
		t.Errorf("Passkey = %+v, %v, want SignCount 5", got, err)
	}

	// An authenticator without a counter reports 0 every time.
	synced := webauthn.Credential{ID: []byte("synced"), Subject: alice.ID, UserHandle: []byte("alice"), PublicKey: []byte("key")}
	if err := s.SavePasskey(ctx, tenantA, synced); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.UpdatePasskey(ctx, tenantA, synced); err != nil {
			t.Errorf("UpdatePasskey of a passkey without a counter: %v", err)
		}
	}

	unknown := cred
	unknown.ID = []byte("unknown")
	if err := s.UpdatePasskey(ctx, tenantA, unknown); !errors.Is(err, webauthn.ErrCredentialNotFound) {
		t.Errorf("UpdatePasskey of an unknown passkey = %v, want ErrCredentialNotFound", err)
	}
	bob := create(t, s, tenantA, "bob@example.com", "")
	stolen := cred
	stolen.Subject, stolen.SignCount = bob.ID, 9
	if err := s.UpdatePasskey(ctx, tenantA, stolen); !errors.Is(err, webauthn.ErrCredentialNotFound) {
		t.Errorf("UpdatePasskey with another subject = %v, want ErrCredentialNotFound", err)
	}
}

// testDeleteIdentityCascade checks that DeleteIdentity removes every
// record of the identity, and nothing of another identity, and that a
// new identity with the same ID does not inherit any of them.
func testDeleteIdentityCascade(t *testing.T, c Config, s core.Store) {
	id := c.NewID()
	var calls int
	alice, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "alice@example.com"}, "h1", core.Hooks{Insert: insertHook(c, s, id, &calls)})
	if err != nil {
		t.Fatal(err)
	}
	bob := create(t, s, tenantA, "bob@example.com", "h2")
	eph := s.Ephemeral()
	pending, _ := eph.(store.PendingStore)
	expires := time.Now().Add(time.Hour)
	relationships := s.Relationships(tenantA)
	for i, u := range []core.Identity{alice, bob} {
		tag := []byte{byte('a' + i)}
		suffix := string(tag)
		if err := s.EnrollTOTP(ctx, tenantA, u.ID, core.TOTP{Secret: tag}, []totp.RecoveryCodeHash{recoveryHash(byte(i + 1))}); err != nil {
			t.Fatal(err)
		}
		if err := s.SavePasskey(ctx, tenantA, webauthn.Credential{ID: []byte("passkey-" + suffix), Subject: u.ID, UserHandle: tag, PublicKey: tag}); err != nil {
			t.Fatal(err)
		}
		if err := s.IssueToken(ctx, tenantA, u.ID, "reset", "reset-"+suffix, expires); err != nil {
			t.Fatal(err)
		}
		if err := s.AddLink(ctx, tenantA, u.ID, core.Link{Issuer: "https://idp.example", Subject: suffix, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := s.WriteOAuth(ctx, tenantA, core.OAuthRecord{Kind: "grant", Key: suffix, Subject: u.ID, ExpiresAt: expires, Data: tag}); err != nil {
			t.Fatal(err)
		}
		if err := eph.SaveSession(ctx, tenantA, "session-"+suffix, store.Session{Subject: u.ID, Version: 1, ExpiresAt: expires, Data: tag}); err != nil {
			t.Fatal(err)
		}
		if pending != nil {
			if err := pending.PutPending(ctx, tenantA, "pending-"+suffix, store.Pending{Kind: "mfa", Subject: u.ID, ExpiresAt: expires}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := relationships.Write(ctx, []rebac.Tuple{rebac.MustParseTuple("doc:" + suffix + "#viewer@user:" + u.ID)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteIdentity(ctx, tenantA, alice.ID); err != nil {
		t.Fatal(err)
	}

	// Alice's records are gone, even for a new identity with her ID.
	again, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "carol@example.com"}, "", core.Hooks{Insert: insertHook(c, s, id, &calls)})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != alice.ID {
		t.Fatalf("new identity has ID %q, want %q", again.ID, alice.ID)
	}
	wantNoPassword(t, s, tenantA, "alice@example.com")
	wantNoPassword(t, s, tenantA, "carol@example.com")
	if _, err := s.TOTP(ctx, tenantA, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("TOTP after deletion = %v", err)
	}
	if err := s.ConsumeRecovery(ctx, tenantA, alice.ID, recoveryHash(1)); !errors.Is(err, totp.ErrInvalidRecoveryCode) {
		t.Errorf("ConsumeRecovery after deletion = %v", err)
	}
	if _, err := s.Passkey(ctx, tenantA, []byte("passkey-a")); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("Passkey after deletion = %v", err)
	}
	if got, err := s.ListPasskeys(ctx, tenantA, alice.ID); err != nil || len(got) != 0 {
		t.Errorf("ListPasskeys after deletion = %v, %v", got, err)
	}
	if _, err := s.FlowToken(ctx, tenantA, "reset-a", "reset", time.Now()); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("FlowToken after deletion = %v", err)
	}
	if _, err := s.IdentityByLink(ctx, tenantA, "https://idp.example", "a"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("IdentityByLink after deletion = %v", err)
	}
	if got, err := s.Links(ctx, tenantA, alice.ID); err != nil || len(got) != 0 {
		t.Errorf("Links after deletion = %v, %v", got, err)
	}
	if _, err := s.OAuth(ctx, tenantA, "grant", "a"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("OAuth after deletion = %v", err)
	}
	if _, err := eph.LoadSession(ctx, tenantA, "session-a"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("LoadSession after deletion = %v", err)
	}
	if pending != nil {
		if _, err := pending.PeekPending(ctx, tenantA, "pending-a"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("PeekPending after deletion = %v", err)
		}
	}
	head, err := relationships.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkTuples(t, relationships, head, rebac.MustParseTuple("doc:b#viewer@user:"+bob.ID))

	// Bob's records are untouched.
	wantPassword(t, s, tenantA, "bob@example.com", bob, "h2")
	if got, err := s.TOTP(ctx, tenantA, bob.ID); err != nil || string(got.Secret) != "b" {
		t.Errorf("Bob's TOTP = %+v, %v", got, err)
	}
	if _, err := s.Passkey(ctx, tenantA, []byte("passkey-b")); err != nil {
		t.Errorf("Bob's passkey: %v", err)
	}
	if got, err := s.FlowToken(ctx, tenantA, "reset-b", "reset", time.Now()); err != nil || got != bob.ID {
		t.Errorf("Bob's flow token = %q, %v", got, err)
	}
	if got, err := s.IdentityByLink(ctx, tenantA, "https://idp.example", "b"); err != nil || got.ID != bob.ID {
		t.Errorf("Bob's link = %+v, %v", got, err)
	}
	if _, err := s.OAuth(ctx, tenantA, "grant", "b"); err != nil {
		t.Errorf("Bob's OAuth record: %v", err)
	}
	if _, err := eph.LoadSession(ctx, tenantA, "session-b"); err != nil {
		t.Errorf("Bob's session: %v", err)
	}
	if pending != nil {
		if _, err := pending.PeekPending(ctx, tenantA, "pending-b"); err != nil {
			t.Errorf("Bob's pending flow: %v", err)
		}
	}
	if err := s.ConsumeRecovery(ctx, tenantA, bob.ID, recoveryHash(2)); err != nil {
		t.Errorf("Bob's recovery code: %v", err)
	}
}
