package sqlstore_test

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/internal/webauthn"
	"github.com/tohshi/authent/sqlstore"
	"github.com/tohshi/authent/store"
)

func TestStage2Storage(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{CredentialKey: bytes.Repeat([]byte{7}, 32)})
		id, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "alice@example.com"}, "old", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		key, err := totp.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		var h totp.RecoveryCodeHash
		h[0] = 1
		if err := s.EnrollTOTP(ctx, "tenant", id.ID, key, 3, []totp.RecoveryCodeHash{h}); err != nil {
			t.Fatal(err)
		}
		got, err := s.TOTP(ctx, "tenant", id.ID)
		if err != nil || !bytes.Equal(got.Key.Secret, key.Secret) {
			t.Fatalf("TOTP = %+v, %v", got, err)
		}
		if _, err := s.TOTP(ctx, "other", id.ID); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("cross-tenant TOTP: %v", err)
		}
		if err := s.AdvanceTOTP(ctx, "tenant", id.ID, 4); err != nil {
			t.Fatal(err)
		}
		if err := s.AdvanceTOTP(ctx, "tenant", id.ID, 4); !errors.Is(err, totp.ErrReplay) {
			t.Fatalf("replay = %v", err)
		}
		if err := s.ConsumeRecovery(ctx, "tenant", id.ID, h); err != nil {
			t.Fatal(err)
		}
		if err := s.ConsumeRecovery(ctx, "tenant", id.ID, h); !errors.Is(err, totp.ErrInvalidRecoveryCode) {
			t.Fatalf("recovery replay = %v", err)
		}
		p := store.Pending{Kind: "mfa", Subject: id.ID, Data: []byte("x"), ExpiresAt: time.Now().Add(time.Minute)}
		if err := s.PutPending(ctx, "tenant", "pending", p); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PeekPending(ctx, "tenant", "pending"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PeekPending(ctx, "other", "pending"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("cross-tenant pending: %v", err)
		}
		if _, err := s.TakePending(ctx, "tenant", "pending"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.TakePending(ctx, "tenant", "pending"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("pending replay = %v", err)
		}
		enrollment := store.Pending{Kind: "enroll_totp", Subject: id.ID, Data: []byte("private-enrollment-key"), ExpiresAt: time.Now().Add(time.Minute)}
		if err := s.PutPending(ctx, "tenant", "enroll", enrollment); err != nil {
			t.Fatal(err)
		}
		var raw []byte
		if err := e.db.QueryRowContext(ctx, e.sql(strings.ReplaceAll("SELECT data FROM @pending WHERE tenant_id = ? AND token_hash = ?", "@", e.prefix)), "tenant", "enroll").Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, enrollment.Data) {
			t.Fatal("pending TOTP key stored in cleartext")
		}
		decoded, err := s.TakePending(ctx, "tenant", "enroll")
		if err != nil || !bytes.Equal(decoded.Data, enrollment.Data) {
			t.Fatalf("pending TOTP = %+v, %v", decoded, err)
		}
		if err := s.PutPending(ctx, "tenant", "expired", store.Pending{Kind: "mfa", Subject: id.ID, ExpiresAt: time.Now().Add(-time.Second)}); err != nil {
			t.Fatal(err)
		}
		if err := s.IssueToken(ctx, "tenant", id.ID, "reset", "expired", time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteExpired(ctx); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"pending", "flow_tokens"} {
			var count int
			q := e.sql(strings.ReplaceAll("SELECT COUNT(*) FROM @"+name+" WHERE token_hash = ?", "@", e.prefix))
			if err := e.db.QueryRowContext(ctx, q, "expired").Scan(&count); err != nil || count != 0 {
				t.Fatalf("expired %s rows=%d err=%v", name, count, err)
			}
		}
		if err := s.IssueToken(ctx, "tenant", id.ID, "reset", "hash", time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ResetWithToken(ctx, "other", "hash", "new", time.Now()); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("cross-tenant reset: %v", err)
		}
		if _, err := s.ResetWithToken(ctx, "tenant", "hash", "new", time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ResetWithToken(ctx, "tenant", "hash", "new", time.Now()); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("reset replay = %v", err)
		}
		if err := s.IssueToken(ctx, "tenant", id.ID, "reset", "race", time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		results := make(chan error, 2)
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := s.ResetWithToken(ctx, "tenant", "race", "newer", time.Now())
				results <- err
			}()
		}
		wg.Wait()
		close(results)
		accepted, rejected := 0, 0
		for err := range results {
			switch {
			case err == nil:
				accepted++
			case errors.Is(err, core.ErrNotFound):
				rejected++
			default:
				t.Fatalf("concurrent reset: %v", err)
			}
		}
		if accepted != 1 || rejected != 1 {
			t.Fatalf("concurrent reset accepted=%d rejected=%d", accepted, rejected)
		}
		cred := webauthn.Credential{ID: []byte("credential"), Subject: id.ID, UserHandle: []byte("handle"), PublicKey: []byte("key"), SignCount: 1}
		if err := s.SavePasskey(ctx, "tenant", cred); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Passkey(ctx, "tenant", cred.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Passkey(ctx, "other", cred.ID); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("cross-tenant passkey: %v", err)
		}
		cred.SignCount = 2
		if err := s.UpdatePasskey(ctx, "tenant", cred); err != nil {
			t.Fatal(err)
		}
		if err := s.UpdatePasskey(ctx, "tenant", cred); !errors.Is(err, webauthn.ErrSignCount) {
			t.Fatalf("passkey counter replay = %v", err)
		}
		zero := webauthn.Credential{ID: []byte("synced"), Subject: id.ID, UserHandle: cred.UserHandle, PublicKey: []byte("key")}
		if err := s.SavePasskey(ctx, "tenant", zero); err != nil {
			t.Fatal(err)
		}
		if err := s.UpdatePasskey(ctx, "tenant", zero); err != nil {
			t.Fatalf("synced passkey first login: %v", err)
		}
		if err := s.UpdatePasskey(ctx, "tenant", zero); err != nil {
			t.Fatalf("synced passkey repeat login: %v", err)
		}
	})
}

func TestFlowTokens(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		for _, users := range []struct {
			name string
			get  func(*testing.T, *env) sqlstore.Users
		}{
			{"Managed", func(*testing.T, *env) sqlstore.Users { return sqlstore.Users{} }},
			{"TimeFlags", func(t *testing.T, e *env) sqlstore.Users { return e.appUsers(t) }},
		} {
			t.Run(users.name, func(t *testing.T) {
				e := newEnv(t, b)
				s := e.store(t, sqlstore.Config{Users: users.get(t, e)})
				id, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "alice@example.com"}, "old", core.Hooks{})
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now()
				for _, h := range []string{"verify-1", "verify-2"} {
					if err := s.IssueToken(ctx, "tenant", id.ID, "verify", h, now.Add(time.Minute)); err != nil {
						t.Fatal(err)
					}
				}
				if got, err := s.FlowToken(ctx, "tenant", "verify-1", "verify", now); err != nil || got != id.ID {
					t.Fatalf("FlowToken = %q, %v", got, err)
				}
				for _, c := range []struct{ tenant, kind string }{{"other", "verify"}, {"tenant", "reset"}} {
					if _, err := s.FlowToken(ctx, c.tenant, "verify-1", c.kind, now); !errors.Is(err, core.ErrNotFound) {
						t.Fatalf("FlowToken(%s, %s) = %v", c.tenant, c.kind, err)
					}
				}
				if _, err := s.FlowToken(ctx, "tenant", "verify-1", "verify", now.Add(2*time.Minute)); !errors.Is(err, core.ErrNotFound) {
					t.Fatalf("expired FlowToken = %v", err)
				}
				// A second link of an address that is already verified
				// changes no row, which MySQL reports as 0 affected.
				for _, h := range []string{"verify-1", "verify-2"} {
					if err := s.VerifyWithToken(ctx, "tenant", h, now); err != nil {
						t.Fatalf("VerifyWithToken(%s): %v", h, err)
					}
				}
				got, err := s.Identity(ctx, "tenant", id.ID)
				if err != nil || !got.EmailVerified {
					t.Fatalf("Identity = %+v, %v", got, err)
				}

				bob, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "bob@example.com"}, "old", core.Hooks{})
				if err != nil {
					t.Fatal(err)
				}
				for _, h := range []string{"reset-1", "reset-2"} {
					if err := s.IssueToken(ctx, "tenant", bob.ID, "reset", h, now.Add(time.Minute)); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.IssueToken(ctx, "tenant", bob.ID, "verify", "verify-bob", now.Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
				if err := s.IssueToken(ctx, "tenant", id.ID, "reset", "reset-alice", now.Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
				if _, err := s.ResetWithToken(ctx, "tenant", "reset-2", "new", now); err != nil {
					t.Fatal(err)
				}
				if _, err := s.ResetWithToken(ctx, "tenant", "reset-1", "newer", now); !errors.Is(err, core.ErrNotFound) {
					t.Fatalf("other reset token after reset: %v", err)
				}
				if _, err := s.FlowToken(ctx, "tenant", "reset-alice", "reset", now); err != nil {
					t.Fatalf("reset token of another user: %v", err)
				}
				if _, err := s.FlowToken(ctx, "tenant", "verify-bob", "verify", now); err != nil {
					t.Fatalf("verification token after reset: %v", err)
				}
				gotBob, hash, err := s.PasswordByEmail(ctx, "tenant", "bob@example.com")
				if err != nil || hash != "new" || !gotBob.EmailVerified {
					t.Fatalf("after reset: %+v, %q, %v", gotBob, hash, err)
				}
			})
		}
	})
}

func TestSavePasskeyConflicts(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		alice, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "alice@example.com"}, "", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		bob, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "bob@example.com"}, "", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		cred := webauthn.Credential{ID: []byte("credential"), Subject: alice.ID, UserHandle: []byte("alice"), PublicKey: []byte("key")}
		if err := s.SavePasskey(ctx, "tenant", cred); err != nil {
			t.Fatal(err)
		}
		other := cred
		other.ID = []byte("other")
		other.UserHandle = []byte("another handle")
		if err := s.SavePasskey(ctx, "tenant", other); !errors.Is(err, core.ErrExists) {
			t.Fatalf("second user handle: %v", err)
		}
		taken := cred
		taken.Subject, taken.UserHandle = bob.ID, []byte("bob")
		if err := s.SavePasskey(ctx, "tenant", taken); !errors.Is(err, core.ErrExists) {
			t.Fatalf("credential of another user: %v", err)
		}
		if err := s.SavePasskey(ctx, "tenant", cred); !errors.Is(err, core.ErrExists) {
			t.Fatalf("same credential again: %v", err)
		}
	})
}
