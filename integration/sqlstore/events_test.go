package sqlstore_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/sqlstore"
	"github.com/tohshi/authent/store"
)

func TestAccountEventOutbox(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		s := newEnv(t, b).store(t, sqlstore.Config{})
		a, err := authent.New(authent.Config{Store: s, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}})
		if err != nil {
			t.Fatal(err)
		}
		tn := a.Default()
		web := authent.WithClientInfo(ctx, authent.ClientInfo{IP: "203.0.113.7", UserAgent: "test agent"})
		const email = "alice@example.com"
		const pw = "correct horse battery staple"

		id, err := tn.Users().CreatePassword(web, authent.SignUp{Email: email, Password: pw})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tn.SignIn(web, authent.Password{Email: "missing@example.com", Password: pw}); authent.CodeOf(err) != authent.CodeInvalidCredentials {
			t.Fatalf("SignIn: %v", err)
		}
		signedIn, err := tn.SignIn(web, authent.Password{Email: email, Password: pw})
		if err != nil {
			t.Fatal(err)
		}
		run := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		run(tn.ChangePassword(web, signedIn.Session.Token, authent.PasswordChange{Current: pw, New: "a new password for Alice"}))
		run(tn.SignOut(web, signedIn.Session.Token))
		run(tn.SignOut(web, signedIn.Session.Token))
		run(s.ChangeEmail(web, tn.ID(), id, email, "new@example.com"))
		link := core.Link{Issuer: "https://idp.example.com", Subject: "provider-user"}
		run(s.AddLink(web, tn.ID(), id, link))
		run(s.RemoveLink(web, tn.ID(), id, link.Issuer, link.Subject))
		consent := core.OAuthRecord{Kind: "consent", Key: "test-consent", Subject: id, Data: []byte("{}")}
		run(s.WriteOAuth(web, tn.ID(), consent))
		run(s.WriteOAuth(web, tn.ID(), core.OAuthRecord{Kind: consent.Kind, Key: consent.Key, Subject: id, Version: 1}))
		run(tn.Users().SetDisabled(web, id, true))
		run(tn.Users().SetDisabled(web, id, true))
		run(tn.Users().SetDisabled(web, id, false))
		run(tn.Users().Delete(web, id))

		events, err := s.AccountEvents(ctx, tn.ID(), 100)
		if err != nil {
			t.Fatal(err)
		}
		want := []authent.AccountEventType{
			authent.AccountSignedUp, authent.AccountSignInFailed, authent.AccountSignInSucceeded,
			authent.AccountPasswordChanged, authent.AccountSessionRevoked, authent.AccountEmailChanged,
			authent.AccountFactorsChanged, authent.AccountFactorsChanged, authent.AccountOAuthConsented,
			authent.AccountOAuthRevoked, authent.AccountUserDisabled, authent.AccountUserEnabled,
			authent.AccountUserDeleted,
		}
		var got []authent.AccountEventType
		for _, e := range events {
			got = append(got, e.Type)
			if e.ID == "" || e.Tenant != tn.ID() || e.OccurredAt.IsZero() ||
				e.IP != "203.0.113.7" || e.UserAgent != "test agent" {
				t.Errorf("event metadata = %+v", e)
			}
			if e.Type == authent.AccountSignInFailed {
				if e.Subject != "" || e.Code != string(authent.CodeUnknownUser) {
					t.Errorf("failure event = %+v", e)
				}
			} else if e.Subject != id || e.Code != "" {
				t.Errorf("account event = %+v", e)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("events = %v, want %v", got, want)
		}
		run(s.AcknowledgeAccountEvent(ctx, "other", events[0].ID))
		if other, err := s.AccountEvents(ctx, "other", 100); err != nil || len(other) != 0 {
			t.Fatalf("cross-tenant read = %+v, %v", other, err)
		}
		if first, err := s.AccountEvents(ctx, tn.ID(), 1); err != nil || len(first) != 1 || first[0].ID != events[0].ID {
			t.Fatalf("outbox read after foreign acknowledgement = %+v, %v", first, err)
		}
		run(s.AcknowledgeAccountEvent(ctx, tn.ID(), events[0].ID))
		run(s.AcknowledgeAccountEvent(ctx, tn.ID(), events[0].ID))
		if first, err := s.AccountEvents(ctx, tn.ID(), 1); err != nil || len(first) != 1 || first[0].ID != events[1].ID {
			t.Fatalf("outbox read after acknowledgement = %+v, %v", first, err)
		}
	})
}

func TestAccountEventsShareMutationTransaction(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		id, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "alice@example.com"}, "old", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		// The caller's rollback removes both the change and its event.
		tx, err := e.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		txCtx := sqlstore.WithTx(ctx, tx)
		if err := s.SetIdentityDisabled(txCtx, "tenant", id.ID, true); err != nil {
			t.Fatal(err)
		}
		if events, err := s.AccountEvents(txCtx, "tenant", 10); err != nil || len(events) != 2 {
			t.Fatalf("events inside transaction = %+v, %v", events, err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if events, err := s.AccountEvents(ctx, "tenant", 10); err != nil || len(events) != 1 {
			t.Fatalf("events after rollback = %+v, %v", events, err)
		}
		// A failed outbox insert must roll the account mutation back,
		// even if the application continues and commits its transaction.
		e.exec(t, "DROP TABLE @account_events")
		tx, err = e.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		txCtx = sqlstore.WithTx(ctx, tx)
		if changed, err := s.ReplacePassword(txCtx, "tenant", id.ID, "old", "new"); err == nil || changed {
			t.Fatalf("password change without the outbox = %v, %v", changed, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if hash, err := s.Password(ctx, "tenant", id.ID); err != nil || hash != "old" {
			t.Fatalf("password after outbox failure = %q, %v", hash, err)
		}
		if _, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "bob@example.com"}, "hash", core.Hooks{}); err == nil {
			t.Fatal("created account without an outbox row")
		}
		if _, err := s.IdentityByEmail(ctx, "tenant", "bob@example.com"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("account creation survived the failed outbox write: %v", err)
		}
		signIn := core.WithSessionEvent(ctx, core.AccountSignInSucceeded)
		session := store.Session{Subject: id.ID, Version: 1, ExpiresAt: time.Now().Add(time.Minute), Data: []byte("{}")}
		if err := s.SaveSession(signIn, "tenant", "key", session); err == nil {
			t.Fatal("saved a session without its sign-in event")
		}
		if _, err := s.LoadSession(ctx, "tenant", "key"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("session survived the failed outbox write: %v", err)
		}
	})
}

func TestSeparateSessionStoreEvents(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		s := newEnv(t, b).store(t, sqlstore.Config{})
		a, err := authent.New(authent.Config{
			Store: s, Ephemeral: authent.NewMemoryStore().Ephemeral(),
			Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
			Hooks: authent.Hooks{MigratePassword: func(context.Context, string, authent.Password) (authent.LegacyAccount, error) {
				return authent.LegacyAccount{Valid: true, EmailVerified: true}, nil
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		tn := a.Default()
		res, err := tn.SignIn(ctx, authent.Password{Email: "alice@example.com", Password: "old"})
		if err != nil {
			t.Fatal(err)
		}
		if err := tn.SignOut(ctx, res.Session.Token); err != nil {
			t.Fatal(err)
		}
		events, err := s.AccountEvents(ctx, tn.ID(), 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 3 || events[0].Type != authent.AccountSignedUp || events[1].Type != authent.AccountSignInSucceeded ||
			events[2].Type != authent.AccountSessionRevoked || events[2].Subject != events[0].Subject {
			t.Fatalf("outbox events = %+v", events)
		}
	})
}

func TestSeparateSQLEphemeralUsesCoreOutbox(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		s := newEnv(t, b).store(t, sqlstore.Config{})
		ephemeral := newEnv(t, b).store(t, sqlstore.Config{})
		a, err := authent.New(authent.Config{Store: s, Ephemeral: ephemeral, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}})
		if err != nil {
			t.Fatal(err)
		}
		tn := a.Default()
		const email, pw = "alice@example.com", "correct horse battery staple"
		if _, err := tn.Users().CreatePassword(ctx, authent.SignUp{Email: email, Password: pw}); err != nil {
			t.Fatal(err)
		}
		res, err := tn.SignIn(ctx, authent.Password{Email: email, Password: pw})
		if err != nil {
			t.Fatal(err)
		}
		if err := tn.SignOut(ctx, res.Session.Token); err != nil {
			t.Fatal(err)
		}
		if events, err := s.AccountEvents(ctx, tn.ID(), 10); err != nil || len(events) != 3 {
			t.Fatalf("core outbox = %+v, %v", events, err)
		}
		if events, err := ephemeral.AccountEvents(ctx, tn.ID(), 10); err != nil || len(events) != 0 {
			t.Fatalf("ephemeral outbox = %+v, %v", events, err)
		}
	})
}

func TestDeviceConsentEvent(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		s := newEnv(t, b).store(t, sqlstore.Config{})
		id, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "alice@example.com"}, "", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		row := core.OAuthRecord{Kind: "device", Key: "device-key", Data: []byte("{}")}
		if err := s.WriteOAuth(ctx, "tenant", row); err != nil {
			t.Fatal(err)
		}
		row.Version = 1
		approve := core.WithDeviceConsent(ctx, id.ID)
		if err := s.WriteOAuth(approve, "tenant", row); err != nil {
			t.Fatal(err)
		}
		if err := s.WriteOAuth(approve, "tenant", row); !errors.Is(err, core.ErrOAuthChanged) {
			t.Fatalf("duplicate approval write: %v", err)
		}
		events, err := s.AccountEvents(ctx, "tenant", 10)
		if err != nil || len(events) != 2 || events[1].Type != authent.AccountOAuthConsented || events[1].Subject != id.ID {
			t.Fatalf("events = %+v, %v", events, err)
		}
	})
}

func TestLogoutJobSharesUserDeletionTransaction(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		id, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "alice@example.com"}, "", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		job := core.OAuthRecord{Kind: "logout_job", Key: "job", Data: []byte("{}")}
		check := func(commit bool) {
			t.Helper()
			tx, err := e.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			txCtx := core.WithOAuthOnDelete(sqlstore.WithTx(ctx, tx), job)
			if err := s.DeleteIdentity(txCtx, "tenant", id.ID); err != nil {
				t.Fatal(err)
			}
			if commit {
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
			} else if err := tx.Rollback(); err != nil {
				t.Fatal(err)
			}
			rows, err := s.OAuthBySubject(ctx, "tenant", job.Kind, "")
			if err != nil || (len(rows) == 1) != commit {
				t.Fatalf("outbox after commit=%t: %v, %v", commit, rows, err)
			}
		}
		check(false)
		check(true)
	})
}
