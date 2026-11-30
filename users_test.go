package authent

import (
	"testing"
	"time"
)

func TestUserSessionManagement(t *testing.T) {
	f := newFixture(t, nil)
	alice, first := f.createPasswordSession(t, "alice@example.com")
	bob, _ := f.createPasswordSession(t, "bob@example.com")
	f.clock.advance(time.Minute)
	second, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	firstSession, err := f.t.Session(ctx, first.Token)
	if err != nil {
		t.Fatal(err)
	}
	users := f.t.Users()
	listed, err := users.ListSessions(ctx, alice)
	if err != nil || len(listed) != 2 {
		t.Fatalf("ListSessions = %+v, %v, want two sessions", listed, err)
	}
	if !equalSession(listed[0], *firstSession) || listed[0].ID == first.Token || listed[1].ID == second.Session.Token {
		t.Fatal("list did not preserve session metadata and keep tokens private")
	}

	other := f.createTenant(t, "other", TenantSettings{})
	_, err = other.Users().ListSessions(ctx, alice)
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
	wantReject(t, other.Users().RevokeSessions(ctx, alice), ErrNotFound, CodeUserNotFound)
	wantReject(t, other.Users().SetDisabled(ctx, alice, true), ErrNotFound, CodeUserNotFound)
	if err := users.RevokeSession(ctx, bob, listed[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.Session(ctx, first.Token); err != nil {
		t.Fatalf("another user revoked the session: %v", err)
	}

	for range 2 {
		if err := users.RevokeSession(ctx, alice, listed[0].ID); err != nil {
			t.Fatal(err)
		}
	}
	_, err = f.t.Session(ctx, first.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	if _, err := f.t.Session(ctx, second.Session.Token); err != nil {
		t.Fatalf("revoking the first session ended the second: %v", err)
	}
	if err := users.RevokeSessions(ctx, alice); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.Session(ctx, second.Session.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	listed, err = users.ListSessions(ctx, bob)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListSessions for another user = %+v, %v, want one session", listed, err)
	}
}
