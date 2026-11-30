package authent

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// logoutReceiver is a relying party's back-channel logout endpoint.
type logoutReceiver struct {
	mu     sync.Mutex
	tokens []string
	status int
}

func (l *logoutReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r.Method == http.MethodPost && r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" && r.ParseForm() == nil {
		l.tokens = append(l.tokens, r.PostForm.Get("logout_token"))
	}
	w.WriteHeader(l.status)
}

func (l *logoutReceiver) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.tokens
	l.tokens = nil
	return out
}

func logoutFixture(t *testing.T) (*fixture, *logoutReceiver) {
	t.Helper()
	rp := &logoutReceiver{status: http.StatusOK}
	srv := httptest.NewUnstartedServer(rp)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f := newFixture(t, func(c *Config) {
		c.Tenant = &TenantSettings{Issuer: opIssuer, LoginURL: "/login", ConsentURL: "/consent"}
		c.HTTPClient = srv.Client()
	})
	activateKey(t, f.t, "RS256")
	if err := f.t.Clients().Set(ctx, OAuthClient{
		ID: opClient, Secret: opSecret, RedirectURIs: []string{opRedirect}, BackchannelLogoutURI: srv.URL + "/logout",
	}); err != nil {
		t.Fatal(err)
	}
	return f, rp
}

// signInToPortal signs a user in to the portal and returns the session token
// and ID.
func signInToPortal(t *testing.T, f *fixture, email string) (token, sid string) {
	t.Helper()
	res, err := f.t.SignIn(ctx, Password{Email: email, Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opExchange(f.t, opCode(t, f.t, res.Session.Token)); err != nil {
		t.Fatal(err)
	}
	s, err := f.t.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	return res.Session.Token, s.ID
}

func TestBackchannelLogout(t *testing.T) {
	f, rp := logoutFixture(t)
	alice, _ := f.createPasswordSession(t, "alice@example.com")
	token, sid := signInToPortal(t, f, "alice@example.com")
	_, otherSID := signInToPortal(t, f, "alice@example.com")
	// A session that signed in to no client.
	plain, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.t.SignOut(ctx, plain.Session.Token); err != nil {
		t.Fatal(err)
	}
	if got := rp.take(); len(got) != 0 {
		t.Fatalf("logout of a session without clients sent %d tokens", len(got))
	}

	if err := f.t.SignOut(ctx, token); err != nil {
		t.Fatal(err)
	}
	got := rp.take()
	if len(got) != 1 {
		t.Fatalf("sign-out sent %d logout tokens", len(got))
	}
	header, claims := jwtPart(t, got[0], 0), jwtPart(t, got[0], 1)
	events, _ := claims["events"].(map[string]any)
	if header["typ"] != "logout+jwt" || claims["iss"] != opIssuer || claims["aud"] != opClient || claims["sub"] != alice ||
		claims["sid"] != sid || events[logoutEvent] == nil || claims["nonce"] != nil || claims["jti"] == nil ||
		claims["exp"].(float64)-claims["iat"].(float64) != logoutTokenTTL.Seconds() {
		t.Errorf("logout token header %v, claims %v", header, claims)
	}

	// Ending all sessions tells the client about each.
	_, thirdSID := signInToPortal(t, f, "alice@example.com")
	if err := f.t.Users().RevokeSessions(ctx, alice); err != nil {
		t.Fatal(err)
	}
	sids := map[any]bool{}
	for _, raw := range rp.take() {
		sids[jwtPart(t, raw, 1)["sid"]] = true
	}
	if len(sids) != 2 || !sids[otherSID] || !sids[thirdSID] {
		t.Errorf("RevokeSessions told sessions %v", sids)
	}

	// A relying party that fails does not fail the sign-out.
	token, _ = signInToPortal(t, f, "alice@example.com")
	rp.status = http.StatusInternalServerError
	f.obs.take()
	if err := f.t.SignOut(ctx, token); err != nil {
		t.Fatalf("SignOut with a failing relying party: %v", err)
	}
	var failed bool
	for _, e := range f.obs.take() {
		failed = failed || e.Op == OpBackchannelLogout && e.Outcome == OutcomeError
	}
	if !failed || len(rp.take()) != 1 {
		t.Errorf("failed delivery was not observed")
	}
	rp.status = http.StatusOK

	// Deleting the user tells the client about every session that
	// signed in to it, although the grants go with the user.
	signInToPortal(t, f, "alice@example.com")
	if err := f.t.Users().Delete(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if got := rp.take(); len(got) != 5 {
		t.Errorf("deletion sent %d logout tokens", len(got))
	}
}

func TestBackchannelLogoutOfOtherSessions(t *testing.T) {
	f, rp := logoutFixture(t)
	alice, _ := f.createPasswordSession(t, "alice@example.com")
	current, _ := signInToPortal(t, f, "alice@example.com")
	_, otherSID := signInToPortal(t, f, "alice@example.com")
	if err := f.t.RevokeOtherSessions(ctx, current); err != nil {
		t.Fatal(err)
	}
	if got := rp.take(); len(got) != 1 || jwtPart(t, got[0], 1)["sid"] != otherSID {
		t.Errorf("RevokeOtherSessions sent %v", got)
	}
	// Disabling the user tells the client about every session that
	// signed in to it.
	if err := f.t.Users().SetDisabled(ctx, alice, true); err != nil {
		t.Fatal(err)
	}
	if got := rp.take(); len(got) != 2 {
		t.Errorf("disabling sent %d logout tokens", len(got))
	}

	m, err := f.t.OpenIDConfiguration()
	if err != nil || m["backchannel_logout_supported"] != true || m["backchannel_logout_session_supported"] != true {
		t.Errorf("metadata = %v, %v", m, err)
	}
	if err := f.t.Clients().Set(ctx, OAuthClient{
		ID: "bad", Secret: opSecret, RedirectURIs: []string{opRedirect}, BackchannelLogoutURI: "http://rp.example.com/logout",
	}); CodeOf(err) != CodeInvalidRequest {
		t.Errorf("insecure back-channel logout URI = %v", err)
	}
}
