package authent

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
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

type logoutTestTransport struct{ receiver http.Handler }

func (t logoutTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	response := httptest.NewRecorder()
	t.receiver.ServeHTTP(response, req)
	return response.Result(), nil
}

func logoutFixture(t *testing.T, edit ...func(*Config)) (*fixture, *logoutReceiver) {
	t.Helper()
	rp := &logoutReceiver{status: http.StatusOK}
	f := newFixture(t, func(c *Config) {
		c.Tenant = &TenantSettings{Issuer: opIssuer, LoginURL: "/login", ConsentURL: "/consent"}
		for _, fn := range edit {
			fn(c)
		}
	})
	f.a.logoutClient = &http.Client{Transport: logoutTestTransport{receiver: rp}}
	activateKey(t, f.t, "RS256")
	if err := f.t.Clients().Set(ctx, OAuthClient{
		ID: opClient, Secret: opSecret, RedirectURIs: []string{opRedirect}, BackchannelLogoutURI: "https://rp.example.com/logout",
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
	if got := rp.take(); len(got) != 1 {
		t.Errorf("deletion sent %d logout tokens", len(got))
	}
}

func TestBackchannelLogoutOfOtherSessions(t *testing.T) {
	f, rp := logoutFixture(t)
	alice, _ := f.createPasswordSession(t, "alice@example.com")
	current, currentSID := signInToPortal(t, f, "alice@example.com")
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
	if got := rp.take(); len(got) != 1 || jwtPart(t, got[0], 1)["sid"] != currentSID {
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

func TestBackchannelLogoutAfterGrantCleanup(t *testing.T) {
	f, rp := logoutFixture(t, func(c *Config) {
		off := false
		c.Tenant.Policy = &TenantPolicy{RefreshEnabled: &off}
	})
	alice, _ := f.createPasswordSession(t, "alice@example.com")
	token, sid := signInToPortal(t, f, "alice@example.com")
	f.clock.advance(10 * time.Minute)
	grants, err := f.store.OAuthBySubject(ctx, f.t.ID(), "grant", alice)
	if err != nil || len(grants) != 1 || grants[0].ExpiresAt.After(f.clock.now()) {
		t.Fatalf("expired grants = %+v, %v", grants, err)
	}
	grant := grants[0]
	grant.Data = nil
	if err := f.store.WriteOAuth(ctx, f.t.ID(), grant); err != nil {
		t.Fatal(err)
	}
	if err := f.t.SignOut(ctx, token); err != nil {
		t.Fatal(err)
	}
	if got := rp.take(); len(got) != 1 || jwtPart(t, got[0], 1)["sid"] != sid {
		t.Fatalf("sign-out after grant cleanup sent %d tokens", len(got))
	}
}

func TestBackchannelLogoutOnPasswordReset(t *testing.T) {
	m := &testMailer{}
	f, rp := logoutFixture(t, func(c *Config) { c.Mailer = m })
	const email = "alice@example.com"
	verifiedSession(t, f, m, email)
	_, sid := signInToPortal(t, f, email)
	if err := f.t.RequestPasswordReset(ctx, email); err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.ResetPassword(ctx, lastMail(t, m, MailPasswordReset).Token, newPW); err != nil {
		t.Fatal(err)
	}
	if got := rp.take(); len(got) != 1 || jwtPart(t, got[0], 1)["sid"] != sid {
		t.Fatalf("reset sent %d logout tokens", len(got))
	}
}
