package authent

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	opIssuer   = "https://auth.example.com"
	opClient   = "portal"
	opSecret   = "test-client-secret-test-client-secret"
	opRedirect = "https://portal.example.com/callback"
	opVerifier = "S256-checks-a-long-unique-verifier-723004913"
)

func newOPFixture(t *testing.T, algorithms ...string) *fixture {
	t.Helper()
	f := newFixture(t, func(c *Config) {
		c.Tenant = &TenantSettings{Issuer: opIssuer, LoginURL: "/login", ConsentURL: "/consent"}
	})
	for _, alg := range algorithms {
		activateKey(t, f.t, alg)
	}
	return f
}

func activateKey(t *testing.T, tn *Tenant, alg string) SigningKey {
	t.Helper()
	k, err := tn.Keys().Stage(ctx, alg)
	if err != nil {
		t.Fatalf("Stage(%s): %v", alg, err)
	}
	if err := tn.Keys().Activate(ctx, k.ID); err != nil {
		t.Fatalf("Activate(%s): %v", alg, err)
	}
	return k
}

func setOPClient(t *testing.T, tn *Tenant, idTokenAlg string) {
	t.Helper()
	err := tn.Clients().Set(ctx, OAuthClient{
		ID: opClient, Secret: opSecret, RedirectURIs: []string{opRedirect},
		Scopes: []string{"openid", "email"}, IDTokenSigningAlg: idTokenAlg,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func opAuthorizeQuery(prompt string) url.Values {
	challenge := sha256.Sum256([]byte(opVerifier))
	v := url.Values{
		"client_id": {opClient}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {opRedirect},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	if prompt != "" {
		v.Set("prompt", prompt)
	}
	return v
}

func interactionOf(t *testing.T, r *OAuthRedirect, page string) string {
	t.Helper()
	u, err := url.Parse(r.URL)
	if err != nil || u.Path != page || u.Query().Get("interaction") == "" {
		t.Fatalf("redirect = %q, want the %s page", r.URL, page)
	}
	return u.Query().Get("interaction")
}

// opCode runs an authorization with consent for the session token and
// returns the code.
func opCode(t *testing.T, tn *Tenant, token string) string {
	t.Helper()
	r, err := tn.Authorize(ctx, token, opAuthorizeQuery(""))
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(r.URL, "/consent") {
		r, err = tn.CompleteConsent(ctx, interactionOf(t, r, "/consent"), token, true)
		if err != nil {
			t.Fatal(err)
		}
	}
	u, _ := url.Parse(r.URL)
	if code := u.Query().Get("code"); code != "" {
		return code
	}
	t.Fatalf("authorization redirect = %q", r.URL)
	return ""
}

func opExchange(tn *Tenant, code string) (*OAuthTokens, error) {
	return tn.Token(ctx, OAuthTokenRequest{
		Client: OAuthClientAuth{ID: opClient, Secret: opSecret}, GrantType: "authorization_code",
		Code: code, RedirectURI: opRedirect, CodeVerifier: opVerifier,
	})
}

// jwtPart decodes the header (0) or the claims (1) of a JWT without
// verifying it.
func jwtPart(t *testing.T, token string, i int) map[string]any {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[i])
	var out map[string]any
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		t.Fatalf("decoding JWT part %d: %v", i, err)
	}
	return out
}

func TestIDTokenAlgorithmFollowsTheClient(t *testing.T) {
	f := newOPFixture(t, "ES256")
	_, issued := f.createPasswordSession(t, "alice@example.com")

	// OpenID Connect Core 3.1.3.7: RS256 unless the client registered
	// another algorithm. An ES256 key alone cannot sign it.
	setOPClient(t, f.t, "")
	if out, err := opExchange(f.t, opCode(t, f.t, issued.Token)); err == nil || CodeOf(err) != "" || !strings.Contains(err.Error(), "RS256") {
		t.Fatalf("default client with only an ES256 key = %+v, %v; want a failure naming RS256", out, err)
	}

	setOPClient(t, f.t, "ES256")
	out, err := opExchange(f.t, opCode(t, f.t, issued.Token))
	if err != nil {
		t.Fatal(err)
	}
	if alg := jwtPart(t, out.IDToken, 0)["alg"]; alg != "ES256" {
		t.Fatalf("ES256 client got an ID token signed with %v", alg)
	}

	rs := activateKey(t, f.t, "RS256")
	keys, err := f.t.Keys().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	active := 0
	for _, k := range keys {
		if k.State == "active" {
			active++
		}
	}
	if active != 2 {
		t.Fatalf("activating an RS256 key retired the ES256 key: %+v", keys)
	}
	setOPClient(t, f.t, "")
	out, err = opExchange(f.t, opCode(t, f.t, issued.Token))
	if err != nil {
		t.Fatal(err)
	}
	if h := jwtPart(t, out.IDToken, 0); h["alg"] != "RS256" || h["kid"] != rs.ID {
		t.Fatalf("default client got ID token header %v, want RS256 key %s", h, rs.ID)
	}
}

func TestSigningKeysPerAlgorithm(t *testing.T) {
	f := newOPFixture(t)
	if _, err := f.t.Keys().Stage(ctx, "ES256"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.Keys().Stage(ctx, "RS256"); err != nil {
		t.Fatalf("staging RS256 beside a staged ES256 key: %v", err)
	}
	_, err := f.t.Keys().Stage(ctx, "ES256")
	wantReject(t, err, ErrConflict, CodeOAuthChanged)
	_, err = f.t.Keys().Stage(ctx, "HS256")
	wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)
}

func TestClientRejectsUnknownIDTokenAlgorithm(t *testing.T) {
	f := newOPFixture(t)
	for _, alg := range []string{"HS256", "none", "rs256", "PS256"} {
		err := f.t.Clients().Set(ctx, OAuthClient{ID: opClient, Secret: opSecret, RedirectURIs: []string{opRedirect}, IDTokenSigningAlg: alg})
		wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)
	}
}

func TestSIDSurvivesStepUp(t *testing.T) {
	f := newOPFixture(t, "RS256")
	setOPClient(t, f.t, "")
	user, issued := f.createPasswordSession(t, "alice@example.com")
	out, err := opExchange(f.t, opCode(t, f.t, issued.Token))
	if err != nil {
		t.Fatal(err)
	}
	sid, _ := jwtPart(t, out.IDToken, 1)["sid"].(string)
	before, err := f.t.Session(ctx, issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	if sid == "" || sid != before.ID || strings.Contains(issued.Token, sid) {
		t.Fatalf("sid %q, session ID %q", sid, before.ID)
	}
	f.clock.advance(time.Minute)
	res, err := f.t.StepUp(ctx, issued.Token, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	after, err := f.t.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if after.ID != sid {
		t.Fatalf("step-up changed the session ID from %q to %q", sid, after.ID)
	}
	out, err = opExchange(f.t, opCode(t, f.t, res.Session.Token))
	if err != nil {
		t.Fatal(err)
	}
	if got := jwtPart(t, out.IDToken, 1)["sid"]; got != sid {
		t.Fatalf("ID token after step-up has sid %v, want %q", got, sid)
	}
	// The ID names the session for management too.
	if err := f.t.Users().RevokeSession(ctx, user, sid); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.Session(ctx, res.Session.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
}

func TestLoginInteractionNeedsAFreshAuthentication(t *testing.T) {
	f := newOPFixture(t, "RS256")
	setOPClient(t, f.t, "")
	_, issued := f.createPasswordSession(t, "alice@example.com")
	r, err := f.t.Authorize(ctx, issued.Token, opAuthorizeQuery("login"))
	if err != nil {
		t.Fatal(err)
	}
	id := interactionOf(t, r, "/login")
	// The session that was there when the interaction started has not
	// authenticated since.
	_, err = f.t.ResumeAuthorization(ctx, id, issued.Token)
	wantReject(t, err, ErrUnauthenticated, CodeReauthenticationRequired)

	// A step-up keeps the session's ID but makes it fresh.
	f.clock.advance(time.Second)
	res, err := f.t.StepUp(ctx, issued.Token, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	r, err = f.t.ResumeAuthorization(ctx, id, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	interactionOf(t, r, "/consent")
}
