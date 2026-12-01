package authhttp_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/internal/socialtest"
)

const socialCookie = authhttp.SocialCookieName + ".default"

func newSocialAuth(t *testing.T, idp *socialtest.Server, trust bool) *authent.Auth {
	t.Helper()
	a, err := authent.New(authent.Config{
		Store:      authent.NewMemoryStore(),
		Password:   &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		HTTPClient: idp.Client(),
		Tenant: &authent.TenantSettings{
			Domain:  "app.example",
			Origins: []string{"https://app.example"},
			Providers: []authent.Provider{{
				ID: "idp", Kind: authent.ProviderOIDC, Issuer: idp.URL, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret,
				RedirectURL: "https://app.example/social/idp/callback", TrustEmail: trust,
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func alice() socialtest.Account {
	return socialtest.Account{Subject: "idp-alice", Email: "alice@example.com", EmailVerified: true}
}

// location returns the Location of a 303 response.
func (r response) location(t *testing.T) *url.URL {
	t.Helper()
	if r.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303; body %s", r.Code, r.Body)
	}
	u, err := url.Parse(r.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// callback approves the authorization request at authURL as a and
// returns the path of the callback.
func callback(idp *socialtest.Server, authURL string, a socialtest.Account) string {
	state, code := idp.Authorize(authURL, a)
	return "/social/idp/callback?" + url.Values{"state": {state}, "code": {code}}.Encode()
}

func cookieNamed(cs []*http.Cookie, name string) *http.Cookie {
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestSocialBrowserFlow(t *testing.T) {
	idp := socialtest.NewOIDC(t)
	h := authhttp.New(newSocialAuth(t, idp, true), authhttp.Options{})
	c := &client{t: t, h: h}

	res := c.do("GET", "/social/idp/start?return_to=/home", "")
	authURL := res.location(t)
	flow := cookieNamed(res.Result().Cookies(), socialCookie)
	if flow == nil || !flow.Secure || !flow.HttpOnly || flow.SameSite != http.SameSiteLaxMode || flow.Path != "/" || flow.MaxAge < 590 || flow.MaxAge > 600 {
		t.Fatalf("flow cookie = %+v", flow)
	}
	if authURL.Query().Get("redirect_uri") != "https://app.example/social/idp/callback" {
		t.Errorf("authorization URL = %s", authURL)
	}

	res = c.do("GET", callback(idp, authURL.String(), alice()), "")
	if got := res.location(t).String(); got != "/home" {
		t.Errorf("redirect to %s, want /home", got)
	}
	if cookieNamed(c.cookies, socialCookie) != nil {
		t.Error("the flow cookie was not cleared")
	}
	res = c.do("GET", "/session", "")
	res.want(t, http.StatusOK, "")
	if fmt.Sprint(res.body["amr"]) != "[fed]" {
		t.Errorf("session = %v", res.body)
	}

	// Another browser, as in login CSRF, has no flow cookie.
	res = c.do("GET", "/social/idp/start", "")
	attacker := callback(idp, res.location(t).String(), socialtest.Account{Subject: "idp-mallory", Email: "mallory@example.com", EmailVerified: true})
	victim := &client{t: t, h: h}
	victim.do("GET", attacker, "").want(t, http.StatusUnauthorized, authent.CodeInvalidPending)
	if cookieNamed(victim.cookies, sessionCookie) != nil {
		t.Error("victim got a session")
	}

	// Without return_to, the flow ends at "/".
	res = c.do("GET", "/social/idp/start", "")
	if got := c.do("GET", callback(idp, res.location(t).String(), alice()), "").location(t).String(); got != "/" {
		t.Errorf("redirect to %s, want /", got)
	}

	res = c.do("GET", "/social/idp/start", "")
	state, _ := idp.Authorize(res.location(t).String(), alice())
	c.do("GET", "/social/idp/callback?error=access_denied&state="+state, "").want(t, http.StatusUnauthorized, authent.CodeProviderDenied)
	c.do("GET", "/social/unknown/start", "").want(t, http.StatusNotFound, authent.CodeProviderNotFound)
	c.do("GET", "/social/idp/start?return_to=//evil.example", "").want(t, http.StatusBadRequest, authent.CodeInvalidReturnTo)
}

func TestSocialLinkAndPostCallback(t *testing.T) {
	idp := socialtest.NewOIDC(t)
	a := newSocialAuth(t, idp, false)
	provisionPassword(t, a.Default(), "alice@example.com")
	h := authhttp.New(a, authhttp.Options{})
	c := &client{t: t, h: h}
	c.do("POST", "/social/idp/start", `{"link":true}`).want(t, http.StatusUnauthorized, authent.CodeUnauthenticated)
	c.do("POST", "/sign-in", signUpBody("alice@example.com")).want(t, http.StatusOK, "")
	subject := c.do("GET", "/session", "").body["subject"]

	res := c.do("POST", "/social/idp/start", `{"link":true,"return_to":"/settings"}`)
	res.want(t, http.StatusOK, "")
	authURL, _ := res.body["url"].(string)
	if authURL == "" || cookieNamed(res.Result().Cookies(), socialCookie) == nil {
		t.Fatalf("start = %v, cookies %v", res.body, res.Result().Cookies())
	}
	if got := c.do("GET", callback(idp, authURL, socialtest.Account{Subject: "idp-work", Email: "work@corp.example"}), "").location(t).String(); got != "/settings" {
		t.Errorf("redirect to %s, want /settings", got)
	}

	// The linked account signs in; this time, the page of the
	// application posts the parameters of the callback.
	other := &client{t: t, h: h}
	res = other.do("POST", "/social/idp/start", `{"return_to":"/home"}`)
	state, code := idp.Authorize(res.body["url"].(string), socialtest.Account{Subject: "idp-work"})
	res = other.do("POST", "/social/idp/callback", fmt.Sprintf(`{"state":%q,"code":%q}`, state, code))
	res.want(t, http.StatusOK, "")
	if res.body["next"] != "done" || res.body["return_to"] != "/home" || cookieNamed(other.cookies, sessionCookie) == nil {
		t.Errorf("callback = %v", res.body)
	}
	if got := other.do("GET", "/session", "").body["subject"]; got != subject {
		t.Errorf("linked account signed in as %v, want %v", got, subject)
	}

	// Starting from another site is refused.
	c.do("POST", "/social/idp/start", `{}`, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }).
		want(t, http.StatusForbidden, authent.CodeForbidden)
}

func TestSocialResponse(t *testing.T) {
	idp := socialtest.NewOIDC(t)
	a := newSocialAuth(t, idp, false)
	provisionPassword(t, a.Default(), "alice@example.com")
	var got error
	h := authhttp.New(a, authhttp.Options{SocialResponse: func(w http.ResponseWriter, r *http.Request, res *authent.Result, err error) {
		got = err
		http.Redirect(w, r, "/sign-in?error="+string(authent.CodeOf(err)), http.StatusSeeOther)
	}})
	c := &client{t: t, h: h}
	res := c.do("GET", "/social/idp/start", "")
	res = c.do("GET", callback(idp, res.location(t).String(), alice()), "")
	if loc := res.location(t).String(); loc != "/sign-in?error=account_exists" || !errors.Is(got, authent.ErrConflict) {
		t.Errorf("redirect to %s after %v", loc, got)
	}
}

func TestSocialHeaderCarrier(t *testing.T) {
	idp := socialtest.NewOIDC(t)
	h := authhttp.New(newSocialAuth(t, idp, true), authhttp.Options{Carrier: authhttp.Header{}})
	c := &client{t: t, h: h}
	res := c.do("GET", "/social/idp/start", "")
	res = c.do("GET", callback(idp, res.location(t).String(), alice()), "")
	res.want(t, http.StatusOK, "")
	token, _ := res.body["session"].(map[string]any)["token"].(string)
	if token == "" {
		t.Fatalf("callback = %v", res.body)
	}
	c.header = http.Header{"Authorization": {"Bearer " + token}}
	c.do("GET", "/session", "").want(t, http.StatusOK, "")
}

// socialLimiter refuses the social login endpoints only.
type socialLimiter struct{ endpoints []string }

func (l *socialLimiter) Allow(_ context.Context, a authhttp.Attempt) (bool, error) {
	l.endpoints = append(l.endpoints, a.Endpoint)
	return a.Endpoint == "GET /session", nil
}

func TestSocialLimiter(t *testing.T) {
	idp := socialtest.NewOIDC(t)
	l := &socialLimiter{}
	c := &client{t: t, h: authhttp.New(newSocialAuth(t, idp, true), authhttp.Options{Limiter: l})}
	c.do("GET", "/social/idp/start", "").want(t, http.StatusTooManyRequests, authent.CodeRateLimited)
	c.do("GET", "/social/idp/callback?state=x&code=y", "").want(t, http.StatusTooManyRequests, authent.CodeRateLimited)
	c.do("GET", "/session", "").want(t, http.StatusUnauthorized, authent.CodeUnauthenticated)
	if want := []string{"GET /social/{provider}/start", "GET /social/{provider}/callback", "GET /session"}; !slices.Equal(l.endpoints, want) {
		t.Errorf("limiter endpoints = %q, want %q", l.endpoints, want)
	}
}
