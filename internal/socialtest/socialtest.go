// Package socialtest serves fake social login providers for tests: an
// OpenID Provider and GitHub. They follow the user's part of a sign-in
// with Authorize, which approves an authorization request as the user
// would and returns the parameters of the callback.
package socialtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/jwt"
)

// Account is the account that approves an authorization request.
type Account struct {
	Subject string
	// Email and EmailVerified are the claims the provider asserts. Nil
	// leaves a claim out; for GitHub, they are the primary address.
	Email         any
	EmailVerified any
	// UserInfo, if set, holds claims that only the UserInfo endpoint
	// returns.
	UserInfo map[string]any
	// GitHubID is the ID of a GitHub account.
	GitHubID int64
}

// Server is a fake provider.
type Server struct {
	*httptest.Server
	t            testing.TB
	ClientID     string
	ClientSecret string
	// Now is the clock of issued tokens.
	Now func() time.Time

	signer *jwt.Signer
	mu     sync.Mutex
	grants map[string]grant
	tokens map[string]Account
	// refresh holds the accounts of the refresh tokens.
	refresh map[string]Account
	// Requests counts requests by path.
	requests map[string]int
	// TokenError, if set, is the error code the token endpoint returns.
	tokenError string
	// mutate edits the claims of ID tokens.
	mutate func(*jwt.Claims)
	github bool
}

type grant struct {
	challenge, nonce, redirect string
	account                    Account
}

// NewOIDC returns a fake OpenID Provider whose issuer is its URL.
func NewOIDC(t testing.TB) *Server {
	s := newServer(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		s.count(r)
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                                s.URL,
			"authorization_endpoint":                s.URL + "/authorize",
			"token_endpoint":                        s.URL + "/token",
			"jwks_uri":                              s.URL + "/jwks",
			"userinfo_endpoint":                     s.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"ES256"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, jwt.JWKSet{Keys: []jwt.JWK{s.signer.VerificationKey()}})
	})
	mux.HandleFunc("POST /token", s.token)
	mux.HandleFunc("GET /userinfo", s.userinfo)
	s.Server = httptest.NewTLSServer(mux)
	t.Cleanup(s.Close)
	return s
}

// NewGitHub returns a fake GitHub that serves the web endpoints and the
// API on its URL.
func NewGitHub(t testing.TB) *Server {
	s := newServer(t)
	s.github = true
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login/oauth/access_token", s.token)
	mux.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
		a, ok := s.bearer(w, r)
		if ok {
			writeJSON(w, http.StatusOK, map[string]any{"id": a.GitHubID, "login": "octocat"})
		}
	})
	mux.HandleFunc("GET /user/emails", func(w http.ResponseWriter, r *http.Request) {
		a, ok := s.bearer(w, r)
		if !ok {
			return
		}
		emails := []map[string]any{{"email": "secondary@example.com", "primary": false, "verified": true}}
		if a.Email != nil {
			emails = append(emails, map[string]any{"email": a.Email, "primary": true, "verified": a.EmailVerified == true})
		}
		writeJSON(w, http.StatusOK, emails)
	})
	s.Server = httptest.NewTLSServer(mux)
	t.Cleanup(s.Close)
	return s
}

func newServer(t testing.TB) *Server {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jwt.NewSigner(jwt.ES256, key, jwt.WithKeyID("k1"))
	if err != nil {
		t.Fatal(err)
	}
	return &Server{
		t: t, ClientID: "client-id", ClientSecret: "client-secret", Now: time.Now, signer: signer,
		grants: map[string]grant{}, tokens: map[string]Account{}, refresh: map[string]Account{}, requests: map[string]int{},
	}
}

// RevokeRefreshTokens makes the token endpoint reject the refresh
// tokens it issued so far.
func (s *Server) RevokeRefreshTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.refresh)
}

// Valid reports whether access is an access token that the server
// issued.
func (s *Server) Valid(access string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.tokens[access]
	return ok
}

// Requests returns how many requests path got.
func (s *Server) Requests(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests[path]
}

func (s *Server) count(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests[r.URL.Path]++
}

// SetTokenError makes the token endpoint answer with the error code, or
// succeed again for "".
func (s *Server) SetTokenError(code string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenError = code
}

// MutateIDTokens edits the claims of the ID tokens issued from now on.
func (s *Server) MutateIDTokens(f func(*jwt.Claims)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mutate = f
}

// Authorize approves the authorization request at authURL as a, and
// returns the state and code of the callback.
func (s *Server) Authorize(authURL string, a Account) (state, code string) {
	s.t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		s.t.Fatal(err)
	}
	wantPath := "/authorize"
	if s.github {
		wantPath = "/login/oauth/authorize"
	}
	if got := u.Scheme + "://" + u.Host + u.Path; got != s.URL+wantPath {
		s.t.Fatalf("authorization URL %s, want %s", got, s.URL+wantPath)
	}
	q := u.Query()
	if q.Get("client_id") != s.ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		q.Get("state") == "" || q.Get("code_challenge") == "" || q.Get("redirect_uri") == "" {
		s.t.Fatalf("bad authorization request: %v", q)
	}
	scopes := strings.Fields(q.Get("scope"))
	if s.github && !slices.Contains(scopes, "user:email") || !s.github && (!slices.Contains(scopes, "openid") || !slices.Contains(scopes, "email") || q.Get("nonce") == "") {
		s.t.Fatalf("bad authorization request: %v", q)
	}
	code = rand.Text()
	s.mu.Lock()
	s.grants[code] = grant{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), redirect: q.Get("redirect_uri"), account: a}
	s.mu.Unlock()
	return q.Get("state"), code
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	s.count(r)
	fail := func(status int, code string) {
		if s.github {
			// GitHub reports errors with status 200.
			status = http.StatusOK
		}
		writeJSON(w, status, map[string]string{"error": code})
	}
	if err := r.ParseForm(); err != nil {
		fail(http.StatusBadRequest, "invalid_request")
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != s.ClientID || secret != s.ClientSecret {
		fail(http.StatusUnauthorized, "invalid_client")
		return
	}
	s.mu.Lock()
	g, ok := s.grants[r.PostForm.Get("code")]
	delete(s.grants, r.PostForm.Get("code"))
	tokenError, mutate := s.tokenError, s.mutate
	if r.PostForm.Get("grant_type") == "refresh_token" {
		// Refresh tokens rotate.
		g.account, ok = s.refresh[r.PostForm.Get("refresh_token")]
		delete(s.refresh, r.PostForm.Get("refresh_token"))
	}
	s.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if tokenError != "" {
		fail(http.StatusBadRequest, tokenError)
		return
	}
	refreshing := r.PostForm.Get("grant_type") == "refresh_token"
	if !ok || !refreshing && (base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge || r.PostForm.Get("redirect_uri") != g.redirect) {
		code := "invalid_grant"
		if s.github {
			code = "bad_verification_code"
		}
		fail(http.StatusBadRequest, code)
		return
	}
	access, refresh := rand.Text(), rand.Text()
	s.mu.Lock()
	s.tokens[access] = g.account
	s.refresh[refresh] = g.account
	s.mu.Unlock()
	resp := map[string]any{"access_token": access, "token_type": "bearer", "scope": "user:email", "refresh_token": refresh, "expires_in": 3600}
	if !s.github {
		now := s.Now()
		c := jwt.Claims{
			Issuer: s.URL, Subject: g.account.Subject, Audience: jwt.Audience{s.ClientID},
			IssuedAt: jwt.NumericDate{Time: now}, ExpiresAt: jwt.NumericDate{Time: now.Add(5 * time.Minute)},
			Extra: map[string]any{},
		}
		if !refreshing {
			c.Extra["nonce"] = g.nonce
		}
		if g.account.Email != nil {
			c.Extra["email"] = g.account.Email
		}
		if g.account.EmailVerified != nil {
			c.Extra["email_verified"] = g.account.EmailVerified
		}
		if mutate != nil {
			mutate(&c)
		}
		idToken, err := s.signer.Sign(c)
		if err != nil {
			s.t.Error(err)
		}
		resp["id_token"] = idToken
		resp["token_type"] = "Bearer"
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) bearer(w http.ResponseWriter, r *http.Request) (Account, bool) {
	s.count(r)
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	a, known := s.tokens[token]
	s.mu.Unlock()
	if !ok || !known {
		w.WriteHeader(http.StatusUnauthorized)
		return Account{}, false
	}
	return a, true
}

func (s *Server) userinfo(w http.ResponseWriter, r *http.Request) {
	a, ok := s.bearer(w, r)
	if !ok {
		return
	}
	claims := map[string]any{"sub": a.Subject}
	for k, v := range a.UserInfo {
		claims[k] = v
	}
	writeJSON(w, http.StatusOK, claims)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v)
}

// Itoa formats a GitHub ID as the subject of its link.
func Itoa(id int64) string { return strconv.FormatInt(id, 10) }
