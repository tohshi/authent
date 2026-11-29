package oidcprovider

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/jwt"
)

func testProvider(t *testing.T) *Provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jwt.NewSigner(jwt.RS256, key, jwt.WithKeyID("test-1"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(Config{Issuer: "https://issuer.example", Signer: signer, Store: NewMemoryStore(), Clients: []Client{
		{ID: "ec", Secret: "ec-secret", RedirectURI: "https://ec.example/callback", Audience: "ciam-api"},
		{ID: "ciam-api", Secret: "api-secret", RedirectURI: "https://ciam.example/callback", Audience: "ciam-api"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func requestValues(verifier string) url.Values {
	sum := sha256.Sum256([]byte(verifier))
	return url.Values{
		"response_type": {"code"}, "client_id": {"ec"}, "redirect_uri": {"https://ec.example/callback"},
		"scope": {"openid"}, "state": {"state-1"}, "nonce": {"nonce-1"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
}

func TestCodeExchangeBindsClientRedirectAndPKCEAndConsumesOnce(t *testing.T) {
	p := testProvider(t)
	ctx := context.Background()
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	req, err := p.ValidateAuthorizationRequest(requestValues(verifier))
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := p.Authorize(ctx, req, "member-1", time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(redirect)
	code := u.Query().Get("code")
	if code == "" || u.Query().Get("state") != "state-1" || u.Host != "ec.example" {
		t.Fatalf("redirect = %q", redirect)
	}
	if _, err := p.Exchange(ctx, "ec", "bad-secret", code, req.RedirectURI, verifier); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("bad client = %v", err)
	}
	if _, err := p.Exchange(ctx, "ec", "ec-secret", code, "https://evil.example/callback", verifier); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("wrong redirect = %v", err)
	}
	if _, err := p.Exchange(ctx, "ec", "ec-secret", code, req.RedirectURI, verifier); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("reused code = %v", err)
	}
	redirect, _ = p.Authorize(ctx, req, "member-1", time.Now())
	u, _ = url.Parse(redirect)
	code = u.Query().Get("code")
	if _, err := p.Exchange(ctx, "ec", "ec-secret", code, req.RedirectURI, verifier+"x"); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("wrong PKCE = %v", err)
	}
	redirect, _ = p.Authorize(ctx, req, "member-1", time.Now())
	u, _ = url.Parse(redirect)
	code = u.Query().Get("code")
	res, err := p.Exchange(ctx, "ec", "ec-secret", code, req.RedirectURI, verifier)
	if err != nil || res.IDToken == "" || res.AccessToken == "" || res.TokenType != "Bearer" {
		t.Fatalf("valid exchange = %+v, %v", res, err)
	}
	a, active, err := p.Introspect(ctx, "ciam-api", "api-secret", res.AccessToken)
	if err != nil || !active || a.Subject != "member-1" || a.Issuer != "https://issuer.example" || a.Audience != "ciam-api" {
		t.Fatalf("introspection = %+v, %v, %v", a, active, err)
	}
	if _, active, err := p.Introspect(ctx, "ec", "ec-secret", res.AccessToken); err != nil || active {
		t.Fatalf("wrong audience = %v, %v", active, err)
	}
}

func TestAuthorizationRequestRejectsUnregisteredRedirectAndMissingS256(t *testing.T) {
	p := testProvider(t)
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	for _, change := range []func(url.Values){
		func(v url.Values) { v.Set("redirect_uri", "https://evil.example/callback") },
		func(v url.Values) { v.Set("code_challenge_method", "plain") },
		func(v url.Values) { v.Del("code_challenge") },
		func(v url.Values) { v.Add("client_id", "other") },
	} {
		v := requestValues(verifier)
		change(v)
		if _, err := p.ValidateAuthorizationRequest(v); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("accepted %v: %v", v, err)
		}
	}
}

func TestAuthorizeRejectsRequestThatBypassedValidation(t *testing.T) {
	p := testProvider(t)
	_, err := p.Authorize(context.Background(), AuthorizationRequest{
		ClientID: "ec", RedirectURI: "https://ec.example/callback", State: "state-1", Nonce: "nonce-1", CodeChallenge: "arbitrary",
	}, "member-1", time.Now())
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unvalidated request = %v", err)
	}
}

func TestAuthorizeRejectsRequestModifiedAfterValidation(t *testing.T) {
	p := testProvider(t)
	req, err := p.ValidateAuthorizationRequest(requestValues("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"))
	if err != nil {
		t.Fatal(err)
	}
	req.Nonce = "changed-after-validation"
	if _, err := p.Authorize(context.Background(), req, "member-1", time.Now()); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("modified request = %v", err)
	}
}
