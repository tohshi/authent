package resource_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/dpop"
	"github.com/tohshi/authent/internal/jwt"
	"github.com/tohshi/authent/resource"
	"github.com/tohshi/authent/store"
)

func TestResourceDPoP(t *testing.T) {
	const aud = "https://api.example.com/mcp"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jwt.NewSigner(jwt.ES256, key, jwt.WithKeyID("k"), jwt.WithType("at+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/jwks" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(jwt.JWKSet{Keys: []jwt.JWK{signer.VerificationKey()}})
	}))
	t.Cleanup(issuer.Close)
	prover, err := dpop.NewProver(jwt.ES256, key)
	if err != nil {
		t.Fatal(err)
	}
	v, err := resource.New(resource.Config{
		Resource: aud, Issuer: issuer.URL, JWKSURL: issuer.URL + "/jwks", HTTPClient: issuer.Client(), ScopesSupported: []string{"files:read"},
		DPoP: &resource.DPoPConfig{Store: authent.NewMemoryStore().Ephemeral().(store.PendingStore)},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := jwt.Claims{
		Issuer: issuer.URL, Subject: "alice", Audience: jwt.Audience{aud}, ID: "test-id",
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
		Extra: map[string]any{"client_id": "client", "scope": "files:read", "cnf": map[string]any{"jkt": prover.Thumbprint()}},
	}
	raw, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := prover.Proof(http.MethodPost, aud, raw)
	if err != nil {
		t.Fatal(err)
	}
	in := resource.Request{Authorization: "DPoP " + raw, URL: aud + "?opaque=1", Method: http.MethodPost, DPoP: []string{proof}}
	bearer := in
	bearer.Authorization = "Bearer " + raw
	bearer.DPoP = nil
	if _, err := v.Verify(t.Context(), bearer, "files:read"); !errors.Is(err, resource.ErrInvalidToken) {
		t.Fatalf("bound token accepted as Bearer: %v", err)
	}
	if out, err := v.Verify(t.Context(), in, "files:read"); err != nil || out.Subject != "alice" {
		t.Fatalf("DPoP rejected: %+v, %v", out, err)
	}
	if _, err := v.Verify(t.Context(), in, "files:read"); !errors.Is(err, resource.ErrInvalidToken) {
		t.Fatalf("replay accepted: %v", err)
	}
	claims.Extra = map[string]any{"client_id": "client", "scope": "files:read"}
	claims.Audience = jwt.Audience{"https://other.example.com"}
	other, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(t.Context(), resource.Request{Authorization: "Bearer " + other}); !errors.Is(err, resource.ErrInvalidToken) {
		t.Fatalf("wrong audience accepted: %v", err)
	}

	handler := v.RequireAccessToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := resource.TokenFrom(r.Context())
		fmt.Fprint(w, token.Subject)
	}), "files:write")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, aud, nil))
	if w.Code != 401 || !strings.Contains(w.Header().Get("WWW-Authenticate"), `scope="files:write"`) ||
		!strings.Contains(w.Header().Get("WWW-Authenticate"), v.MetadataURL()) {
		t.Fatalf("challenge = %d %s", w.Code, w.Header())
	}
	claims.Audience = jwt.Audience{aud}
	bearerRaw, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, aud, nil)
	r.Header.Set("Authorization", "Bearer "+bearerRaw)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 403 || !strings.Contains(w.Header().Get("WWW-Authenticate"), "insufficient_scope") {
		t.Fatalf("scope challenge = %d %s", w.Code, w.Header())
	}
	w = httptest.NewRecorder()
	v.MetadataHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, v.MetadataURL(), nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), aud) {
		t.Fatalf("resource metadata = %d %s", w.Code, w.Body)
	}
	if got := w.Header().Get("Cache-Control"); got != "public, max-age=300" {
		t.Fatalf("resource metadata Cache-Control = %q", got)
	}
}
