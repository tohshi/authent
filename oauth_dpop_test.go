package authent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/url"
	"strings"
	"testing"

	"github.com/tohshi/authent/internal/dpop"
	"github.com/tohshi/authent/internal/jwt"
)

func newProver(t *testing.T, f *fixture) *dpop.Prover {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := dpop.NewProver(jwt.ES256, key, dpop.WithProverClock(f.clock.now))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func proof(t *testing.T, p *dpop.Prover, method, uri, accessToken string) []string {
	t.Helper()
	raw, err := p.Proof(method, uri, accessToken)
	if err != nil {
		t.Fatal(err)
	}
	return []string{raw}
}

func boundTo(t *testing.T, out *OAuthTokens) string {
	t.Helper()
	cnf, _ := jwtPart(t, out.AccessToken, 1)["cnf"].(map[string]any)
	jkt, _ := cnf["jkt"].(string)
	return jkt
}

func TestDPoPBindsPublicClientTokens(t *testing.T) {
	f := deviceFixture(t)
	prover, other := newProver(t, f), newProver(t, f)
	tokenURL := opIssuer + "/token"
	d := startDevice(t, f.t)
	_, issued := f.createPasswordSession(t, "alice@example.com")
	r, err := f.t.VerifyUserCode(ctx, issued.Token, d.UserCode)
	if err == nil {
		_, err = f.t.CompleteConsent(ctx, interactionOf(t, r, "/consent"), issued.Token, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	poll := OAuthTokenRequest{Client: OAuthClientAuth{ID: "cli"}, GrantType: GrantDeviceCode, DeviceCode: d.DeviceCode}
	for name, proofs := range map[string][]string{
		"malformed":      {"x.y.z"},
		"two proofs":     append(proof(t, prover, "POST", tokenURL, ""), proof(t, prover, "POST", tokenURL, "")...),
		"other endpoint": proof(t, prover, "POST", opIssuer+"/revoke", ""),
		"other method":   proof(t, prover, "GET", tokenURL, ""),
		"other issuer":   proof(t, prover, "POST", "https://other.example.com/token", ""),
		"other path":     proof(t, prover, "POST", tokenURL+"x", ""),
	} {
		in := poll
		in.DPoP = proofs
		if _, err := f.t.Token(ctx, in); CodeOf(err) != CodeInvalidDPoPProof {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	poll.DPoP = proof(t, prover, "POST", tokenURL, "")
	out, err := f.t.Token(ctx, poll)
	if err != nil {
		t.Fatal(err)
	}
	if out.TokenType != "DPoP" || boundTo(t, out) != prover.Thumbprint() || out.RefreshToken == "" {
		t.Fatalf("tokens = %+v", out)
	}
	// A proof is used once.
	if _, err := f.t.Token(ctx, poll); CodeOf(err) != CodeInvalidDPoPProof {
		t.Errorf("replayed proof = %v", err)
	}

	// The refresh token is bound to the key.
	refresh := OAuthTokenRequest{Client: OAuthClientAuth{ID: "cli"}, GrantType: GrantRefreshToken, RefreshToken: out.RefreshToken}
	if _, err := f.t.Token(ctx, refresh); CodeOf(err) != CodeInvalidDPoPProof {
		t.Errorf("refresh without a proof = %v", err)
	}
	refresh.DPoP = proof(t, other, "POST", tokenURL, "")
	if _, err := f.t.Token(ctx, refresh); CodeOf(err) != CodeInvalidDPoPProof {
		t.Errorf("refresh with another key = %v", err)
	}
	refresh.DPoP = proof(t, prover, "POST", tokenURL, "")
	refreshed, err := f.t.Token(ctx, refresh)
	if err != nil || boundTo(t, refreshed) != prover.Thumbprint() {
		t.Fatalf("refresh = %+v, %v", refreshed, err)
	}

	// UserInfo takes a bound token with the DPoP scheme and a proof.
	userInfoURL := opIssuer + "/userinfo"
	info := UserInfoRequest{AccessToken: refreshed.AccessToken, Scheme: "Bearer", Method: "GET"}
	if _, err := f.t.UserInfo(ctx, info); CodeOf(err) != CodeInvalidGrant {
		t.Errorf("bound token as a Bearer token = %v", err)
	}
	info.Scheme = "DPoP"
	if _, err := f.t.UserInfo(ctx, info); CodeOf(err) != CodeInvalidDPoPProof {
		t.Errorf("bound token without a proof = %v", err)
	}
	info.DPoP = proof(t, prover, "GET", userInfoURL, out.AccessToken)
	if _, err := f.t.UserInfo(ctx, info); CodeOf(err) != CodeInvalidDPoPProof {
		t.Errorf("proof for another token = %v", err)
	}
	info.DPoP = proof(t, other, "GET", userInfoURL, refreshed.AccessToken)
	if _, err := f.t.UserInfo(ctx, info); CodeOf(err) != CodeInvalidDPoPProof {
		t.Errorf("proof of another key = %v", err)
	}
	info.DPoP = proof(t, prover, "GET", userInfoURL, refreshed.AccessToken)
	if claims, err := f.t.UserInfo(ctx, info); err != nil || claims["sub"] == nil {
		t.Errorf("UserInfo = %v, %v", claims, err)
	}
	if _, err := f.t.AuthenticateAccessToken(ctx, refreshed.AccessToken, "cli"); CodeOf(err) != CodeInvalidToken {
		t.Errorf("AuthenticateAccessToken of a bound token = %v", err)
	}

	// Without a proof, tokens are Bearer tokens, which the DPoP scheme
	// does not take.
	d = startDevice(t, f.t)
	if r, err = f.t.VerifyUserCode(ctx, issued.Token, d.UserCode); err == nil {
		_, err = f.t.CompleteConsent(ctx, interactionOf(t, r, "/consent"), issued.Token, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := pollDevice(f.t, "cli", d.DeviceCode)
	if err != nil || bearer.TokenType != "Bearer" || boundTo(t, bearer) != "" {
		t.Fatalf("Bearer tokens = %+v, %v", bearer, err)
	}
	info = UserInfoRequest{AccessToken: bearer.AccessToken, Scheme: "DPoP", Method: "GET", DPoP: proof(t, prover, "GET", userInfoURL, bearer.AccessToken)}
	if _, err := f.t.UserInfo(ctx, info); CodeOf(err) != CodeInvalidGrant {
		t.Errorf("Bearer token with the DPoP scheme = %v", err)
	}
}

func TestDPoPOfConfidentialClients(t *testing.T) {
	f := serviceFixture(t)
	prover := newProver(t, f)
	tokenURL := opIssuer + "/token"
	worker := OAuthClientAuth{ID: "worker", Secret: workerSecret}
	out, err := f.t.Token(ctx, OAuthTokenRequest{
		Client: worker, GrantType: GrantClientCredentials, Resource: filesResource, DPoP: proof(t, prover, "POST", tokenURL, ""),
	})
	if err != nil || out.TokenType != "DPoP" {
		t.Fatalf("client credentials = %+v, %v", out, err)
	}
	info, err := f.t.Introspect(ctx, worker, out.AccessToken)
	if err != nil || !info.Active || info.TokenType != "DPoP" || info.Cnf["jkt"] != prover.Thumbprint() {
		t.Errorf("Introspect = %+v, %v", info, err)
	}

	// A client can require DPoP.
	if err := f.t.Clients().Set(ctx, OAuthClient{
		ID: "worker", Secret: workerSecret, GrantTypes: []string{GrantClientCredentials}, Scopes: []string{"files:read"},
		DPoPBoundAccessTokens: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.Token(ctx, OAuthTokenRequest{Client: worker, GrantType: GrantClientCredentials, Resource: filesResource}); CodeOf(err) != CodeInvalidDPoPProof {
		t.Errorf("client that requires DPoP without a proof = %v", err)
	}

	// A bound token is exchanged with a proof of its key.
	_, issued := f.createPasswordSession(t, "alice@example.com")
	challenge := opAuthorizeQuery("")
	challenge.Set("scope", "files:read")
	challenge.Set("resource", filesResource)
	challenge.Set("dpop_jkt", prover.Thumbprint())
	r, err := f.t.Authorize(ctx, issued.Token, challenge)
	if err == nil {
		r, err = f.t.CompleteConsent(ctx, interactionOf(t, r, "/consent"), issued.Token, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(r.URL)
	exchange := OAuthTokenRequest{
		Client: OAuthClientAuth{ID: opClient, Secret: opSecret}, GrantType: GrantAuthorizationCode,
		Code: u.Query().Get("code"), RedirectURI: opRedirect, CodeVerifier: opVerifier, Resource: filesResource,
	}
	// The code is bound to the key of dpop_jkt.
	if _, err := f.t.Token(ctx, exchange); CodeOf(err) != CodeInvalidDPoPProof {
		t.Errorf("code bound to a key, without a proof = %v", err)
	}
	exchange.DPoP = proof(t, newProver(t, f), "POST", tokenURL, "")
	if _, err := f.t.Token(ctx, exchange); CodeOf(err) != CodeInvalidDPoPProof {
		t.Errorf("code bound to a key, with another key = %v", err)
	}
	exchange.DPoP = proof(t, prover, "POST", tokenURL, "")
	user, err := f.t.Token(ctx, exchange)
	if err != nil {
		t.Fatal(err)
	}
	// A confidential client's refresh token is not bound to the key.
	if _, err := f.t.Token(ctx, OAuthTokenRequest{
		Client: OAuthClientAuth{ID: opClient, Secret: opSecret}, GrantType: GrantRefreshToken, RefreshToken: user.RefreshToken,
	}); err != nil {
		t.Errorf("confidential refresh without a proof: %v", err)
	}
	swap := OAuthTokenRequest{
		Client: OAuthClientAuth{ID: opClient, Secret: opSecret}, GrantType: GrantTokenExchange,
		SubjectToken: user.AccessToken, SubjectTokenType: tokenTypeAccess, Resource: mailResource,
	}
	if _, err := f.t.Token(ctx, swap); CodeOf(err) != CodeInvalidDPoPProof {
		t.Errorf("exchange of a bound token without a proof = %v", err)
	}
	swap.DPoP = proof(t, prover, "POST", tokenURL, "")
	if out, err := f.t.Token(ctx, swap); err != nil || boundTo(t, out) != prover.Thumbprint() {
		t.Errorf("exchange of a bound token = %+v, %v", out, err)
	}

	for _, bad := range []string{"short", strings.Repeat("A", 43) + "=", "!" + prover.Thumbprint()[1:]} {
		q := opAuthorizeQuery("")
		q.Set("dpop_jkt", bad)
		if r, err := f.t.Authorize(ctx, issued.Token, q); err != nil || !strings.Contains(r.URL, "error=invalid_request") {
			t.Errorf("dpop_jkt %q = %+v, %v", bad, r, err)
		}
	}
	m, err := f.t.AuthorizationServerMetadata()
	if err != nil || m["dpop_signing_alg_values_supported"] == nil {
		t.Errorf("metadata = %v, %v", m, err)
	}
}
