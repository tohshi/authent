package authent

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func registrationFixture(t *testing.T, open bool) *fixture {
	t.Helper()
	grants := []string{GrantAuthorizationCode, GrantRefreshToken}
	if !open {
		grants = append(grants, GrantClientCredentials)
	}
	f := newFixture(t, func(c *Config) {
		c.Tenant = &TenantSettings{
			Issuer: opIssuer, LoginURL: "/login", ConsentURL: "/consent",
			OAuthResources: []OAuthResource{{URI: filesResource, Scopes: []string{"files:read"}}},
			ClientRegistration: &ClientRegistrationPolicy{
				Open:       open,
				GrantTypes: grants,
				Scopes:     []string{"openid", "files:read"},
			},
		}
	})
	activateKey(t, f.t, "RS256")
	return f
}

func TestRegisterClient(t *testing.T) {
	f := registrationFixture(t, true)
	out, err := f.t.RegisterClient(ctx, "", ClientMetadata{
		RedirectURIs: []string{"http://127.0.0.1/callback"}, TokenEndpointAuthMethod: "none", ClientName: "Editor",
		Scope: "openid",
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.ClientSecret != "" || out.ClientSecretExpiresAt != nil || len(out.ClientID) != 43 || out.ClientIDIssuedAt != f.clock.now().Unix() ||
		!reflect.DeepEqual(out.GrantTypes, []string{GrantAuthorizationCode}) || !reflect.DeepEqual(out.ResponseTypes, []string{"code"}) ||
		out.Scope != "openid" || out.ClientName != "Editor" {
		t.Fatalf("RegisterClient = %+v", out)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "client_secret") || !strings.Contains(string(b), `"token_endpoint_auth_method":"none"`) {
		t.Errorf("registration response = %s", b)
	}
	// The client can ask users to authorize it, under its name.
	_, issued := f.createPasswordSession(t, "alice@example.com")
	q := opAuthorizeQuery("")
	q.Set("client_id", out.ClientID)
	q.Set("redirect_uri", "http://127.0.0.1:4711/callback")
	r, err := f.t.Authorize(ctx, issued.Token, q)
	if err != nil {
		t.Fatal(err)
	}
	consent, err := f.t.AuthorizationConsent(ctx, interactionOf(t, r, "/consent"), issued.Token)
	if err != nil || consent.ClientName != "Editor" || consent.ClientID != out.ClientID {
		t.Errorf("consent = %+v, %v", consent, err)
	}

	// A confidential client gets a secret.
	closed := registrationFixture(t, false)
	token, err := closed.t.Clients().CreateInitialAccessToken(ctx, closed.clock.now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	worker, err := closed.t.RegisterClient(ctx, token, ClientMetadata{GrantTypes: []string{GrantClientCredentials}, Scope: "files:read"})
	if err != nil {
		t.Fatal(err)
	}
	if len(worker.ClientSecret) != 43 || worker.ClientSecretExpiresAt == nil || *worker.ClientSecretExpiresAt != 0 ||
		worker.ResponseTypes != nil || worker.TokenEndpointAuthMethod != "client_secret_basic" {
		t.Fatalf("worker = %+v", worker)
	}
	if _, err := closed.t.Token(ctx, OAuthTokenRequest{
		Client: OAuthClientAuth{ID: worker.ClientID, Secret: worker.ClientSecret}, GrantType: GrantClientCredentials, Resource: filesResource,
	}); err != nil {
		t.Errorf("client credentials of a registered client: %v", err)
	}
	if def, err := f.t.RegisterClient(ctx, "", ClientMetadata{RedirectURIs: []string{opRedirect}}); err != nil || def.Scope != "files:read openid" {
		t.Errorf("default scopes = %+v, %v", def, err)
	}

	jwks := json.RawMessage(`{"keys":[{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}`)
	if keyed, err := f.t.RegisterClient(ctx, "", ClientMetadata{
		RedirectURIs: []string{opRedirect}, TokenEndpointAuthMethod: "private_key_jwt", JWKS: jwks,
	}); err != nil || keyed.ClientSecret != "" {
		t.Errorf("private_key_jwt = %+v, %v", keyed, err)
	}

	for name, c := range map[string]struct {
		in   ClientMetadata
		code Code
	}{
		"grant outside the policy": {ClientMetadata{GrantTypes: []string{GrantClientCredentials}}, CodeInvalidClientMetadata},
		"no redirect URI":          {ClientMetadata{}, CodeInvalidRedirectURI},
		"insecure redirect URI":    {ClientMetadata{RedirectURIs: []string{"http://example.com/cb"}}, CodeInvalidRedirectURI},
		"bad logout URI":           {ClientMetadata{RedirectURIs: []string{opRedirect}, PostLogoutRedirectURIs: []string{"javascript:x"}}, CodeInvalidRedirectURI},
		"implicit response":        {ClientMetadata{RedirectURIs: []string{opRedirect}, ResponseTypes: []string{"token"}}, CodeInvalidClientMetadata},
		"scope outside the policy": {ClientMetadata{RedirectURIs: []string{opRedirect}, Scope: "openid email"}, CodeInvalidClientMetadata},
		"unknown method":           {ClientMetadata{RedirectURIs: []string{opRedirect}, TokenEndpointAuthMethod: "tls_client_auth"}, CodeInvalidClientMetadata},
		"key method without keys":  {ClientMetadata{RedirectURIs: []string{opRedirect}, TokenEndpointAuthMethod: "private_key_jwt"}, CodeInvalidClientMetadata},
		"keys with a secret":       {ClientMetadata{RedirectURIs: []string{opRedirect}, JWKS: jwks}, CodeInvalidClientMetadata},
		"bad keys":                 {ClientMetadata{RedirectURIs: []string{opRedirect}, TokenEndpointAuthMethod: "private_key_jwt", JWKS: json.RawMessage(`{"keys":[]}`)}, CodeInvalidClientMetadata},
		"refresh only":             {ClientMetadata{GrantTypes: []string{GrantRefreshToken}}, CodeInvalidClientMetadata},
		"control character name":   {ClientMetadata{RedirectURIs: []string{opRedirect}, ClientName: "a\nb"}, CodeInvalidClientMetadata},
		"bad ID token algorithm":   {ClientMetadata{RedirectURIs: []string{opRedirect}, IDTokenSignedResponseAlg: "HS256"}, CodeInvalidClientMetadata},
	} {
		if _, err := f.t.RegisterClient(ctx, "", c.in); CodeOf(err) != c.code {
			t.Errorf("%s: err = %v, want %s", name, err, c.code)
		}
	}

	// Service clients, where the policy allows them.
	serviceToken, err := closed.t.Clients().CreateInitialAccessToken(ctx, closed.clock.now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]ClientMetadata{
		"response without code": {GrantTypes: []string{GrantClientCredentials}, ResponseTypes: []string{"code"}},
		"public service client": {GrantTypes: []string{GrantClientCredentials}, TokenEndpointAuthMethod: "none"},
	} {
		if _, err := closed.t.RegisterClient(ctx, serviceToken, in); CodeOf(err) != CodeInvalidClientMetadata {
			t.Errorf("%s: err = %v", name, err)
		}
	}

	m, err := f.t.AuthorizationServerMetadata()
	if err != nil || m["registration_endpoint"] != opIssuer+"/register" {
		t.Errorf("metadata = %v, %v", m, err)
	}
	plain := newOPFixture(t)
	if _, err := plain.t.RegisterClient(ctx, "", ClientMetadata{RedirectURIs: []string{opRedirect}}); CodeOf(err) != CodeMethodDisabled {
		t.Errorf("registration without a policy = %v", err)
	}
}

func TestRegisterClientWithInitialAccessToken(t *testing.T) {
	f := registrationFixture(t, false)
	in := ClientMetadata{RedirectURIs: []string{opRedirect}}
	for _, token := range []string{"", "x", strings.Repeat("A", 43)} {
		_, err := f.t.RegisterClient(ctx, token, in)
		wantReject(t, err, ErrUnauthenticated, CodeInvalidToken)
	}
	clients := f.t.Clients()
	for _, at := range []time.Time{f.clock.now(), f.clock.now().Add(31 * 24 * time.Hour)} {
		if _, err := clients.CreateInitialAccessToken(ctx, at); CodeOf(err) != CodeInvalidRequest {
			t.Errorf("CreateInitialAccessToken(%v) = %v", at, err)
		}
	}
	token, err := clients.CreateInitialAccessToken(ctx, f.clock.now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// Invalid metadata does not use the token up.
	if _, err := f.t.RegisterClient(ctx, token, ClientMetadata{}); CodeOf(err) != CodeInvalidRedirectURI {
		t.Fatalf("invalid metadata = %v", err)
	}
	if _, err := f.t.RegisterClient(ctx, token, in); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.RegisterClient(ctx, token, in)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidToken)

	expiring, err := clients.CreateInitialAccessToken(ctx, f.clock.now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	f.clock.advance(time.Minute)
	_, err = f.t.RegisterClient(ctx, expiring, in)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidToken)
}

func TestClientRegistrationPolicyIsStored(t *testing.T) {
	f := newFixture(t, nil)
	for _, p := range []ClientRegistrationPolicy{
		{GrantTypes: []string{"password"}},
		{Open: true, GrantTypes: []string{GrantAuthorizationCode, GrantClientCredentials}},
		{Open: true, GrantTypes: []string{GrantTokenExchange}},
	} {
		if _, err := f.a.CreateTenant(ctx, "bad", TenantSettings{Issuer: opIssuer, ClientRegistration: &p}); CodeOf(err) != CodeInvalidTenantSettings {
			t.Errorf("policy %+v = %v", p, err)
		}
	}
	if _, err := f.a.CreateTenant(ctx, "acme", TenantSettings{Issuer: opIssuer, ClientRegistration: &ClientRegistrationPolicy{Open: true}}); err != nil {
		t.Fatal(err)
	}
	tn, err := f.a.Tenant(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	got := tn.Settings().ClientRegistration
	want := &ClientRegistrationPolicy{Open: true, GrantTypes: []string{GrantAuthorizationCode, GrantRefreshToken}, Scopes: []string{"openid"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stored policy = %+v", got)
	}
}
