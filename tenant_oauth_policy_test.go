package authent

import (
	"slices"
	"testing"
	"time"
)

func TestTenantOAuthLifetimesAndRefreshAvailability(t *testing.T) {
	f := newFixture(t, nil)
	a := f.createTenant(t, "custom", TenantSettings{
		Issuer: "https://custom.example.com", ConsentURL: "/consent", Session: SessionPolicy{AbsoluteTimeout: 2 * time.Minute},
		Policy: &TenantPolicy{AccessTokenTTL: 2 * time.Minute, IDTokenTTL: 45 * time.Minute, RefreshGrantTTL: 3 * time.Minute},
	})
	b := f.createTenant(t, "inherited", TenantSettings{Issuer: "https://inherited.example.com", ConsentURL: "/consent"})
	var first, other *OAuthTokens
	var firstKey SigningKey
	for _, tenant := range []*Tenant{a, b} {
		key := activateKey(t, tenant, "ES256")
		setOPClient(t, tenant, "ES256")
		_, s := provisionPasswordSession(t, tenant, "alice@example.com")
		result, err := opExchange(tenant, opCode(t, tenant, s.Token))
		if err != nil {
			t.Fatal(err)
		}
		if tenant == a {
			first, firstKey = result, key
		} else {
			other = result
		}
	}
	if first.ExpiresIn != 120 || other.ExpiresIn != 300 || first.RefreshToken == "" {
		t.Fatalf("custom expires_in = %d, inherited = %d, refresh issued = %v", first.ExpiresIn, other.ExpiresIn, first.RefreshToken != "")
	}
	claims := jwtPart(t, first.IDToken, 1)
	if ttl := claims["exp"].(float64) - claims["iat"].(float64); ttl != (45 * time.Minute).Seconds() {
		t.Fatalf("ID token lifetime = %v seconds", ttl)
	}
	f.clock.advance(150 * time.Second)
	client := OAuthClientAuth{ID: opClient, Secret: opSecret}
	request := OAuthTokenRequest{Client: client, GrantType: GrantRefreshToken, RefreshToken: first.RefreshToken}
	rotated, err := a.Token(ctx, request)
	if err != nil || rotated.ExpiresIn != 30 {
		t.Fatalf("near-expiry refresh = %+v, %v", rotated, err)
	}

	s := a.Settings()
	s.Policy.RefreshEnabled = new(false)
	s.Policy.IDTokenTTL = time.Minute
	a, err = a.UpdateSettings(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	request.RefreshToken = rotated.RefreshToken
	if _, err := a.Token(ctx, request); CodeOf(err) != CodeUnsupportedGrant {
		t.Fatalf("refresh disabled = %v", err)
	}
	metadata, err := a.AuthorizationServerMetadata()
	if err != nil || slices.Contains(metadata["grant_types_supported"].([]string), GrantRefreshToken) {
		t.Fatalf("metadata = %+v, %v", metadata, err)
	}
	f.clock.advance(30 * time.Second)
	_, session := provisionPasswordSession(t, a, "bob@example.com")
	noRefresh, err := opExchange(a, opCode(t, a, session.Token))
	if err != nil || noRefresh.RefreshToken != "" || noRefresh.ExpiresIn != 120 {
		t.Fatalf("code exchange without refresh = %+v, %v", noRefresh, err)
	}
	s.Policy.RefreshEnabled = new(true)
	a, err = a.UpdateSettings(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Token(ctx, request); CodeOf(err) != CodeInvalidGrant {
		t.Fatalf("refresh after original grant expiry = %v", err)
	}

	retiredAt := f.clock.now()
	activateKey(t, a, "ES256")
	f.clock.advance(20 * time.Minute)
	_, err = a.EndSession(ctx, "", OAuthLogout{IDTokenHint: first.IDToken})
	if err != nil {
		t.Fatalf("logout hint issued under previous lifetime = %v", err)
	}
	wantReject(t, a.Keys().Remove(ctx, firstKey.ID), ErrConflict, CodeOAuthChanged)
	f.clock.advance(a.retiredKeyDeadline(retiredAt).Sub(f.clock.now()))
	if err := a.Keys().Remove(ctx, firstKey.ID); err != nil {
		t.Fatalf("remove expired retired key: %v", err)
	}
}

func TestTenantOAuthRejectsOldAssurance(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.TOTP = &TOTPPolicy{} })
	a := f.createTenant(t, "tenant", TenantSettings{Issuer: opIssuer, ConsentURL: "/consent"})
	activateKey(t, a, "ES256")
	setOPClient(t, a, "ES256")
	_, session := provisionPasswordSession(t, a, "alice@example.com")
	issued, err := opExchange(a, opCode(t, a, session.Token))
	if err != nil {
		t.Fatal(err)
	}
	unusedCode := opCode(t, a, session.Token)
	s := a.Settings()
	s.Policy = &TenantPolicy{RequireMFA: new(true)}
	a, err = a.UpdateSettings(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opExchange(a, unusedCode); CodeOf(err) != CodeInvalidGrant {
		t.Fatalf("code with old assurance = %v", err)
	}
	client := OAuthClientAuth{ID: opClient, Secret: opSecret}
	if _, err := a.Token(ctx, OAuthTokenRequest{Client: client, GrantType: GrantRefreshToken, RefreshToken: issued.RefreshToken}); CodeOf(err) != CodeInvalidGrant {
		t.Fatalf("refresh with old assurance = %v", err)
	}
	if out, err := a.Introspect(ctx, client, issued.AccessToken); err != nil || out.Active {
		t.Fatalf("introspect token with old assurance = %+v, %v", out, err)
	}
	if err := a.Revoke(ctx, client, issued.AccessToken); err != nil {
		t.Fatal(err)
	}
	s.Policy = nil
	a, err = a.UpdateSettings(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := a.Introspect(ctx, client, issued.AccessToken); err != nil || out.Active {
		t.Fatalf("revoked token after relaxing policy = %+v, %v", out, err)
	}
}

func TestOAuthClientLifetimesAndIssuedFlowExpiry(t *testing.T) {
	f := newFixture(t, nil)
	a := f.createTenant(t, "custom", TenantSettings{
		Issuer: opIssuer, ConsentURL: "/consent", DeviceURL: "/device",
		Policy: &TenantPolicy{AuthorizationCodeTTL: 5 * time.Second, DeviceCodeTTL: 10 * time.Second},
	})
	activateKey(t, a, "ES256")
	setOPClient(t, a, "ES256")
	if err := a.Clients().Set(ctx, OAuthClient{ID: "cli", Public: true, GrantTypes: []string{GrantDeviceCode}, Scopes: []string{"openid", "email"}}); err != nil {
		t.Fatal(err)
	}
	_, s := provisionPasswordSession(t, a, "alice@example.com")
	lifetimes := OAuthLifetimes{AccessTokenTTL: 40 * time.Second, IDTokenTTL: 50 * time.Second, RefreshGrantTTL: 60 * time.Second}
	if err := a.Clients().Update(ctx, opClient, OAuthClientPatch{Lifetimes: &lifetimes}); err != nil {
		t.Fatal(err)
	}
	registration, err := a.Clients().Get(ctx, opClient)
	if err != nil || registration.Lifetimes != lifetimes {
		t.Fatalf("client lifetimes = %+v, %v", registration.Lifetimes, err)
	}
	out, err := opExchange(a, opCode(t, a, s.Token))
	if err != nil || out.ExpiresIn != 40 {
		t.Fatalf("code exchange = %+v, %v", out, err)
	}
	claims := jwtPart(t, out.IDToken, 1)
	if ttl := claims["exp"].(float64) - claims["iat"].(float64); ttl != 50 {
		t.Fatalf("ID token lifetime = %v seconds", ttl)
	}

	code := opCode(t, a, s.Token)
	device := startDevice(t, a)
	if device.ExpiresIn != 10 {
		t.Fatalf("device code expiry = %d", device.ExpiresIn)
	}
	settings := a.Settings()
	settings.Policy.AuthorizationCodeTTL = oauthCodeTTL
	settings.Policy.DeviceCodeTTL = deviceTTL
	settings.Policy.OAuthClientMaxLifetimes = OAuthLifetimes{AccessTokenTTL: 20 * time.Second}
	a, err = a.UpdateSettings(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	wantReject(t, a.Clients().Update(ctx, opClient, OAuthClientPatch{Lifetimes: &lifetimes}), ErrInvalidInput, CodeInvalidRequest)
	f.clock.advance(11 * time.Second)
	if _, err := opExchange(a, code); CodeOf(err) != CodeInvalidGrant {
		t.Fatalf("old code after its original expiry = %v", err)
	}
	if _, err := pollDevice(a, "cli", device.DeviceCode); CodeOf(err) != CodeExpiredToken {
		t.Fatalf("old device code after original expiry = %v", err)
	}

	refresh := OAuthTokenRequest{Client: OAuthClientAuth{ID: opClient, Secret: opSecret}, GrantType: GrantRefreshToken, RefreshToken: out.RefreshToken}
	next, err := a.Token(ctx, refresh)
	if err != nil || next.ExpiresIn != 20 {
		t.Fatalf("refresh under tightened client bounds = %+v, %v", next, err)
	}
	if active, err := a.Introspect(ctx, refresh.Client, out.AccessToken); err != nil || !active.Active {
		t.Fatalf("previously issued access token = %+v, %v", active, err)
	}
	lifetimes = OAuthLifetimes{}
	if err := a.Clients().Update(ctx, opClient, OAuthClientPatch{Lifetimes: &lifetimes}); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(49 * time.Second)
	refresh.RefreshToken = next.RefreshToken
	if _, err := a.Token(ctx, refresh); CodeOf(err) != CodeInvalidGrant {
		t.Fatalf("refresh grant under lifetime change = %v", err)
	}
}
