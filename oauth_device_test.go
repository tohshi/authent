package authent

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func deviceFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, func(c *Config) {
		c.Tenant = &TenantSettings{Issuer: opIssuer, LoginURL: "/login", ConsentURL: "/consent", DeviceURL: "/device"}
	})
	activateKey(t, f.t, "RS256")
	for _, c := range []OAuthClient{
		{ID: "cli", Public: true, GrantTypes: []string{GrantDeviceCode, GrantRefreshToken}, Scopes: []string{"openid", "email"}},
		{ID: "other-cli", Public: true, GrantTypes: []string{GrantDeviceCode}},
		{ID: opClient, Secret: opSecret, RedirectURIs: []string{opRedirect}},
	} {
		if err := f.t.Clients().Set(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func pollDevice(tn *Tenant, client, deviceCode string) (*OAuthTokens, error) {
	return tn.Token(ctx, OAuthTokenRequest{Client: OAuthClientAuth{ID: client}, GrantType: GrantDeviceCode, DeviceCode: deviceCode})
}

func startDevice(t *testing.T, tn *Tenant) *DeviceAuthorization {
	t.Helper()
	d, err := tn.AuthorizeDevice(ctx, OAuthClientAuth{ID: "cli"}, "openid email", "")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDeviceAuthorization(t *testing.T) {
	f := deviceFixture(t)
	d := startDevice(t, f.t)
	code := strings.ReplaceAll(d.UserCode, "-", "")
	if len(d.UserCode) != 9 || d.UserCode[4] != '-' || strings.Trim(code, userCodeAlphabet) != "" || len(d.DeviceCode) != 43 ||
		d.VerificationURI != opIssuer+"/device" || d.VerificationURIComplete != opIssuer+"/device?user_code="+d.UserCode ||
		d.ExpiresIn != 600 || d.Interval != 5 {
		t.Fatalf("AuthorizeDevice = %+v", d)
	}

	// The device polls; one that polls too often is slowed down.
	if _, err := pollDevice(f.t, "cli", d.DeviceCode); CodeOf(err) != CodeAuthorizationPending {
		t.Fatalf("first poll = %v", err)
	}
	if _, err := pollDevice(f.t, "cli", d.DeviceCode); CodeOf(err) != CodeSlowDown {
		t.Fatalf("early poll = %v", err)
	}
	f.clock.advance(6 * time.Second)
	if _, err := pollDevice(f.t, "cli", d.DeviceCode); CodeOf(err) != CodeSlowDown {
		t.Fatalf("poll within the longer interval = %v", err)
	}
	f.clock.advance(16 * time.Second)
	if _, err := pollDevice(f.t, "cli", d.DeviceCode); CodeOf(err) != CodeAuthorizationPending {
		t.Fatalf("poll after the interval = %v", err)
	}
	if _, err := pollDevice(f.t, "other-cli", d.DeviceCode); CodeOf(err) != CodeInvalidGrant {
		t.Fatalf("poll by another client = %v", err)
	}

	// The user enters the code, signs in and approves.
	r, err := f.t.VerifyUserCode(ctx, "", strings.ToLower(code))
	if err != nil {
		t.Fatal(err)
	}
	login := interactionOf(t, r, "/login")
	alice, issued := f.createPasswordSession(t, "alice@example.com")
	if r, err = f.t.ResumeAuthorization(ctx, login, issued.Token); err != nil {
		t.Fatal(err)
	}
	consent := interactionOf(t, r, "/consent")
	request, err := f.t.AuthorizationConsent(ctx, consent, issued.Token)
	if err != nil || !request.Device || request.ClientID != "cli" {
		t.Fatalf("AuthorizationConsent = %+v, %v", request, err)
	}
	if r, err = f.t.CompleteConsent(ctx, consent, issued.Token, true); err != nil || r.URL != opIssuer+"/device?status=approved" {
		t.Fatalf("CompleteConsent = %+v, %v", r, err)
	}
	// The code is used.
	if _, err := f.t.VerifyUserCode(ctx, issued.Token, d.UserCode); CodeOf(err) != CodeInvalidUserCode {
		t.Errorf("used user code = %v", err)
	}

	out, err := pollDevice(f.t, "cli", d.DeviceCode)
	if err != nil {
		t.Fatal(err)
	}
	if out.RefreshToken == "" || out.IDToken == "" || jwtPart(t, out.AccessToken, 1)["sub"] != alice {
		t.Errorf("tokens = %+v", out)
	}
	if _, err := pollDevice(f.t, "cli", d.DeviceCode); CodeOf(err) != CodeInvalidGrant {
		t.Errorf("poll after the tokens = %v", err)
	}
	refreshed, err := f.t.Token(ctx, OAuthTokenRequest{Client: OAuthClientAuth{ID: "cli"}, GrantType: GrantRefreshToken, RefreshToken: out.RefreshToken})
	if err != nil || refreshed.AccessToken == "" {
		t.Errorf("refresh = %+v, %v", refreshed, err)
	}

	// A device asks for consent every time, and the user can deny it.
	d = startDevice(t, f.t)
	if r, err = f.t.VerifyUserCode(ctx, issued.Token, d.UserCode); err != nil {
		t.Fatal(err)
	}
	consent = interactionOf(t, r, "/consent")
	if r, err = f.t.CompleteConsent(ctx, consent, issued.Token, false); err != nil || r.URL != opIssuer+"/device?status=access_denied" {
		t.Fatalf("denial = %+v, %v", r, err)
	}
	if _, err := pollDevice(f.t, "cli", d.DeviceCode); CodeOf(err) != CodeAccessDenied {
		t.Errorf("poll after denial = %v", err)
	}
	if _, err := pollDevice(f.t, "cli", d.DeviceCode); CodeOf(err) != CodeInvalidGrant {
		t.Errorf("second poll after denial = %v", err)
	}

	// Codes expire.
	d = startDevice(t, f.t)
	f.clock.advance(deviceTTL)
	if _, err := pollDevice(f.t, "cli", d.DeviceCode); CodeOf(err) != CodeExpiredToken {
		t.Errorf("poll after expiry = %v", err)
	}
	if _, err := f.t.VerifyUserCode(ctx, issued.Token, d.UserCode); CodeOf(err) != CodeInvalidUserCode {
		t.Errorf("expired user code = %v", err)
	}
	for _, bad := range []string{"", "BCDF-GHJ", "AAAA-AAAA", strings.Repeat("B", 40)} {
		if _, err := f.t.VerifyUserCode(ctx, issued.Token, bad); CodeOf(err) != CodeInvalidUserCode {
			t.Errorf("VerifyUserCode(%q) = %v", bad, err)
		}
	}
}

func TestDeviceAuthorizationIsChecked(t *testing.T) {
	f := deviceFixture(t)
	for _, c := range []struct {
		client          OAuthClientAuth
		scope, resource string
		code            Code
	}{
		{OAuthClientAuth{ID: opClient, Secret: opSecret}, "openid", "", CodeUnauthorizedClient},
		{OAuthClientAuth{ID: "cli"}, "openid profile", "", CodeInvalidScope},
		{OAuthClientAuth{ID: "cli"}, "email", "", CodeInvalidScope},
		{OAuthClientAuth{ID: "cli"}, "openid", "https://unknown.example.com/", CodeInvalidTarget},
		{OAuthClientAuth{ID: "unknown"}, "openid", "", CodeInvalidClient},
	} {
		if _, err := f.t.AuthorizeDevice(ctx, c.client, c.scope, c.resource); CodeOf(err) != c.code {
			t.Errorf("AuthorizeDevice(%+v) = %v, want %s", c, err, c.code)
		}
	}
	// A replaced client ends its pending devices.
	pending := startDevice(t, f.t)
	if err := f.t.Clients().Set(ctx, OAuthClient{ID: "cli", Public: true, GrantTypes: []string{GrantDeviceCode}, Scopes: []string{"openid"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pollDevice(f.t, "cli", pending.DeviceCode); CodeOf(err) != CodeInvalidGrant {
		t.Errorf("poll after the client changed = %v", err)
	}

	// A consent that the user gave the client before does not approve a
	// device.
	if err := f.t.Clients().Set(ctx, OAuthClient{
		ID: opClient, Secret: opSecret, RedirectURIs: []string{opRedirect}, Scopes: []string{"openid"},
		GrantTypes: []string{GrantAuthorizationCode, GrantDeviceCode},
	}); err != nil {
		t.Fatal(err)
	}
	_, issued := f.createPasswordSession(t, "alice@example.com")
	opCode(t, f.t, issued.Token)
	if r, err := f.t.Authorize(ctx, issued.Token, opAuthorizeQuery("")); err != nil || strings.HasPrefix(r.URL, "/consent") {
		t.Fatalf("authorization after consent = %+v, %v", r, err)
	}
	d, err := f.t.AuthorizeDevice(ctx, OAuthClientAuth{ID: opClient, Secret: opSecret}, "openid", "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := f.t.VerifyUserCode(ctx, issued.Token, d.UserCode)
	if err != nil {
		t.Fatal(err)
	}
	interactionOf(t, r, "/consent")

	// Without a device page, there is no device grant.
	plain := newOPFixture(t, "RS256")
	if err := plain.t.Clients().Set(ctx, OAuthClient{ID: "cli", Public: true, GrantTypes: []string{GrantDeviceCode}}); err != nil {
		t.Fatal(err)
	}
	if _, err := plain.t.AuthorizeDevice(ctx, OAuthClientAuth{ID: "cli"}, "openid", ""); CodeOf(err) != CodeMethodDisabled {
		t.Errorf("AuthorizeDevice without DeviceURL = %v", err)
	}
	m, err := plain.t.AuthorizationServerMetadata()
	if err != nil || m["device_authorization_endpoint"] != nil {
		t.Errorf("metadata without DeviceURL = %v, %v", m, err)
	}
	if m, err = f.t.AuthorizationServerMetadata(); err != nil || m["device_authorization_endpoint"] != opIssuer+"/device_authorization" {
		t.Errorf("metadata = %v, %v", m, err)
	}
	u, _ := url.Parse(f.t.deviceURL("approved"))
	if u.Query().Get("status") != "approved" {
		t.Errorf("deviceURL = %s", u)
	}
}
