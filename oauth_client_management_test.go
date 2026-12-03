package authent

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/tohshi/authent/internal/core"
)

func TestOAuthClientManagement(t *testing.T) {
	f := registrationFixture(t, true)
	clients := f.t.Clients()
	setOPClient(t, f.t, "")
	registered, err := f.t.RegisterClient(ctx, "", ClientMetadata{
		ClientName: "Editor", RedirectURIs: []string{opRedirect}, Scope: "openid",
		PostLogoutRedirectURIs: []string{"https://portal.example.com/"},
		BackchannelLogoutURI:   "https://portal.example.com/logout",
	})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := clients.Get(ctx, registered.ClientID)
	if err != nil || stored.ID != registered.ClientID || stored.DisplayName != "Editor" || stored.Public ||
		!slices.Equal(stored.GrantTypes, []string{GrantAuthorizationCode}) || !slices.Equal(stored.Scopes, []string{"openid"}) {
		t.Fatalf("dynamic client = %+v, %v", stored, err)
	}
	registrations, err := clients.List(ctx)
	if err != nil || len(registrations) != 2 || !slices.IsSortedFunc(registrations, func(a, b OAuthClientRegistration) int {
		return strings.Compare(a.ID, b.ID)
	}) || !slices.ContainsFunc(registrations, func(c OAuthClientRegistration) bool {
		return c.ID == opClient && c.IDTokenSigningAlg == "RS256" && slices.Equal(c.GrantTypes, []string{GrantAuthorizationCode, GrantRefreshToken})
	}) {
		t.Fatalf("registrations = %+v, %v", registrations, err)
	}
	data, err := json.Marshal(registrations)
	if err != nil || strings.Contains(strings.ToLower(string(data)), "secret") {
		t.Fatalf("registration JSON has credentials: %s (%v)", data, err)
	}
	name, clear := "Renamed", ""
	if err := clients.Update(ctx, registered.ClientID, OAuthClientPatch{
		DisplayName: &name, PostLogoutRedirectURIs: []string{}, BackchannelLogoutURI: &clear,
	}); err != nil {
		t.Fatal(err)
	}
	stored, err = clients.Get(ctx, registered.ClientID)
	if err != nil || stored.DisplayName != name || len(stored.PostLogoutRedirectURIs) != 0 || stored.BackchannelLogoutURI != "" ||
		!slices.Equal(stored.RedirectURIs, []string{opRedirect}) || !slices.Equal(stored.Scopes, []string{"openid"}) {
		t.Fatalf("updated registration = %+v, %v", stored, err)
	}
	auth := OAuthClientAuth{ID: registered.ClientID, Secret: registered.ClientSecret}
	if _, err := f.t.authenticateOAuthClient(ctx, auth, "/token"); err != nil {
		t.Fatalf("omitted secret was lost: %v", err)
	}
	for _, patch := range []OAuthClientPatch{
		{RedirectURIs: []string{}}, {RedirectURIs: []string{"http://portal.example.com/"}},
		{Secret: &clear}, {Public: new(true)}, {DisplayName: new("line\nbreak")},
	} {
		err := clients.Update(ctx, registered.ClientID, patch)
		wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)
	}
	if _, err := f.t.authenticateOAuthClient(ctx, auth, "/token"); err != nil {
		t.Fatalf("invalid patch changed the secret: %v", err)
	}
	if err := clients.Update(ctx, registered.ClientID, OAuthClientPatch{Secret: &clear, Public: new(true)}); err != nil {
		t.Fatal(err)
	}
	stored, err = clients.Get(ctx, registered.ClientID)
	if err != nil || !stored.Public {
		t.Fatalf("public registration = %+v, %v", stored, err)
	}
	if _, err := f.t.authenticateOAuthClient(ctx, auth, "/token"); CodeOf(err) != CodeInvalidClient {
		t.Fatalf("cleared secret still authenticates: %v", err)
	}

	other, err := f.a.CreateTenant(ctx, "other", TenantSettings{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.Clients().Get(ctx, registered.ClientID)
	wantReject(t, err, ErrNotFound, CodeInvalidClient)
	err = other.Clients().Update(ctx, registered.ClientID, OAuthClientPatch{DisplayName: &clear})
	wantReject(t, err, ErrNotFound, CodeInvalidClient)
	if list, err := other.Clients().List(ctx); err != nil || len(list) != 0 {
		t.Fatalf("other tenant registrations = %+v, %v", list, err)
	}
	if err := other.Clients().Set(ctx, OAuthClient{ID: opClient, Public: true, RedirectURIs: []string{opRedirect}}); err != nil {
		t.Fatal(err)
	}
	one, err := clients.Get(ctx, opClient)
	if err != nil || one.Public {
		t.Fatalf("first tenant registration = %+v, %v", one, err)
	}
	two, err := other.Clients().Get(ctx, opClient)
	if err != nil || !two.Public {
		t.Fatalf("second tenant registration = %+v, %v", two, err)
	}
}

func TestOAuthClientManagementReportsPublicJWKS(t *testing.T) {
	f := newOPFixture(t)
	clients := f.t.Clients()
	jwks := json.RawMessage(`{"keys":[
		{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","extra":"sensitive-key-metadata"},
		{"kty":"oct","k":"symmetric-key-material"}]}`)
	if err := clients.Set(ctx, OAuthClient{ID: opClient, RedirectURIs: []string{opRedirect}, JWKS: jwks}); err != nil {
		t.Fatal(err)
	}
	reg, err := clients.Get(ctx, opClient)
	if err != nil || !strings.Contains(string(reg.JWKS), `"kty":"EC"`) || strings.Contains(string(reg.JWKS), "sensitive-key-metadata") ||
		strings.Contains(string(reg.JWKS), "symmetric-key-material") {
		t.Fatalf("public JWKS = %s, %v", reg.JWKS, err)
	}
	if err := clients.Update(ctx, opClient, OAuthClientPatch{DisplayName: new("Keyed client")}); err != nil {
		t.Fatal(err)
	}
	updated, err := clients.Get(ctx, opClient)
	if err != nil || !slices.Equal(reg.JWKS, updated.JWKS) {
		t.Fatalf("update changed omitted JWKS: %s, %v", updated.JWKS, err)
	}
	row, err := f.store.OAuth(ctx, f.t.ID(), "client", pendingHash(opClient))
	if err != nil {
		t.Fatal(err)
	}
	reformatted := json.RawMessage(`{ "keys": [ { "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM", "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4", "crv": "P-256", "kty": "EC" } ] }`)
	if err := clients.Update(ctx, opClient, OAuthClientPatch{JWKS: reformatted}); err != nil {
		t.Fatal(err)
	}
	same, err := f.store.OAuth(ctx, f.t.ID(), "client", pendingHash(opClient))
	if err != nil || same.Version != row.Version {
		t.Fatalf("equivalent public JWKS wrote a new version: %d, %v", same.Version, err)
	}
}

func TestOAuthClientUpdateGrantsAndConsents(t *testing.T) {
	f := newOPFixture(t, "RS256")
	clients := f.t.Clients()
	_, user := f.createPasswordSession(t, "alice@example.com")
	const second = "https://portal.example.com/second-callback"
	initial := OAuthClient{
		ID: opClient, Secret: opSecret, RedirectURIs: []string{opRedirect, second},
		Scopes: []string{"email", "openid"},
	}
	for _, test := range []struct {
		name        string
		patch       OAuthClientPatch
		replacement bool
		invalidates bool
	}{
		{name: "no-op", patch: OAuthClientPatch{GrantTypes: []string{}, Scopes: []string{"openid", "email"}, Secret: new(opSecret), IDTokenSigningAlg: new("RS256")}},
		{name: "metadata", patch: OAuthClientPatch{DisplayName: new("Portal"), IDTokenSigningAlg: new("ES256"), PostLogoutRedirectURIs: []string{"https://portal.example.com/"}}},
		{name: "additions", patch: OAuthClientPatch{RedirectURIs: []string{second, opRedirect, "https://portal.example.com/third"}, Scopes: []string{"email", "openid", "extra"}}},
		{name: "removed scope", patch: OAuthClientPatch{Scopes: []string{}}, invalidates: true},
		{name: "removed redirect", patch: OAuthClientPatch{RedirectURIs: []string{opRedirect}}, invalidates: true},
		{name: "removed grant type", patch: OAuthClientPatch{GrantTypes: []string{GrantAuthorizationCode}}, invalidates: true},
		{name: "stronger DPoP requirement", patch: OAuthClientPatch{DPoPBoundAccessTokens: new(true)}, invalidates: true},
		{name: "secret rotation", patch: OAuthClientPatch{Secret: new("replacement-secret-replacement-secret")}, invalidates: true},
		{name: "Set replaces even unchanged registrations", replacement: true, invalidates: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := clients.Set(ctx, initial); err != nil {
				t.Fatal(err)
			}
			tokens, err := opExchange(f.t, opCode(t, f.t, user.Token))
			if err != nil {
				t.Fatal(err)
			}
			auth := OAuthClientAuth{ID: opClient, Secret: opSecret}
			if test.replacement {
				err = clients.Set(ctx, initial)
			} else {
				err = clients.Update(ctx, opClient, test.patch)
				if test.patch.Secret != nil {
					auth.Secret = *test.patch.Secret
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			status, err := f.t.Introspect(ctx, auth, tokens.AccessToken)
			if err != nil || status.Active == test.invalidates {
				t.Fatalf("access token status = %+v, %v", status, err)
			}
			r, err := f.t.Authorize(ctx, user.Token, opAuthorizeQuery("none"))
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(r.URL)
			if err != nil {
				t.Fatal(err)
			}
			if test.invalidates && u.Query().Get("error") != "consent_required" || !test.invalidates && u.Query().Get("code") == "" {
				t.Fatalf("authorization redirect = %s", r.URL)
			}
		})
	}
}

func TestOAuthClientUpdateRejectsDeleteAndRecreate(t *testing.T) {
	f := newOPFixture(t)
	clients := f.t.Clients()
	setOPClient(t, f.t, "")
	replacement := OAuthClient{ID: opClient, Public: true, RedirectURIs: []string{opRedirect}}
	f.a.core = &oauthClientWriteHook{Store: f.a.core, before: func() {
		if err := clients.Delete(ctx, opClient); err != nil {
			t.Fatal(err)
		}
		if err := clients.Set(ctx, replacement); err != nil {
			t.Fatal(err)
		}
	}}
	err := clients.Update(ctx, opClient, OAuthClientPatch{DisplayName: new("Stale edit")})
	wantReject(t, err, ErrConflict, CodeOAuthChanged)
	got, err := clients.Get(ctx, opClient)
	if err != nil || !got.Public || got.DisplayName != "" {
		t.Fatalf("recreated registration = %+v, %v", got, err)
	}
}

type oauthClientWriteHook struct {
	core.Store
	before func()
}

func (s *oauthClientWriteHook) WriteOAuth(ctx context.Context, tenant string, r core.OAuthRecord) error {
	if before := s.before; before != nil {
		s.before = nil
		before()
	}
	return s.Store.WriteOAuth(ctx, tenant, r)
}
