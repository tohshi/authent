package authent

import (
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/rebac"
)

const (
	filesResource = "https://files.example.com/"
	mailResource  = "https://mail.example.com/"
	workerSecret  = "worker-secret-worker-secret-worker-secret"
	serverSecret  = "server-secret-server-secret-server-secret"
)

const serviceSchema = orgSchema + `
type client
type project {
	relation reader: [user, client]
}`

func serviceFixture(t *testing.T, edit ...func(*Config)) *fixture {
	t.Helper()
	schema, err := rebac.ParseSchema(serviceSchema, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) {
		c.ReBAC = schema
		c.Organizations = &OrganizationPolicy{Roles: orgRoles}
		c.Tenant = &TenantSettings{
			Issuer: opIssuer, LoginURL: "/login", ConsentURL: "/consent",
			OAuthResources: []OAuthResource{
				{URI: filesResource, Scopes: []string{"files:read", "files:write"}, ExchangeClients: []string{"files-server"}},
				{URI: mailResource, Scopes: []string{"files:read", "mail:send"}},
			},
		}
		for _, fn := range edit {
			fn(c)
		}
	})
	activateKey(t, f.t, "RS256")
	for _, c := range []OAuthClient{
		{
			ID: opClient, Secret: opSecret, RedirectURIs: []string{opRedirect},
			GrantTypes: []string{GrantAuthorizationCode, GrantRefreshToken, GrantTokenExchange},
			Scopes:     []string{"openid", "files:read", "files:write", "mail:send"},
		},
		{ID: "worker", Secret: workerSecret, GrantTypes: []string{GrantClientCredentials}, Scopes: []string{"files:read", "files:write"}},
		{ID: "files-server", Secret: serverSecret, GrantTypes: []string{GrantTokenExchange}, Scopes: []string{"files:read", "mail:send"}},
		{ID: "other", Secret: serverSecret, GrantTypes: []string{GrantTokenExchange}, Scopes: []string{"files:read"}},
	} {
		if err := f.t.Clients().Set(ctx, c); err != nil {
			t.Fatalf("Set(%s): %v", c.ID, err)
		}
	}
	return f
}

// filesToken returns an access token of the user of token for the files
// resource, issued to the portal client.
func filesToken(t *testing.T, tn *Tenant, token string) *OAuthTokens {
	t.Helper()
	challenge := sha256.Sum256([]byte(opVerifier))
	r, err := tn.Authorize(ctx, token, url.Values{
		"client_id": {opClient}, "response_type": {"code"}, "scope": {"files:read files:write"}, "redirect_uri": {opRedirect},
		"resource": {filesResource}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(r.URL, "/consent") {
		if r, err = tn.CompleteConsent(ctx, interactionOf(t, r, "/consent"), token, true); err != nil {
			t.Fatal(err)
		}
	}
	u, _ := url.Parse(r.URL)
	out, err := tn.Token(ctx, OAuthTokenRequest{
		Client: OAuthClientAuth{ID: opClient, Secret: opSecret}, GrantType: GrantAuthorizationCode,
		Code: u.Query().Get("code"), RedirectURI: opRedirect, CodeVerifier: opVerifier, Resource: filesResource,
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestClientGrantTypesAreChecked(t *testing.T) {
	f := newOPFixture(t, "RS256")
	for name, c := range map[string]OAuthClient{
		"public client credentials": {ID: "c", Public: true, GrantTypes: []string{GrantClientCredentials}},
		"public token exchange":     {ID: "c", Public: true, GrantTypes: []string{GrantTokenExchange}},
		"refresh without code":      {ID: "c", Secret: opSecret, GrantTypes: []string{GrantClientCredentials, GrantRefreshToken}},
		"code without redirect":     {ID: "c", Secret: opSecret, GrantTypes: []string{GrantAuthorizationCode}},
		"default without redirect":  {ID: "c", Secret: opSecret},
		"unknown grant":             {ID: "c", Secret: opSecret, GrantTypes: []string{"password"}},
		"repeated grant":            {ID: "c", Secret: opSecret, GrantTypes: []string{GrantClientCredentials, GrantClientCredentials}},
	} {
		if err := f.t.Clients().Set(ctx, c); CodeOf(err) != CodeInvalidRequest {
			t.Errorf("%s: Set = %v", name, err)
		}
	}
	// A client without the authorization code grant gets no code.
	if err := f.t.Clients().Set(ctx, OAuthClient{
		ID: opClient, Secret: opSecret, RedirectURIs: []string{opRedirect}, GrantTypes: []string{GrantClientCredentials},
	}); err != nil {
		t.Fatal(err)
	}
	_, issued := f.createPasswordSession(t, "alice@example.com")
	r, err := f.t.Authorize(ctx, issued.Token, opAuthorizeQuery(""))
	if err != nil || !strings.Contains(r.URL, "error=unauthorized_client") {
		t.Errorf("Authorize = %+v, %v", r, err)
	}
	// Nor refresh tokens without the refresh grant.
	if err := f.t.Clients().Set(ctx, OAuthClient{
		ID: opClient, Secret: opSecret, RedirectURIs: []string{opRedirect}, GrantTypes: []string{GrantAuthorizationCode},
	}); err != nil {
		t.Fatal(err)
	}
	out, err := opExchange(f.t, opCode(t, f.t, issued.Token))
	if err != nil || out.RefreshToken != "" {
		t.Errorf("exchange without the refresh grant = %+v, %v", out, err)
	}
}

func TestClientCredentials(t *testing.T) {
	f := serviceFixture(t)
	worker := OAuthClientAuth{ID: "worker", Secret: workerSecret}
	request := func(in OAuthTokenRequest) (*OAuthTokens, error) {
		if in.Client.ID == "" {
			in.Client = worker
		}
		in.GrantType = GrantClientCredentials
		return f.t.Token(ctx, in)
	}
	for _, c := range []struct {
		in   OAuthTokenRequest
		code Code
	}{
		{OAuthTokenRequest{}, CodeInvalidTarget},
		{OAuthTokenRequest{Resource: "https://unknown.example.com/"}, CodeInvalidTarget},
		{OAuthTokenRequest{Resource: filesResource, Audience: mailResource}, CodeInvalidTarget},
		{OAuthTokenRequest{Resource: filesResource, Scope: "openid"}, CodeInvalidScope},
		{OAuthTokenRequest{Resource: mailResource, Scope: "mail:send"}, CodeInvalidScope},
		{OAuthTokenRequest{Resource: filesResource, Scope: "files:read  files:write"}, CodeInvalidScope},
		{OAuthTokenRequest{Client: OAuthClientAuth{ID: "worker", Secret: opSecret}, Resource: filesResource}, CodeInvalidClient},
		{OAuthTokenRequest{Client: OAuthClientAuth{ID: opClient, Secret: opSecret}, Resource: filesResource}, CodeUnauthorizedClient},
	} {
		if _, err := request(c.in); CodeOf(err) != c.code {
			t.Errorf("%+v: err = %v, want %s", c.in, err, c.code)
		}
	}

	out, err := request(OAuthTokenRequest{Resource: filesResource})
	if err != nil {
		t.Fatal(err)
	}
	claims := jwtPart(t, out.AccessToken, 1)
	if out.RefreshToken != "" || out.IDToken != "" || out.Scope != "files:read files:write" ||
		claims["sub"] != "worker" || claims["client_id"] != "worker" || claims["aud"] != filesResource {
		t.Errorf("tokens = %+v, claims %v", out, claims)
	}
	narrow, err := request(OAuthTokenRequest{Audience: filesResource, Scope: "files:read"})
	if err != nil || narrow.Scope != "files:read" {
		t.Errorf("narrowed = %+v, %v", narrow, err)
	}

	info, err := f.t.Introspect(ctx, worker, out.AccessToken)
	if err != nil || !info.Active || info.Subject != "worker" || info.ClientID != "worker" || info.Act != nil {
		t.Errorf("Introspect = %+v, %v", info, err)
	}
	tok, err := f.t.AuthenticateAccessToken(ctx, out.AccessToken, filesResource)
	if err != nil || tok.Subject != rebac.Obj(ClientType, "worker") || !tok.HasScope("files:write") {
		t.Fatalf("AuthenticateAccessToken = %+v, %v", tok, err)
	}
	if _, err := f.t.AuthenticateAccessToken(ctx, out.AccessToken, mailResource); CodeOf(err) != CodeInvalidToken {
		t.Errorf("token for another audience = %v", err)
	}
	if _, err := f.t.UserInfo(ctx, UserInfoRequest{AccessToken: out.AccessToken, Scheme: "Bearer"}); CodeOf(err) != CodeInvalidGrant {
		t.Errorf("UserInfo with a client token = %v", err)
	}

	// The client is the ReBAC subject.
	project := rebac.Obj("project", "apollo")
	if ok, err := f.t.CheckAccessToken(ctx, tok, "reader", project); ok || err != nil {
		t.Errorf("check before the tuple = %v, %v", ok, err)
	}
	if _, err := f.t.Relationships().Write(ctx, []rebac.Tuple{{Object: project, Relation: "reader", Subject: rebac.Sub(ClientType, "worker")}}, nil); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.t.CheckAccessToken(ctx, tok, "reader", project); !ok || err != nil {
		t.Errorf("check = %v, %v", ok, err)
	}

	if err := f.t.Revoke(ctx, worker, out.AccessToken); err != nil {
		t.Fatal(err)
	}
	if info, err := f.t.Introspect(ctx, worker, out.AccessToken); err != nil || info.Active {
		t.Errorf("revoked token = %+v, %v", info, err)
	}
	// A replaced registration ends its tokens and its checks.
	if err := f.t.Clients().Set(ctx, OAuthClient{ID: "worker", Secret: workerSecret, GrantTypes: []string{GrantClientCredentials}, Scopes: []string{"files:read"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.AuthenticateAccessToken(ctx, narrow.AccessToken, filesResource); CodeOf(err) != CodeInvalidToken {
		t.Errorf("token of a replaced client = %v", err)
	}
	if _, err := f.t.CheckAccessToken(ctx, tok, "reader", project); CodeOf(err) != CodeInvalidToken {
		t.Errorf("check of a replaced client = %v", err)
	}
}

func TestTokenExchange(t *testing.T) {
	f := serviceFixture(t)
	alice, issued := f.createPasswordSession(t, "alice@example.com")
	user := filesToken(t, f.t, issued.Token)
	server := OAuthClientAuth{ID: "files-server", Secret: serverSecret}
	exchange := func(client OAuthClientAuth, subject string, edit func(*OAuthTokenRequest)) (*OAuthTokens, error) {
		in := OAuthTokenRequest{
			Client: client, GrantType: GrantTokenExchange, SubjectToken: subject, SubjectTokenType: tokenTypeAccess,
			Resource: mailResource,
		}
		if edit != nil {
			edit(&in)
		}
		return f.t.Token(ctx, in)
	}
	for name, c := range map[string]struct {
		client OAuthClientAuth
		edit   func(*OAuthTokenRequest)
		code   Code
	}{
		"no subject token":     {server, func(in *OAuthTokenRequest) { in.SubjectToken = "" }, CodeInvalidRequest},
		"refresh token type":   {server, func(in *OAuthTokenRequest) { in.SubjectTokenType = "urn:ietf:params:oauth:token-type:refresh_token" }, CodeInvalidRequest},
		"actor token":          {server, func(in *OAuthTokenRequest) { in.ActorToken, in.ActorTokenType = user.AccessToken, tokenTypeAccess }, CodeInvalidRequest},
		"ID token requested":   {server, func(in *OAuthTokenRequest) { in.RequestedTokenType = "urn:ietf:params:oauth:token-type:id_token" }, CodeInvalidRequest},
		"invalid token":        {server, func(in *OAuthTokenRequest) { in.SubjectToken = user.AccessToken + "x" }, CodeInvalidRequest},
		"refresh token":        {server, func(in *OAuthTokenRequest) { in.SubjectToken = user.RefreshToken }, CodeInvalidRequest},
		"no target":            {server, func(in *OAuthTokenRequest) { in.Resource = "" }, CodeInvalidTarget},
		"scope not in token":   {server, func(in *OAuthTokenRequest) { in.Scope = "mail:send" }, CodeInvalidScope},
		"scope not in target":  {server, func(in *OAuthTokenRequest) { in.Scope = "files:write" }, CodeInvalidScope},
		"not the holder":       {OAuthClientAuth{ID: "other", Secret: serverSecret}, nil, CodeInvalidRequest},
		"without the grant":    {OAuthClientAuth{ID: "worker", Secret: workerSecret}, nil, CodeUnauthorizedClient},
		"wrong client secret":  {OAuthClientAuth{ID: "files-server", Secret: workerSecret}, nil, CodeInvalidClient},
		"openid scope":         {server, func(in *OAuthTokenRequest) { in.Scope = "openid" }, CodeInvalidScope},
		"resource and another": {server, func(in *OAuthTokenRequest) { in.Audience = filesResource }, CodeInvalidTarget},
	} {
		if _, err := exchange(c.client, user.AccessToken, c.edit); CodeOf(err) != c.code {
			t.Errorf("%s: err = %v, want %s", name, err, c.code)
		}
	}

	// The resource server that received the token acts for the user.
	out, err := exchange(server, user.AccessToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	claims := jwtPart(t, out.AccessToken, 1)
	wantAct := map[string]any{"sub": "files-server"}
	if out.IssuedTokenType != tokenTypeAccess || out.RefreshToken != "" || out.Scope != "files:read" ||
		claims["sub"] != alice || claims["client_id"] != "files-server" || claims["aud"] != mailResource ||
		!reflect.DeepEqual(claims["act"], wantAct) {
		t.Errorf("exchanged = %+v, claims %v", out, claims)
	}
	info, err := f.t.Introspect(ctx, server, out.AccessToken)
	if err != nil || !info.Active || info.Subject != alice || !reflect.DeepEqual(info.Act, wantAct) {
		t.Errorf("Introspect = %+v, %v", info, err)
	}
	tok, err := f.t.AuthenticateAccessToken(ctx, out.AccessToken, mailResource)
	if err != nil || tok.Subject != rebac.Obj("user", alice) || !reflect.DeepEqual(tok.Actors, []string{"files-server"}) {
		t.Errorf("AuthenticateAccessToken = %+v, %v", tok, err)
	}
	// The client the token was issued to may exchange it as well.
	if _, err := exchange(OAuthClientAuth{ID: opClient, Secret: opSecret}, user.AccessToken, nil); err != nil {
		t.Errorf("exchange by the client of the token: %v", err)
	}
	// A client token acts for no user.
	worker, err := f.t.Token(ctx, OAuthTokenRequest{
		Client: OAuthClientAuth{ID: "worker", Secret: workerSecret}, GrantType: GrantClientCredentials, Resource: filesResource,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exchange(server, worker.AccessToken, nil); CodeOf(err) != CodeInvalidRequest {
		t.Errorf("exchange of a client token = %v", err)
	}

	// Each exchange adds an actor, up to a limit.
	chain := out
	for i := 2; ; i++ {
		next, err := exchange(server, chain.AccessToken, nil)
		if i > maxDelegation {
			if CodeOf(err) != CodeInvalidRequest {
				t.Fatalf("exchange %d = %v", i, err)
			}
			break
		}
		if err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
		act := jwtPart(t, next.AccessToken, 1)["act"].(map[string]any)
		if _, nested := act["act"]; !nested {
			t.Fatalf("exchange %d act = %v", i, act)
		}
		chain = next
	}

	// Disconnecting the client ends what was exchanged from its tokens.
	if err := f.t.RevokeGrant(ctx, issued.Token, opClient); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{out.AccessToken, chain.AccessToken} {
		if info, err := f.t.Introspect(ctx, server, raw); err != nil || info.Active {
			t.Errorf("exchanged token after revocation = %+v, %v", info, err)
		}
	}
}

func TestCheckAccessTokenAppliesOrganizationPolicy(t *testing.T) {
	f := serviceFixture(t)
	orgs := f.t.Organizations()
	acme, err := orgs.Create(ctx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice, issued := f.createPasswordSession(t, "alice@example.com")
	if _, err := orgs.SetMember(ctx, acme.ID, alice, "member"); err != nil {
		t.Fatal(err)
	}
	doc := rebac.Obj("doc", "plan")
	if _, err := f.t.Relationships().Write(ctx, []rebac.Tuple{{Object: doc, Relation: "org", Subject: rebac.Sub(OrganizationType, acme.ID)}}, nil); err != nil {
		t.Fatal(err)
	}
	tok, err := f.t.AuthenticateAccessToken(ctx, filesToken(t, f.t, issued.Token).AccessToken, filesResource)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := f.t.CheckAccessToken(ctx, tok, "viewer", doc); !ok || err != nil {
		t.Errorf("check = %v, %v", ok, err)
	}
	// The user authorized the client with one factor.
	if err := orgs.UpdateSettings(ctx, acme.ID, OrganizationSettings{RequireMFA: true}); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.CheckAccessToken(ctx, tok, "viewer", doc)
	wantReject(t, err, ErrForbidden, CodeMFARequired)

	if err := f.t.Users().SetDisabled(ctx, alice, true); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.CheckAccessToken(ctx, tok, "viewer", doc)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidToken)
	expired := *tok
	expired.ExpiresAt = f.clock.now()
	_, err = f.t.CheckAccessToken(ctx, &expired, "viewer", doc)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidToken)
}

func TestUserTokenNeverHasTheSubjectOfItsClient(t *testing.T) {
	f := newOPFixture(t, "RS256")
	id, err := f.t.Users().CreatePassword(ctx, SignUp{Email: "portal@example.com", Password: "a long unique test password"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.t.Clients().Set(ctx, OAuthClient{ID: id, Secret: opSecret, RedirectURIs: []string{opRedirect}}); err != nil {
		t.Fatal(err)
	}
	res, err := f.t.SignIn(ctx, Password{Email: "portal@example.com", Password: "a long unique test password"})
	if err != nil {
		t.Fatal(err)
	}
	q := opAuthorizeQuery("")
	q.Set("client_id", id)
	r, err := f.t.Authorize(ctx, res.Session.Token, q)
	if err != nil {
		t.Fatal(err)
	}
	r, err = f.t.CompleteConsent(ctx, interactionOf(t, r, "/consent"), res.Session.Token, true)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(r.URL)
	_, err = f.t.Token(ctx, OAuthTokenRequest{
		Client: OAuthClientAuth{ID: id, Secret: opSecret}, GrantType: GrantAuthorizationCode,
		Code: u.Query().Get("code"), RedirectURI: opRedirect, CodeVerifier: opVerifier,
	})
	if CodeOf(err) != CodeInvalidGrant {
		t.Errorf("token of a user whose ID is the client ID = %v", err)
	}
}

func TestExchangeExpiresWithParentGrant(t *testing.T) {
	f := serviceFixture(t, func(c *Config) {
		off := false
		c.Tenant.Policy = &TenantPolicy{RefreshEnabled: &off}
	})
	_, session := f.createPasswordSession(t, "alice@example.com")
	parent := filesToken(t, f.t, session.Token)
	f.clock.advance(4 * time.Minute)
	out, err := f.t.Token(ctx, OAuthTokenRequest{
		Client:    OAuthClientAuth{ID: "files-server", Secret: serverSecret},
		GrantType: GrantTokenExchange, SubjectToken: parent.AccessToken,
		SubjectTokenType: tokenTypeAccess, Resource: mailResource,
	})
	if err != nil || out.ExpiresIn != 60 {
		t.Fatalf("exchange = %+v, %v", out, err)
	}
}
