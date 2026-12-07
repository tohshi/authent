package authent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tohshi/authent/internal/core"
)

func TestSignUpDecisionPreservesResponse(t *testing.T) {
	m := &testMailer{}
	var decisions []NewUser
	f := newFixture(t, func(c *Config) {
		c.Mailer = m
		c.Hooks.BeforeSignUp = func(_ context.Context, user NewUser) bool {
			decisions = append(decisions, user)
			return false
		}
	})
	if _, err := f.t.Users().CreatePassword(ctx, SignUp{Email: "existing@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	f.obs.take()
	for _, email := range []string{"Existing@Example.com", "NEW@example.com"} {
		res, err := f.t.SignUp(ctx, SignUp{Email: email, Password: pw})
		if err != nil || res == nil || res.Next != StepVerifyEmail || res.Session != nil {
			t.Fatalf("SignUp(%q) = %+v, %v", email, res, err)
		}
	}
	if len(m.sent) != 0 {
		t.Fatal("denied sign-up sent mail")
	}
	if _, err := f.store.IdentityByEmail(ctx, f.t.id, "new@example.com"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("denied sign-up created a user: %v", err)
	}
	want := []NewUser{{Tenant: f.t.id, Email: "existing@example.com"}, {Tenant: f.t.id, Email: "new@example.com"}}
	if !slices.Equal(decisions, want) {
		t.Fatalf("sign-up decisions = %+v, want %+v", decisions, want)
	}
	for _, e := range f.obs.take() {
		if e.Op != OpSignUp || e.Outcome != OutcomeRejected || e.Subject != "" {
			t.Errorf("denied event = %+v", e)
		}
	}
}

func TestSignInDecisionRunsAfterPasswordCheck(t *testing.T) {
	var attempts []SignInAttempt
	f := newFixture(t, func(c *Config) {
		c.Hooks.BeforeSignIn = func(_ context.Context, in SignInAttempt) bool {
			attempts = append(attempts, in)
			return false
		}
	})
	sub, err := f.t.Users().CreatePassword(ctx, SignUp{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"wrong", pw} {
		res, err := f.t.SignInPassword(ctx, Password{Email: "alice@example.com", Password: password}, PasswordSignInOptions{})
		wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
		if res != nil {
			t.Fatalf("denied sign-in issued a result: %+v", res)
		}
	}
	if want := []SignInAttempt{{Tenant: f.t.id, Subject: sub, Method: "password"}}; !slices.Equal(attempts, want) {
		t.Fatalf("attempts = %+v, want %+v", attempts, want)
	}
	if sessions, err := f.t.Users().ListSessions(ctx, sub); err != nil || len(sessions) != 0 {
		t.Fatalf("sessions = %+v, %v", sessions, err)
	}
}

func TestCustomOAuthClaims(t *testing.T) {
	var reserved string
	var requests []ClaimsRequest
	f := newFixture(t, func(c *Config) {
		c.Tenant = &TenantSettings{Issuer: opIssuer, LoginURL: "/login", ConsentURL: "/consent"}
		c.Hooks.Claims = func(_ context.Context, req ClaimsRequest) (map[string]any, error) {
			req.Scopes = slices.Clone(req.Scopes)
			requests = append(requests, req)
			if reserved != "" && req.Target != ClaimsAccessToken {
				return map[string]any{reserved: "forged"}, nil
			}
			return map[string]any{"app_role": string(req.Target)}, nil
		}
	})
	activateKey(t, f.t, "ES256")
	setOPClient(t, f.t, "ES256")
	sub, issued := f.createPasswordSession(t, "alice@example.com")
	code := opCode(t, f.t, issued.Token)
	reserved = "nonce" // Reserved even when the authorization supplied no nonce.
	if tokens, err := opExchange(f.t, code); tokens != nil || err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("reserved nonce was accepted: %v", err)
	}
	requests = nil
	reserved = ""
	out, err := opExchange(f.t, code)
	if err != nil {
		t.Fatalf("exchange after hook rejected: %v", err)
	}
	for target, token := range map[ClaimsTarget]string{ClaimsAccessToken: out.AccessToken, ClaimsIDToken: out.IDToken} {
		if got := jwtPart(t, token, 1)["app_role"]; got != string(target) {
			t.Errorf("%s app_role = %v", target, got)
		}
	}
	info, err := f.t.UserInfo(ctx, UserInfoRequest{AccessToken: out.AccessToken, Scheme: "Bearer"})
	if err != nil || info["app_role"] != "userinfo" || info["sub"] != sub || info["email"] != nil {
		t.Fatalf("UserInfo = %+v, %v", info, err)
	}
	refresh, err := f.t.Token(ctx, OAuthTokenRequest{
		GrantType: "refresh_token", RefreshToken: out.RefreshToken,
		Client: OAuthClientAuth{ID: opClient, Secret: opSecret},
	})
	if err != nil || jwtPart(t, refresh.AccessToken, 1)["app_role"] != "access_token" {
		t.Fatalf("refresh with claims hook: %v", err)
	}
	if len(requests) != 4 {
		t.Fatalf("claim requests = %+v", requests)
	}
	for i, target := range []ClaimsTarget{ClaimsAccessToken, ClaimsIDToken, ClaimsUserInfo, ClaimsAccessToken} {
		if req := requests[i]; req.Target != target || req.Subject != sub || req.Tenant != f.t.id ||
			req.ClientID != opClient || !slices.Equal(req.Scopes, []string{"openid"}) {
			t.Errorf("request %d = %+v", i, req)
		}
	}
	reserved = "email"
	if info, err := f.t.UserInfo(ctx, UserInfoRequest{AccessToken: out.AccessToken, Scheme: "Bearer"}); info != nil || err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("UserInfo accepted email without the scope: %+v, %v", info, err)
	}
}

func TestObserverIncludesBoundedClientInfo(t *testing.T) {
	f := newFixture(t, nil)
	info := WithClientInfo(ctx, ClientInfo{IP: "2001:db8::2", UserAgent: strings.Repeat("á", 300)})
	_, err := f.t.SignIn(info, Password{Email: "unknown@example.com", Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	events := f.obs.take()
	if len(events) != 1 || events[0].IP != "2001:db8::2" || len(events[0].UserAgent) != 512 ||
		events[0].Subject != "" || events[0].Code != CodeUnknownUser {
		t.Fatalf("events = %+v", events)
	}
}

func TestCustomClaimsForOAuthServiceGrants(t *testing.T) {
	f := serviceFixture(t)
	var req ClaimsRequest
	var injectActor bool
	f.a.hooks.Claims = func(_ context.Context, in ClaimsRequest) (map[string]any, error) {
		req = in
		if injectActor {
			return map[string]any{"act": map[string]any{"sub": "unexpected"}}, nil
		}
		return map[string]any{"app_subject": in.Subject}, nil
	}
	client := OAuthTokenRequest{
		GrantType: GrantClientCredentials, Resource: filesResource,
		Client: OAuthClientAuth{ID: "worker", Secret: workerSecret},
	}
	out, err := f.t.Token(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	if !req.SubjectIsClient || req.Subject != "worker" || req.Target != ClaimsAccessToken ||
		jwtPart(t, out.AccessToken, 1)["app_subject"] != "worker" {
		t.Errorf("client claims request = %+v", req)
	}

	alice, issued := f.createPasswordSession(t, "alice@example.com")
	user := filesToken(t, f.t, issued.Token)
	exchange := OAuthTokenRequest{
		GrantType: GrantTokenExchange, Resource: mailResource, SubjectToken: user.AccessToken,
		SubjectTokenType: tokenTypeAccess, Client: OAuthClientAuth{ID: "files-server", Secret: serverSecret},
	}
	out, err = f.t.Token(ctx, exchange)
	if err != nil {
		t.Fatal(err)
	}
	claims := jwtPart(t, out.AccessToken, 1)
	if actor, ok := claims["act"].(map[string]any); !ok || actor["sub"] != "files-server" || claims["app_subject"] != alice {
		t.Errorf("exchanged claims = %v", claims)
	}
	if req.SubjectIsClient || req.Subject != alice || req.ClientID != "files-server" ||
		req.Audience != mailResource || !slices.Equal(req.Scopes, []string{"files:read"}) {
		t.Errorf("exchange claims request = %+v", req)
	}

	injectActor = true
	for _, in := range []OAuthTokenRequest{client, exchange} {
		if out, err := f.t.Token(ctx, in); out != nil || err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("%s issued a token with a custom actor: %v", in.GrantType, err)
		}
	}
}
