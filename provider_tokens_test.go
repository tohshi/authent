package authent

import (
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/socialtest"
)

func tokenFixture(t *testing.T, edit func(*Config)) *socialFixture {
	t.Helper()
	return newSocialFixture(t, true, func(c *Config) {
		for i := range c.Tenant.Providers {
			c.Tenant.Providers[i].StoreTokens = true
		}
		if edit != nil {
			edit(c)
		}
	})
}

func TestProviderTokens(t *testing.T) {
	sf := tokenFixture(t, nil)
	users := sf.t.Users()
	alice, _ := sf.signIn(t, "idp", account("idp-alice", "alice@example.com", true))
	tok, err := users.ProviderToken(ctx, alice, "idp")
	if err != nil {
		t.Fatal(err)
	}
	if tok.Provider != "idp" || tok.TokenType != "Bearer" || !sf.idp.Valid(tok.AccessToken) ||
		!tok.ExpiresAt.Equal(sf.clock.now().Add(time.Hour)) {
		t.Fatalf("ProviderToken = %+v", tok)
	}
	// authent keeps the tokens sealed.
	rows, err := sf.store.OAuthBySubject(ctx, DefaultTenantID, "provider_token", alice)
	if err != nil || len(rows) != 1 || strings.Contains(string(rows[0].Data), tok.AccessToken) {
		t.Errorf("stored tokens = %v, %v", rows, err)
	}
	if again, err := users.ProviderToken(ctx, alice, "idp"); err != nil || again.AccessToken != tok.AccessToken {
		t.Errorf("fresh token = %+v, %v", again, err)
	}

	// A token that is about to expire is refreshed.
	sf.clock.advance(time.Hour - 30*time.Second)
	refreshed, err := users.ProviderToken(ctx, alice, "idp")
	if err != nil || refreshed.AccessToken == tok.AccessToken || !sf.idp.Valid(refreshed.AccessToken) {
		t.Fatalf("refreshed token = %+v, %v", refreshed, err)
	}
	forced, err := users.RefreshProviderToken(ctx, alice, "idp")
	if err != nil || forced.AccessToken == refreshed.AccessToken {
		t.Fatalf("forced refresh = %+v, %v", forced, err)
	}

	// A refresh token that the provider rejects ends the tokens once
	// they expire.
	sf.idp.RevokeRefreshTokens()
	if still, err := users.RefreshProviderToken(ctx, alice, "idp"); err != nil || still.AccessToken != forced.AccessToken {
		t.Errorf("rejected refresh of a fresh token = %+v, %v", still, err)
	}
	sf.clock.advance(time.Hour)
	_, err = users.ProviderToken(ctx, alice, "idp")
	wantReject(t, err, ErrNotFound, CodeProviderTokenNotFound)

	// The next sign-in stores new tokens.
	sf.signIn(t, "idp", account("idp-alice", "alice@example.com", true))
	if tok, err := users.ProviderToken(ctx, alice, "idp"); err != nil || !sf.idp.Valid(tok.AccessToken) {
		t.Errorf("token after a new sign-in = %+v, %v", tok, err)
	}

	// GitHub's tokens are stored and refreshed too.
	sf.signIn(t, "github", socialtest.Account{GitHubID: 42, Email: "alice@example.com", EmailVerified: true})
	gh, err := users.ProviderToken(ctx, alice, "github")
	if err != nil || !sf.gh.Valid(gh.AccessToken) {
		t.Fatalf("GitHub token = %+v, %v", gh, err)
	}
	if next, err := users.RefreshProviderToken(ctx, alice, "github"); err != nil || next.AccessToken == gh.AccessToken {
		t.Errorf("GitHub refresh = %+v, %v", next, err)
	}

	// Unlinking ends them.
	links, err := users.Links(ctx, alice)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Issuer == GitHubIssuer {
			if err := users.Unlink(ctx, alice, l.Issuer, l.Subject); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, err = users.ProviderToken(ctx, alice, "github")
	wantReject(t, err, ErrNotFound, CodeProviderTokenNotFound)
	_, err = users.ProviderToken(ctx, alice, "unknown")
	wantReject(t, err, ErrNotFound, CodeProviderNotFound)
	if err := users.Delete(ctx, alice); err != nil {
		t.Fatal(err)
	}
	_, err = users.ProviderToken(ctx, alice, "idp")
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
	if rows, err := sf.store.OAuthBySubject(ctx, DefaultTenantID, "provider_token", alice); err != nil || len(rows) != 0 {
		t.Errorf("tokens of a deleted user = %v, %v", rows, err)
	}
}

func TestProviderTokensOfLinkedAccounts(t *testing.T) {
	sf := tokenFixture(t, nil)
	bob, issued := sf.createPasswordSession(t, "bob@example.com")
	res, err := sf.social(t, sf.t, "github", socialtest.Account{GitHubID: 7, Email: "bob@example.com", EmailVerified: true}, SocialStart{SessionToken: issued.Token})
	if err != nil || res.Next != StepLinked {
		t.Fatalf("link = %+v, %v", res, err)
	}
	if tok, err := sf.t.Users().ProviderToken(ctx, bob, "github"); err != nil || !sf.gh.Valid(tok.AccessToken) {
		t.Errorf("token of a linked account = %+v, %v", tok, err)
	}
}

func TestProviderTokensWaitForSecondFactor(t *testing.T) {
	sf := tokenFixture(t, func(c *Config) { c.TOTP = &TOTPPolicy{} })
	acct := account("idp-alice", "alice@example.com", true)
	alice, _ := sf.signIn(t, "idp", acct)
	issued, err := sf.social(t, sf.t, "idp", acct, SocialStart{})
	if err != nil {
		t.Fatal(err)
	}
	key := enrollTOTP(t, sf.fixture, issued.Session.Token)
	before, err := sf.t.Users().ProviderToken(ctx, alice, "idp")
	if err != nil {
		t.Fatal(err)
	}
	sf.clock.advance(time.Minute)
	res, err := sf.social(t, sf.t, "idp", acct, SocialStart{})
	if err != nil || res.Next != StepSecondFactor {
		t.Fatalf("sign-in with TOTP = %+v, %v", res, err)
	}
	if pending, err := sf.t.Users().ProviderToken(ctx, alice, "idp"); err != nil || pending.AccessToken != before.AccessToken {
		t.Errorf("token before the second factor = %+v, %v", pending, err)
	}
	code, err := key.Code(sf.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sf.t.Continue(ctx, res.Pending, TOTPCode(code)); err != nil {
		t.Fatal(err)
	}
	after, err := sf.t.Users().ProviderToken(ctx, alice, "idp")
	if err != nil || after.AccessToken == before.AccessToken || !sf.idp.Valid(after.AccessToken) {
		t.Errorf("token after the second factor = %+v, %v", after, err)
	}
}

func TestProviderTokensAreOptional(t *testing.T) {
	sf := newSocialFixture(t, true, nil)
	alice, _ := sf.signIn(t, "idp", account("idp-alice", "alice@example.com", true))
	_, err := sf.t.Users().ProviderToken(ctx, alice, "idp")
	wantReject(t, err, ErrNotFound, CodeProviderTokenNotFound)
	if rows, err := sf.store.OAuthBySubject(ctx, DefaultTenantID, "provider_token", alice); err != nil || len(rows) != 0 {
		t.Errorf("stored tokens = %v, %v", rows, err)
	}
	_, err = New(Config{Store: NewMemoryStore(), Tenant: &TenantSettings{Providers: []Provider{{
		ID: "idp", Kind: ProviderOIDC, Issuer: "https://idp.example.com", ClientID: "c",
		RedirectURL: "https://app.example.com/cb", StoreTokens: true,
	}}}})
	if err == nil || !strings.Contains(err.Error(), "Secrets") {
		t.Errorf("StoreTokens without Secrets = %v", err)
	}
}

func TestProviderTokensKeepProvidersSeparate(t *testing.T) {
	sf := tokenFixture(t, func(c *Config) {
		second := c.Tenant.Providers[0]
		second.ID = "other-idp"
		c.Tenant.Providers = append(c.Tenant.Providers, second)
	})
	acct := account("alice", "alice@example.com", true)
	alice, _ := sf.signIn(t, "idp", acct)
	first, err := sf.t.Users().ProviderToken(ctx, alice, "idp")
	if err != nil {
		t.Fatal(err)
	}
	sf.signIn(t, "other-idp", acct)
	second, err := sf.t.Users().ProviderToken(ctx, alice, "other-idp")
	if err != nil {
		t.Fatal(err)
	}
	again, err := sf.t.Users().ProviderToken(ctx, alice, "idp")
	if err != nil || first.AccessToken == second.AccessToken || again.AccessToken != first.AccessToken {
		t.Fatalf("provider token ownership changed: %v", err)
	}
}
