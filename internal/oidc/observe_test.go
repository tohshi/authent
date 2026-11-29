package oidc

import (
	"context"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/jwt"
	"github.com/tohshi/authent/internal/observetest"
)

func TestObserver(t *testing.T) {
	ctx := context.Background()
	p := newFakeProvider(t)
	rec := &observetest.Recorder{}
	c := newClient(t, p, func(cfg *Config) { cfg.Observer = rec })

	req, _ := c.AuthCodeURL()
	state, code := p.authorize(t, req.URL)
	res, err := c.Exchange(ctx, req, state, code)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Exchange(ctx, req, state, code)
	_, _ = c.Exchange(ctx, req, "forged", code)
	req2, _ := c.AuthCodeURL()
	state2, code2 := p.authorize(t, req2.URL)
	p.mutate = func(c *jwt.Claims) { c.ExpiresAt = jwt.NewNumericDate(now.Add(-2 * time.Minute)) }
	_, _ = c.Exchange(ctx, req2, state2, code2)
	p.mutate = nil

	next, err := c.Refresh(ctx, res)
	if err != nil {
		t.Fatal(err)
	}
	stale := *res
	stale.Token = &oauth2.Token{RefreshToken: "unknown-refresh-token"}
	_, _ = c.Refresh(ctx, &stale)

	logout := signLogoutToken(t, p.signerKey, logoutTokenType, validLogoutClaims(p))
	_, _ = c.BackChannelLogout(ctx, logout)
	_, _ = c.BackChannelLogout(ctx, logout)

	auth := func(o authn.Outcome, r authn.Reason, sub string) authn.Event {
		return authn.Event{Kind: authn.KindAuthentication, Method: authn.MethodOIDC, Outcome: o, Reason: r, Subject: sub}
	}
	tv := func(o authn.Outcome, r authn.Reason, sub string) authn.Event {
		return authn.Event{Kind: authn.KindTokenVerification, Method: authn.MethodOIDC, Outcome: o, Reason: r, Subject: sub}
	}
	rec.Expect(t, []authn.Event{
		auth(authn.OutcomeSuccess, "", "user-42"),
		auth(authn.OutcomeRejected, authn.ReasonProviderRejected, ""),
		auth(authn.OutcomeRejected, authn.ReasonStateMismatch, ""),
		auth(authn.OutcomeRejected, authn.ReasonExpired, ""),
		auth(authn.OutcomeSuccess, "", "user-42"),
		auth(authn.OutcomeRejected, authn.ReasonProviderRejected, ""),
		tv(authn.OutcomeSuccess, "", "user-42"),
		tv(authn.OutcomeRejected, authn.ReasonReplayed, ""),
	}, code, code2, state, req.Nonce, req.CodeVerifier, res.RawIDToken, res.Token.AccessToken,
		res.Token.RefreshToken, next.Token.AccessToken, logout, clientSecret)
}
