package authent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/jwt"
)

const (
	// logoutTimeout bounds the delivery of the logout tokens of one
	// sign-out, which waits for them.
	logoutTimeout = 5 * time.Second
	// logoutTokenTTL is how long a logout token is valid.
	logoutTokenTTL = 2 * time.Minute
	// logoutEvent is the event of a back-channel logout token.
	logoutEvent = "http://schemas.openid.net/event/backchannel-logout"
)

// logoutTarget is a relying party to notify that a session ended.
type logoutTarget struct {
	client registeredClient
	sid    string
}

// logoutTargets returns the relying parties with a back-channel logout
// URI that the sessions of subject with the given IDs, or all of them if
// sids is nil, signed in to, once for each session.
func (t *Tenant) logoutTargets(ctx context.Context, subject string, sids []string) ([]logoutTarget, error) {
	if t.settings.Issuer == "" {
		return nil, nil
	}
	rows, err := t.a.core.OAuthBySubject(ctx, t.id, "grant", subject)
	if err != nil {
		return nil, fmt.Errorf("authent: listing grants for logout: %w", err)
	}
	var out []logoutTarget
	clients := map[string]*registeredClient{}
	for _, row := range rows {
		var g oauthGrant
		if json.Unmarshal(row.Data, &g) != nil || g.Issuer != t.settings.Issuer || g.Session.ID == "" ||
			!slices.Contains(g.Request.Scopes, "openid") || sids != nil && !slices.Contains(sids, g.Session.ID) {
			continue
		}
		id := g.Request.ClientID
		c, seen := clients[id]
		if !seen {
			loaded, err := t.oauthClient(ctx, id)
			switch {
			case CodeOf(err) == CodeInvalidClient:
			case err != nil:
				return nil, err
			case loaded.BackchannelLogoutURI != "":
				c = &loaded
			}
			clients[id] = c
		}
		if c == nil || slices.ContainsFunc(out, func(l logoutTarget) bool { return l.client.ID == id && l.sid == g.Session.ID }) {
			continue
		}
		out = append(out, logoutTarget{client: *c, sid: g.Session.ID})
	}
	return out, nil
}

// backchannelLogout tells the relying parties that the sessions of
// subject with the given IDs, or all of them if sids is nil, ended.
// Failures do not fail the sign-out; the Observer sees them.
func (t *Tenant) backchannelLogout(ctx context.Context, subject string, sids []string) {
	targets, err := t.logoutTargets(ctx, subject, sids)
	if err != nil {
		_ = t.observe(OpBackchannelLogout).done(ctx, subject, err)
		return
	}
	t.sendLogouts(ctx, subject, targets)
}

// sendLogouts posts a logout token to each target (OpenID Connect
// Back-Channel Logout 1.0, section 2.5), concurrently, and waits for
// them at most logoutTimeout.
func (t *Tenant) sendLogouts(ctx context.Context, subject string, targets []logoutTarget) {
	if len(targets) == 0 {
		return
	}
	// A request that is cancelled once the user is signed out still
	// lets the relying parties know.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logoutTimeout)
	defer cancel()
	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Go(func() {
			err := t.sendLogout(ctx, subject, target)
			_ = t.observe(OpBackchannelLogout).done(ctx, subject, err)
		})
	}
	wg.Wait()
}

func (t *Tenant) sendLogout(ctx context.Context, subject string, target logoutTarget) error {
	c := target.client
	key, priv, err := t.oauthSigner(ctx, c.idTokenAlg(), true)
	if err != nil {
		return err
	}
	signer, err := jwt.NewSigner(jwt.Algorithm(key.Algorithm), priv, jwt.WithType("logout+jwt"), jwt.WithKeyID(key.ID))
	if err != nil {
		return err
	}
	jti, err := randomToken()
	if err != nil {
		return err
	}
	now := t.a.now()
	token, err := signer.Sign(jwt.Claims{
		Issuer: t.settings.Issuer, Subject: subject, Audience: jwt.Audience{c.ID}, ID: jti,
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(logoutTokenTTL)),
		Extra: map[string]any{"sid": target.sid, "events": map[string]any{logoutEvent: map[string]any{}}},
	})
	if err != nil {
		return err
	}
	body := url.Values{"logout_token": {token}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BackchannelLogoutURI, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := *t.a.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("authent: back-channel logout to client %q: %w", c.ID, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("authent: back-channel logout to client %q: status %d", c.ID, resp.StatusCode)
	}
	return nil
}

// endSession ends the session of token, and tells the relying parties
// it signed in to.
func (t *Tenant) endSession(ctx context.Context, token string) error {
	var subject, sid string
	if s, err := t.sessions.Peek(ctx, token); err == nil {
		subject, sid = s.Subject(), s.ID()
	}
	if err := t.sessions.Destroy(core.WithSessionEvent(ctx, core.AccountSessionRevoked), token); err != nil {
		return err
	}
	if subject != "" {
		t.backchannelLogout(ctx, subject, []string{sid})
	}
	return nil
}

// revokeAll ends every session of subject, and tells the relying
// parties they signed in to.
func (t *Tenant) revokeAll(ctx context.Context, subject string) error {
	sessions, err := t.sessions.List(ctx, subject)
	if err != nil {
		return err
	}
	if err := t.sessions.RevokeAll(core.WithSessionEvent(ctx, core.AccountSessionRevoked), subject); err != nil {
		return err
	}
	sids := make([]string, 0, len(sessions))
	for _, s := range sessions {
		sids = append(sids, s.ID())
	}
	if len(sids) != 0 {
		t.backchannelLogout(ctx, subject, sids)
	}
	return nil
}
