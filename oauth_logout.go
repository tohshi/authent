package authent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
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

const logoutPartyKind = "logout_party"

type logoutParty struct {
	Client string
	SID    string
	Issuer string
}

// rememberLogoutParty keeps the relying party independently of the grant,
// until the browser session's absolute expiry.
func (t *Tenant) rememberLogoutParty(ctx context.Context, c registeredClient, code oauthCode) error {
	s := code.Session
	if c.BackchannelLogoutURI == "" || s.ID == "" || !slices.Contains(code.Request.Scopes, "openid") {
		return nil
	}
	party := logoutParty{Client: c.ID, SID: s.ID, Issuer: code.Issuer}
	row := core.OAuthRecord{
		Kind: logoutPartyKind, Key: pendingHash(s.ID + "\x00" + c.ID), Subject: s.Subject, ExpiresAt: s.ExpiresAt,
	}
	err := oauthWrite(ctx, t, row, party)
	if errors.Is(err, core.ErrOAuthChanged) {
		// The same client already signed in to this session.
		return nil
	}
	return err
}

// logoutTargets returns one target per relying party and session.
func (t *Tenant) logoutTargets(ctx context.Context, subject string, sids []string) ([]logoutTarget, error) {
	if t.settings.Issuer == "" || len(sids) == 0 {
		return nil, nil
	}
	rows, err := t.a.core.OAuthBySubject(ctx, t.id, logoutPartyKind, subject)
	if err != nil {
		return nil, fmt.Errorf("authent: listing session relying parties: %w", err)
	}
	var parties []logoutParty
	for _, row := range rows {
		var p logoutParty
		if err := json.Unmarshal(row.Data, &p); err != nil {
			return nil, fmt.Errorf("authent: reading session relying party: %w", err)
		}
		parties = append(parties, p)
	}
	// Grants issued before session tracking still identify relying parties.
	grants, err := t.a.core.OAuthBySubject(ctx, t.id, "grant", subject)
	if err != nil {
		return nil, fmt.Errorf("authent: listing grants for logout: %w", err)
	}
	for _, row := range grants {
		var g oauthGrant
		if json.Unmarshal(row.Data, &g) == nil && slices.Contains(g.Request.Scopes, "openid") {
			parties = append(parties, logoutParty{Client: g.Request.ClientID, SID: g.Session.ID, Issuer: g.Issuer})
		}
	}
	parties = slices.DeleteFunc(parties, func(p logoutParty) bool { return !slices.Contains(sids, p.SID) })
	return t.resolveLogoutTargets(ctx, parties)
}

func (t *Tenant) resolveLogoutTargets(ctx context.Context, parties []logoutParty) ([]logoutTarget, error) {
	var out []logoutTarget
	clients := map[string]*registeredClient{}
	seen := map[logoutParty]bool{}
	for _, p := range parties {
		if p.Issuer != t.settings.Issuer || p.SID == "" || seen[p] {
			continue
		}
		seen[p] = true
		c, known := clients[p.Client]
		if !known {
			loaded, err := t.oauthClient(ctx, p.Client)
			switch {
			case CodeOf(err) == CodeInvalidClient:
			case err != nil:
				return nil, err
			case validLogoutURI(loaded.BackchannelLogoutURI):
				c = &loaded
			}
			clients[p.Client] = c
		}
		if c != nil {
			out = append(out, logoutTarget{client: *c, sid: p.SID})
		}
	}
	return out, nil
}

func (t *Tenant) userLogoutTargets(ctx context.Context, subject string) ([]logoutTarget, error) {
	if t.settings.Issuer == "" {
		return nil, nil
	}
	sessions, err := t.sessions.List(ctx, subject)
	if err != nil {
		return nil, err
	}
	sids := make([]string, 0, len(sessions))
	for _, s := range sessions {
		sids = append(sids, s.ID())
	}
	return t.logoutTargets(ctx, subject, sids)
}

func validLogoutURI(raw string) bool {
	if !strings.HasPrefix(raw, "https://") || !validOAuthRedirect(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.Contains(host, "%") {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err != nil || publicMetadataIP(ip)
}

// backchannelLogout tells the relying parties that the sessions of
// subject with the given IDs ended.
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
			if core.AdminOperationFrom(ctx).Origin == "support" {
				if audit, ok := t.a.core.(interface {
					RecordAdminLogoutDelivery(context.Context, string, string, string, bool) error
				}); ok {
					auditCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), logoutTimeout)
					defer stop()
					if auditErr := audit.RecordAdminLogoutDelivery(auditCtx, t.id, subject, target.client.ID, err == nil); auditErr != nil {
						_ = t.observe(OpRecordAdminAudit).done(ctx, subject, auditErr)
					}
				}
			}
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
	client := *t.a.logoutClient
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
	targets, targetErr := t.userLogoutTargets(ctx, subject)
	if err := t.sessions.RevokeAll(core.WithSessionEvent(ctx, core.AccountSessionRevoked), subject); err != nil {
		return err
	}
	if targetErr != nil {
		_ = t.observe(OpBackchannelLogout).done(ctx, subject, targetErr)
	}
	return t.sendAdminLogouts(ctx, subject, targets)
}
