package authent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/store"
)

const (
	CodeInvalidClient    Code = "invalid_client"
	CodeInvalidGrant     Code = "invalid_grant"
	CodeInvalidScope     Code = "invalid_scope"
	CodeInvalidTarget    Code = "invalid_target"
	CodeUnsupportedGrant Code = "unsupported_grant_type"
	// CodeUnauthorizedClient is a grant that the client is not
	// registered for.
	CodeUnauthorizedClient Code = "unauthorized_client"
	// The responses of the device authorization grant while the user
	// has not approved, or after the user denied or the code expired
	// (RFC 8628 section 3.5).
	CodeAuthorizationPending Code = "authorization_pending"
	CodeSlowDown             Code = "slow_down"
	CodeAccessDenied         Code = "access_denied"
	CodeExpiredToken         Code = "expired_token"
	CodeOAuthChanged         Code = "oauth_record_changed"
	CodeOAuthKeyNotFound     Code = "oauth_key_not_found"
)

func oauthError(code Code) error {
	kind := ErrInvalidInput
	if code == CodeInvalidClient {
		kind = ErrUnauthenticated
	}
	return reject(kind, code)
}

func (t *Tenant) openID() error {
	if err := t.usable(); err != nil {
		return err
	}
	if t.settings.Issuer == "" {
		return reject(ErrNotFound, CodeMethodDisabled)
	}
	return nil
}

// OAuthRedirect is a validated redirect to an application screen or client.
type OAuthRedirect struct {
	URL  string
	code Code
}

func (o *observation) oauthRedirect(ctx context.Context, r *OAuthRedirect, subject string, err error) {
	if r != nil && r.code != "" {
		err = oauthError(r.code)
	}
	_ = o.done(ctx, subject, err)
}

type authorizationRequest struct {
	ClientID, Revision, RedirectURI, State, Nonce, Challenge, Audience string
	ClientName                                                         string
	Scopes, Prompt, ACR                                                []string
	MaxAge                                                             *int64
	Resource, Metadata                                                 bool
	// Device is the key of the device authorization that the request
	// approves, instead of returning a code to a redirect URI.
	Device string `json:",omitempty"`
	// DPoPJKT is the thumbprint of the DPoP key that the code is bound
	// to, from the dpop_jkt parameter (RFC 9449 section 10).
	DPoPJKT string `json:",omitempty"`
}

type authorizationInteraction struct {
	Request authorizationRequest
	Issuer  string
	Step    string
	Started time.Time
	SID     string
}

// ConsentRequest is the client and permissions to show on a consent page.
type ConsentRequest struct {
	ClientName string   `json:"client_name,omitempty"`
	ClientID   string   `json:"client_id"`
	Audience   string   `json:"audience"`
	Scopes     []string `json:"scopes"`
	// Device reports that the user entered a code of another device,
	// which the approval signs in. Warn the user to approve only a
	// device they started the sign-in on.
	Device bool `json:"device,omitempty"`
}

func validInteractionPage(issuer, raw string) bool {
	if issuer == "" || !visibleOAuth(raw, 2048) || strings.ContainsAny(raw, "\\#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return false
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return false
	}
	base, _ := url.Parse(issuer)
	return strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") && u.Host == "" ||
		u.Scheme == base.Scheme && strings.EqualFold(u.Host, base.Host)
}

func (t *Tenant) authorizationSession(ctx context.Context, token string) (*Session, error) {
	if token == "" {
		return nil, nil
	}
	s, err := t.Session(ctx, token)
	if errors.Is(err, ErrUnauthenticated) {
		return nil, nil
	}
	return s, err
}

// Authorize validates an authorization code request and begins login or
// consent when needed. Invalid clients and redirect URIs never redirect.
func (t *Tenant) Authorize(ctx context.Context, token string, v url.Values) (out *OAuthRedirect, err error) {
	o := t.observe(OpAuthorize)
	var subject string
	defer func() { o.oauthRedirect(ctx, out, subject, err) }()

	if err := t.openID(); err != nil {
		return nil, err
	}
	for _, key := range []string{"client_id", "redirect_uri"} {
		if len(v[key]) != 1 {
			return nil, oauthError(CodeInvalidRequest)
		}
	}
	c, err := t.oauthClient(ctx, v.Get("client_id"))
	if err != nil {
		return nil, err
	}
	redirectURI, ok := c.redirectURI(v.Get("redirect_uri"))
	if !ok {
		return nil, oauthError(CodeInvalidRequest)
	}
	req := authorizationRequest{ClientID: c.ID, Revision: c.Revision, RedirectURI: redirectURI, Audience: c.ID, Metadata: c.Metadata, ClientName: c.DisplayName}
	if state := v.Get("state"); visibleOAuth(state, 1024) && len(v["state"]) == 1 {
		req.State = state
	}
	if !c.allows(GrantAuthorizationCode) {
		return t.authorizationResponse(req, "error", string(CodeUnauthorizedClient)), nil
	}
	if failure := req.parse(v); failure != "" {
		return t.authorizationResponse(req, "error", failure), nil
	}
	if failure := t.authorizeScopes(&req, c, v.Get("scope"), v["resource"]); failure != "" {
		return t.authorizationResponse(req, "error", failure), nil
	}
	s, err := t.authorizationSession(ctx, token)
	if err != nil {
		return nil, err
	}
	if slices.Contains(req.Prompt, "login") || !t.satisfiesAuthorization(req, s) {
		if slices.Contains(req.Prompt, "none") || t.settings.LoginURL == "" {
			return t.authorizationResponse(req, "error", "login_required"), nil
		}
		var sid string
		if s != nil {
			sid = s.ID
		}
		return t.startInteraction(ctx, req, "login", "", sid, t.settings.LoginURL)
	}
	subject = s.Subject
	return t.afterAuthorizationLogin(ctx, req, s)
}

func (r *authorizationRequest) parse(v url.Values) string {
	for _, key := range []string{"response_type", "response_mode", "scope", "state", "nonce", "code_challenge", "code_challenge_method", "prompt", "max_age", "acr_values", "request", "request_uri", "dpop_jkt"} {
		if len(v[key]) > 1 {
			return "invalid_request"
		}
	}
	if v.Has("request") || v.Has("request_uri") || v.Has("response_mode") && v.Get("response_mode") != "query" {
		return "invalid_request"
	}
	if v.Get("response_type") != "code" {
		return "unsupported_response_type"
	}
	r.Nonce, r.Challenge = v.Get("nonce"), v.Get("code_challenge")
	b, err := base64.RawURLEncoding.Strict().DecodeString(r.Challenge)
	if err != nil || len(r.Challenge) != 43 || len(b) != sha256.Size || v.Get("code_challenge_method") != "S256" ||
		v.Has("nonce") && !visibleOAuth(r.Nonce, 1024) || v.Has("state") && r.State == "" {
		return "invalid_request"
	}
	if len(v.Get("prompt")) > 64 || len(v.Get("acr_values")) > 512 {
		return "invalid_request"
	}
	r.Prompt = strings.Fields(v.Get("prompt"))
	for _, p := range r.Prompt {
		if p != "login" && p != "consent" && p != "none" || p == "none" && len(r.Prompt) != 1 {
			return "invalid_request"
		}
	}
	if v.Has("dpop_jkt") {
		if r.DPoPJKT = v.Get("dpop_jkt"); !validJKT(r.DPoPJKT) {
			return "invalid_request"
		}
	}
	r.ACR = strings.Fields(v.Get("acr_values"))
	if v.Has("max_age") {
		raw := v.Get("max_age")
		age, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || age < 0 || strings.HasPrefix(raw, "+") {
			return "invalid_request"
		}
		r.MaxAge = &age
	}
	return ""
}

func (t *Tenant) satisfiesAuthorization(req authorizationRequest, s *Session) bool {
	return s != nil && (req.MaxAge == nil || t.a.now().Sub(s.AuthTime) <= time.Duration(*req.MaxAge)*time.Second) &&
		(len(req.ACR) == 0 || slices.Contains(req.ACR, s.ACR))
}

func (t *Tenant) authorizationResponse(r authorizationRequest, key, value string) *OAuthRedirect {
	if r.Device != "" {
		// The device polls for the result; the browser goes back to the
		// device page.
		return t.deviceResponse(value)
	}
	u, _ := url.Parse(r.RedirectURI)
	q := u.Query()
	for _, param := range []string{"code", "error", "error_description", "state", "iss"} {
		q.Del(param)
	}
	q.Set(key, value)
	q.Set("iss", t.settings.Issuer)
	if r.State != "" {
		q.Set("state", r.State)
	}
	u.RawQuery = q.Encode()
	out := &OAuthRedirect{URL: u.String()}
	if key == "error" {
		out.code = Code(value)
	}
	return out
}

func (t *Tenant) startInteraction(ctx context.Context, r authorizationRequest, step, subject, sid, page string) (*OAuthRedirect, error) {
	if t.a.pending == nil {
		return nil, errors.New("authent: OpenID interactions require a PendingStore")
	}
	data, err := json.Marshal(authorizationInteraction{Request: r, Issuer: t.settings.Issuer, Step: step, Started: t.a.now(), SID: sid})
	if err != nil {
		return nil, err
	}
	id, err := t.newPending(ctx, "op-"+step, subject, data)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(page)
	q := u.Query()
	q.Set("interaction", id)
	u.RawQuery = q.Encode()
	return &OAuthRedirect{URL: u.String()}, nil
}

func (t *Tenant) readInteraction(ctx context.Context, id, step string) (authorizationInteraction, error) {
	var in authorizationInteraction
	invalid := reject(ErrInvalidInput, CodeInvalidPending)
	if len(id) != 43 || t.a.pending == nil {
		return in, invalid
	}
	p, err := t.a.pending.PeekPending(ctx, t.id, pendingHash(id))
	if errors.Is(err, store.ErrNotFound) {
		return in, invalid
	}
	if err != nil {
		return in, err
	}
	if p.Kind != "op-"+step || !p.ExpiresAt.After(t.a.now()) {
		return in, invalid
	}
	if err := json.Unmarshal(p.Data, &in); err != nil {
		return in, err
	}
	if in.Issuer != t.settings.Issuer || in.Step != step {
		return in, invalid
	}
	c, err := t.oauthClient(ctx, in.Request.ClientID)
	if err != nil {
		return in, err
	}
	if c.Revision != in.Request.Revision || t.validateOAuthScopes(&in.Request, c, "") != "" {
		return in, invalid
	}
	return in, nil
}

func (t *Tenant) authorizationResumeURL(ctx context.Context, id string) (string, error) {
	if _, err := t.readInteraction(ctx, id, "login"); err != nil {
		return "", err
	}
	return t.oauthEndpoint("/authorize") + "?interaction=" + url.QueryEscape(id), nil
}

// AuthorizationReturnTo sets a successful sign-in result's ReturnTo to
// the authenticated continuation of the supplied login interaction.
func (t *Tenant) AuthorizationReturnTo(ctx context.Context, id string, result *Result) error {
	resume, err := t.authorizationResumeURL(ctx, id)
	if err == nil && result != nil && result.Session != nil {
		result.ReturnTo = resume
	}
	return err
}

// ResumeAuthorization consumes a login interaction using a newly
// authenticated session and continues with consent or the client.
func (t *Tenant) ResumeAuthorization(ctx context.Context, id, token string) (out *OAuthRedirect, err error) {
	o := t.observe(OpAuthorize)
	var subject string
	defer func() { o.oauthRedirect(ctx, out, subject, err) }()

	if err := t.openID(); err != nil {
		return nil, err
	}
	in, err := t.readInteraction(ctx, id, "login")
	if err != nil {
		return nil, err
	}
	s, err := t.Session(ctx, token)
	if err != nil {
		return nil, err
	}
	// The session that was present when the interaction started keeps its
	// ID through a step-up, so it must have authenticated strictly later.
	if s.AuthTime.Before(in.Started) || s.ID == in.SID && !s.AuthTime.After(in.Started) {
		return nil, reject(ErrUnauthenticated, CodeReauthenticationRequired)
	}
	if _, err := t.takePending(ctx, id, "op-login"); err != nil {
		return nil, err
	}
	if len(in.Request.ACR) > 0 && !slices.Contains(in.Request.ACR, s.ACR) {
		return t.authorizationResponse(in.Request, "error", "unmet_authentication_requirements"), nil
	}
	subject = s.Subject
	return t.afterAuthorizationLogin(ctx, in.Request, s)
}

func (t *Tenant) afterAuthorizationLogin(ctx context.Context, r authorizationRequest, s *Session) (*OAuthRedirect, error) {
	key := r.consentKey(s.Subject)
	_, err := t.a.core.OAuth(ctx, t.id, "consent", key)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return nil, err
	}
	// A device asks every time, so that a code that someone else
	// started never signs in without the user's approval (RFC 8628
	// section 5.4).
	if r.Metadata || r.Device != "" || errors.Is(err, core.ErrNotFound) || slices.Contains(r.Prompt, "consent") {
		if slices.Contains(r.Prompt, "none") || t.settings.ConsentURL == "" {
			return t.authorizationResponse(r, "error", "consent_required"), nil
		}
		return t.startInteraction(ctx, r, "consent", s.Subject, s.ID, t.settings.ConsentURL)
	}
	return t.issueCode(ctx, r, s)
}

func (r authorizationRequest) consentKey(subject string) string {
	return pendingHash(strings.Join([]string{subject, r.ClientID, r.Revision, r.Audience, strings.Join(r.Scopes, " ")}, "\x00"))
}

// AuthorizationConsent loads a consent interaction for its assigned session.
func (t *Tenant) AuthorizationConsent(ctx context.Context, id, token string) (*ConsentRequest, error) {
	in, _, err := t.consentInteraction(ctx, id, token)
	if err != nil {
		return nil, err
	}
	return &ConsentRequest{
		ClientID: in.Request.ClientID, ClientName: in.Request.ClientName, Audience: in.Request.Audience, Scopes: in.Request.Scopes,
		Device: in.Request.Device != "",
	}, nil
}

func (t *Tenant) consentInteraction(ctx context.Context, id, token string) (authorizationInteraction, *Session, error) {
	if err := t.openID(); err != nil {
		return authorizationInteraction{}, nil, err
	}
	in, err := t.readInteraction(ctx, id, "consent")
	if err != nil {
		return in, nil, err
	}
	s, err := t.Session(ctx, token)
	if err == nil && s.ID != in.SID {
		err = reject(ErrUnauthenticated, CodeInvalidSession)
	}
	return in, s, err
}

// CompleteConsent consumes the interaction and redirects to the client.
func (t *Tenant) CompleteConsent(ctx context.Context, id, token string, approve bool) (out *OAuthRedirect, err error) {
	o := t.observe(OpOAuthConsent)
	var subject string
	defer func() { o.oauthRedirect(ctx, out, subject, err) }()

	in, s, err := t.consentInteraction(ctx, id, token)
	if err != nil {
		return nil, err
	}
	if _, err := t.takePending(ctx, id, "op-consent"); err != nil {
		return nil, err
	}
	r := in.Request
	if !approve {
		if r.Device != "" {
			if err := t.denyDevice(ctx, r.Device); err != nil {
				return nil, err
			}
		}
		return t.authorizationResponse(r, "error", "access_denied"), nil
	}
	subject = s.Subject
	if !r.Metadata && r.Device == "" {
		record := core.OAuthRecord{Kind: "consent", Key: r.consentKey(s.Subject), Subject: s.Subject}
		consent := oauthConsent{ClientID: r.ClientID, ClientName: r.ClientName, Audience: r.Audience, Scopes: r.Scopes, CreatedAt: t.a.now()}
		if err := oauthWrite(ctx, t, record, consent); err != nil && !errors.Is(err, core.ErrOAuthChanged) {
			return nil, err
		}
	} else {
		ctx = core.WithConsentEvent(ctx)
	}
	return t.issueCode(ctx, r, s)
}

type oauthCode struct {
	Request authorizationRequest
	Session Session
	Issuer  string
	// UsedBy is the grant that the code was exchanged for. The used code
	// is kept until it expires, so that a replay revokes the grant.
	UsedBy string `json:",omitempty"`
}

func (t *Tenant) issueCode(ctx context.Context, r authorizationRequest, s *Session) (*OAuthRedirect, error) {
	if r.Device != "" {
		return t.approveDevice(ctx, r, s)
	}
	raw, err := randomToken()
	if err != nil {
		return nil, err
	}
	row := core.OAuthRecord{Kind: "code", Key: pendingHash(raw), Subject: s.Subject, ExpiresAt: t.a.now().Add(t.policy.AuthorizationCodeTTL)}
	if err := oauthWrite(ctx, t, row, oauthCode{Request: r, Session: grantSession(s), Issuer: t.settings.Issuer}); err != nil {
		return nil, err
	}
	return t.authorizationResponse(r, "code", raw), nil
}

// grantSession returns what the tokens of a grant need of s, not where
// the user's device is.
func grantSession(s *Session) Session {
	out := *s
	out.IP, out.UserAgent, out.LastUsedAt, out.Current = "", "", time.Time{}, false
	return out
}
