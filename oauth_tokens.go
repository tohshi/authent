package authent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/jwt"
)

const refreshTTL = 30 * 24 * time.Hour

// OAuthTokenRequest is the input to the authorization code or refresh grant.
type OAuthTokenRequest struct {
	Client                                                          OAuthClientAuth
	GrantType, Code, RedirectURI, CodeVerifier, RefreshToken, Scope string
	Resource                                                        string
}

// OAuthTokens is the successful OAuth token endpoint response.
type OAuthTokens struct {
	subject      string
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope"`
}

type oauthGrant struct {
	oauthCode
	SealedSeed []byte
	Generation int64
	// CreatedAt is when the code was exchanged for the grant.
	CreatedAt time.Time `json:",omitzero"`
}

// Token exchanges a single-use code or rotates a refresh token.
func (t *Tenant) Token(ctx context.Context, in OAuthTokenRequest) (out *OAuthTokens, err error) {
	o := t.observe(OpOAuthToken)
	defer func() {
		subject := ""
		if out != nil {
			subject = out.subject
		}
		_ = o.done(ctx, subject, err)
	}()

	if err := t.openID(); err != nil {
		return nil, err
	}
	c, err := t.authenticateOAuthClient(ctx, in.Client, "/token")
	if err != nil {
		return nil, err
	}
	switch in.GrantType {
	case "authorization_code":
		return t.exchangeCode(ctx, c, in)
	case "refresh_token":
		return t.rotateRefresh(ctx, c, in)
	default:
		return nil, oauthError(CodeUnsupportedGrant)
	}
}

func (t *Tenant) exchangeCode(ctx context.Context, c registeredClient, in OAuthTokenRequest) (*OAuthTokens, error) {
	if len(in.Code) != 43 {
		return nil, oauthError(CodeInvalidGrant)
	}
	row, err := t.a.core.OAuth(ctx, t.id, "code", pendingHash(in.Code))
	if errors.Is(err, core.ErrNotFound) {
		return nil, oauthError(CodeInvalidGrant)
	}
	if err != nil {
		return nil, err
	}
	var code oauthCode
	if err := json.Unmarshal(row.Data, &code); err != nil {
		return nil, err
	}
	r := code.Request
	if code.UsedBy != "" {
		// A code used twice may have leaked; RFC 6749 section 4.1.2 asks
		// to revoke the tokens issued for it.
		if code.Issuer == t.settings.Issuer && r.ClientID == c.ID {
			if err := t.revokeGrant(ctx, code.UsedBy); err != nil {
				return nil, err
			}
		}
		return nil, oauthError(CodeInvalidGrant)
	}
	_, registered := c.redirectURI(r.RedirectURI)
	if code.Issuer != t.settings.Issuer || r.ClientID != c.ID || r.Revision != c.Revision ||
		r.RedirectURI != in.RedirectURI || !registered ||
		!row.ExpiresAt.After(t.a.now()) || !verifyPKCE(in.CodeVerifier, r.Challenge) {
		return nil, oauthError(CodeInvalidGrant)
	}
	if err := t.validateTokenResource(r, in.Resource); err != nil {
		return nil, err
	}
	if t.a.secrets == nil {
		return nil, errors.New("authent: refresh tokens require Config.Secrets")
	}
	id, err := randomToken()
	if err != nil {
		return nil, err
	}
	seed, err := randomToken()
	if err != nil {
		return nil, err
	}
	sealed, err := t.a.secrets.Seal([]byte(seed), secretAAD("op-refresh", t.id, id))
	if err != nil {
		return nil, err
	}
	grant := oauthGrant{oauthCode: code, SealedSeed: sealed, Generation: 1, CreatedAt: t.a.now()}
	grantTTL := refreshTTL
	if c.Metadata && !c.AllowRefresh {
		grantTTL = oauthTokenTTL
		grant.SealedSeed, grant.Generation = nil, 0
	}
	out, err := t.signOAuthTokens(ctx, c, id, grant, []byte(seed), true)
	if err != nil {
		return nil, err
	}
	g := core.OAuthRecord{Kind: "grant", Key: id, Subject: code.Session.Subject, ExpiresAt: t.a.now().Add(grantTTL)}
	if err := oauthWrite(ctx, t, g, grant); err != nil {
		return nil, invalidGrantWrite(err)
	}
	// Mark the code used after the grant exists, so that a replay always
	// finds the grant it must revoke.
	code.UsedBy = id
	if err := oauthWrite(ctx, t, row, code); err != nil {
		// A concurrent exchange used the code first.
		if err := t.revokeGrant(ctx, id); err != nil {
			return nil, err
		}
		return nil, invalidGrantWrite(err)
	}
	return out, nil
}

// verifyPKCE verifies an S256 PKCE verifier against its challenge (RFC
// 7636 section 4.6). The verifier must have the length and characters of
// section 4.1.
func verifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for _, b := range []byte(verifier) {
		if !('A' <= b && b <= 'Z' || 'a' <= b && b <= 'z' || '0' <= b && b <= '9' || b == '-' || b == '.' || b == '_' || b == '~') {
			return false
		}
	}
	h := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(h[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

// revokeGrant deletes the grant with the given ID, if it exists.
func (t *Tenant) revokeGrant(ctx context.Context, id string) error {
	row, err := t.a.core.OAuth(ctx, t.id, "grant", id)
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return t.deleteGrant(ctx, row)
}

func invalidGrantWrite(err error) error {
	if errors.Is(err, core.ErrOAuthChanged) || errors.Is(err, core.ErrNotFound) {
		return oauthError(CodeInvalidGrant)
	}
	return err
}

// signOAuthTokens signs the tokens of grant id for client c. The ID
// token uses the client's algorithm, as OpenID Connect requires. Without
// an ID token, the access token may use another active key, since only
// authent and resource servers read it.
func (t *Tenant) signOAuthTokens(ctx context.Context, c registeredClient, id string, g oauthGrant, seed []byte, withID bool) (*OAuthTokens, error) {
	r := g.Request
	withID = withID && slices.Contains(r.Scopes, "openid")
	key, priv, err := t.oauthSigner(ctx, c.idTokenAlg(), withID)
	if err != nil {
		return nil, err
	}
	signer, err := jwt.NewSigner(jwt.Algorithm(key.Algorithm), priv, jwt.WithType("at+jwt"), jwt.WithKeyID(key.ID))
	if err != nil {
		return nil, err
	}
	jti, err := randomToken()
	if err != nil {
		return nil, err
	}
	now := t.a.now()
	s := g.Session
	scope := strings.Join(r.Scopes, " ")
	claims := jwt.Claims{
		Issuer: g.Issuer, Subject: s.Subject, Audience: jwt.Audience{r.Audience}, ID: jti,
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(oauthTokenTTL)),
		Extra: map[string]any{"client_id": r.ClientID, "scope": scope, "grant_id": id},
	}
	access, err := signer.Sign(claims)
	if err != nil {
		return nil, err
	}
	out := &OAuthTokens{
		subject: s.Subject, AccessToken: access, TokenType: "Bearer", ExpiresIn: int(oauthTokenTTL.Seconds()),
		Scope: scope,
	}
	if g.Generation > 0 {
		out.RefreshToken = refreshValue(id, g.Generation, seed)
	}
	if withID {
		signer, err := jwt.NewSigner(jwt.Algorithm(key.Algorithm), priv, jwt.WithKeyID(key.ID))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256([]byte(access))
		claims.ID = ""
		claims.Audience = jwt.Audience{r.ClientID}
		claims.Extra = map[string]any{
			"auth_time": s.AuthTime.Unix(), "amr": s.AMR, "acr": s.ACR, "sid": s.ID,
			"at_hash": base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2]),
		}
		if r.Nonce != "" {
			claims.Extra["nonce"] = r.Nonce
		}
		out.IDToken, err = signer.Sign(claims)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// A grant stores the sealed MAC key and current generation. Authenticating
// the generation distinguishes a replayed refresh token from a guess.
func refreshValue(id string, generation int64, seed []byte) string {
	body := id + "." + strconv.FormatInt(generation, 10)
	mac := hmac.New(sha256.New, seed)
	mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (t *Tenant) loadGrant(ctx context.Context, id string) (core.OAuthRecord, oauthGrant, error) {
	var g oauthGrant
	if len(id) != 43 {
		return core.OAuthRecord{}, g, oauthError(CodeInvalidGrant)
	}
	row, err := t.a.core.OAuth(ctx, t.id, "grant", id)
	if errors.Is(err, core.ErrNotFound) {
		return row, g, oauthError(CodeInvalidGrant)
	}
	if err != nil {
		return row, g, err
	}
	if err := json.Unmarshal(row.Data, &g); err != nil {
		return row, g, err
	}
	if !row.ExpiresAt.After(t.a.now()) || g.Issuer != t.settings.Issuer {
		return row, g, oauthError(CodeInvalidGrant)
	}
	return row, g, nil
}

func (t *Tenant) readRefresh(ctx context.Context, c registeredClient, raw string) (core.OAuthRecord, oauthGrant, []byte, int64, error) {
	bad := oauthError(CodeInvalidGrant)
	if len(raw) > 108 || strings.Count(raw, ".") != 2 {
		return core.OAuthRecord{}, oauthGrant{}, nil, 0, bad
	}
	id, tail, _ := strings.Cut(raw, ".")
	seq, _, _ := strings.Cut(tail, ".")
	n, err := strconv.ParseInt(seq, 10, 64)
	if err != nil || n < 1 {
		return core.OAuthRecord{}, oauthGrant{}, nil, 0, bad
	}
	row, g, err := t.loadGrant(ctx, id)
	if err != nil {
		return row, g, nil, 0, err
	}
	if c.ID != g.Request.ClientID || c.Revision != g.Request.Revision || n > g.Generation {
		return row, g, nil, 0, bad
	}
	if t.a.secrets == nil {
		return row, g, nil, 0, errors.New("authent: refresh tokens require Config.Secrets")
	}
	seed, err := t.a.secrets.Open(g.SealedSeed, secretAAD("op-refresh", t.id, id))
	if err != nil {
		return row, g, nil, 0, err
	}
	if !hmac.Equal([]byte(raw), []byte(refreshValue(id, n, seed))) {
		return row, g, nil, 0, bad
	}
	return row, g, seed, n, nil
}

func (t *Tenant) rotateRefresh(ctx context.Context, c registeredClient, in OAuthTokenRequest) (*OAuthTokens, error) {
	row, g, seed, n, err := t.readRefresh(ctx, c, in.RefreshToken)
	if err != nil {
		return nil, err
	}
	if err := t.validateTokenResource(g.Request, in.Resource); err != nil {
		return nil, err
	}
	if n < g.Generation {
		return nil, t.rejectRefreshReplay(ctx, row)
	}
	if _, err := t.activeGrantUser(ctx, row.Subject); err != nil {
		return nil, err
	}
	// A refresh may narrow scopes for its access token. The rotated refresh
	// token retains the original delegation.
	narrowed := g
	if in.Scope != "" {
		if len(in.Scope) > 2048 {
			return nil, oauthError(CodeInvalidScope)
		}
		scopes := oauthScopes(strings.Split(in.Scope, " "))
		for _, scope := range scopes {
			if !slices.Contains(g.Request.Scopes, scope) {
				return nil, oauthError(CodeInvalidScope)
			}
		}
		narrowed.Request.Scopes = scopes
	}
	g.Generation++
	narrowed.Generation = g.Generation
	out, err := t.signOAuthTokens(ctx, c, row.Key, narrowed, seed, false)
	if err != nil {
		return nil, err
	}
	if err := oauthWrite(ctx, t, row, g); err != nil {
		if errors.Is(err, core.ErrOAuthChanged) {
			return nil, t.rejectRefreshReplay(ctx, row)
		}
		return nil, err
	}
	return out, nil
}

func (t *Tenant) rejectRefreshReplay(ctx context.Context, row core.OAuthRecord) error {
	if err := t.deleteGrant(ctx, row); err != nil {
		return err
	}
	return oauthError(CodeInvalidGrant)
}

// deleteGrant deletes row, or the version of it that a concurrent write
// left, of any kind.
func (t *Tenant) deleteGrant(ctx context.Context, row core.OAuthRecord) error {
	for {
		row.Data = nil
		err := t.a.core.WriteOAuth(ctx, t.id, row)
		if !errors.Is(err, core.ErrOAuthChanged) {
			return err
		}
		row, err = t.a.core.OAuth(ctx, t.id, row.Kind, row.Key)
		if errors.Is(err, core.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (t *Tenant) activeGrantUser(ctx context.Context, subject string) (core.Identity, error) {
	id, err := t.a.core.Identity(ctx, t.id, subject)
	if errors.Is(err, core.ErrNotFound) || err == nil && id.Disabled {
		return core.Identity{}, oauthError(CodeInvalidGrant)
	}
	return id, err
}

func (t *Tenant) verifyOAuthJWT(ctx context.Context, raw, typ string, opts ...jwt.VerifierOption) (*jwt.Claims, error) {
	if len(raw) < 20 || len(raw) > 16384 {
		return nil, oauthError(CodeInvalidGrant)
	}
	keys, _, err := t.Keys().read(ctx)
	if err != nil {
		return nil, err
	}
	public := make([]jwt.JWK, 0, len(keys))
	for _, k := range keys {
		key, err := jwt.ParseJWK(k.Public)
		if err != nil {
			return nil, err
		}
		public = append(public, key)
	}
	v, err := jwt.NewVerifier(jwt.NewStaticKeySet(public...),
		append([]jwt.VerifierOption{
			jwt.WithAlgorithms(jwt.RS256, jwt.ES256), jwt.WithIssuer(t.settings.Issuer), jwt.WithAnyAudience(),
			jwt.WithClock(t.a.now), jwt.WithExpectedType(typ),
		}, opts...)...)
	if err != nil {
		return nil, err
	}
	claims, err := v.Verify(ctx, raw)
	if err != nil {
		return nil, oauthError(CodeInvalidGrant)
	}
	return claims, nil
}

func (t *Tenant) readAccess(ctx context.Context, raw string) (*jwt.Claims, core.OAuthRecord, oauthGrant, error) {
	claims, err := t.verifyOAuthJWT(ctx, raw, "at+jwt")
	if err != nil {
		return nil, core.OAuthRecord{}, oauthGrant{}, err
	}
	id, _ := claims.Extra["grant_id"].(string)
	row, g, err := t.loadGrant(ctx, id)
	if err != nil {
		return nil, row, g, err
	}
	if claims.Subject != row.Subject || len(claims.Audience) != 1 || claims.Audience[0] != g.Request.Audience {
		return nil, row, g, oauthError(CodeInvalidGrant)
	}
	c, err := t.oauthClient(ctx, g.Request.ClientID)
	if CodeOf(err) == CodeInvalidClient || err == nil && c.Revision != g.Request.Revision {
		return nil, row, g, oauthError(CodeInvalidGrant)
	}
	if err == nil {
		if resourceErr := t.validateTokenResource(g.Request, ""); resourceErr != nil {
			return nil, row, g, oauthError(CodeInvalidGrant)
		}
	}
	return claims, row, g, err
}

// OAuthIntrospection is the RFC 7662 response to a token status query.
type OAuthIntrospection struct {
	Active    bool     `json:"active"`
	Subject   string   `json:"sub,omitempty"`
	Issuer    string   `json:"iss,omitempty"`
	Audience  []string `json:"aud,omitempty"`
	ClientID  string   `json:"client_id,omitempty"`
	Scope     string   `json:"scope,omitempty"`
	TokenType string   `json:"token_type,omitempty"`
	ExpiresAt int64    `json:"exp,omitempty"`
	IssuedAt  int64    `json:"iat,omitempty"`
}

// Introspect reports whether the access token is valid and visible to the
// authenticated client that obtained it or identifies its audience.
func (t *Tenant) Introspect(ctx context.Context, a OAuthClientAuth, raw string) (out OAuthIntrospection, err error) {
	o := t.observe(OpOAuthIntrospect)
	defer func() {
		if err == nil && !out.Active {
			_ = o.done(ctx, "", oauthError(CodeInvalidGrant))
		} else {
			_ = o.done(ctx, out.Subject, err)
		}
	}()

	if err := t.openID(); err != nil {
		return OAuthIntrospection{}, err
	}
	c, err := t.authenticateOAuthClient(ctx, a, "/introspect")
	if err != nil {
		return OAuthIntrospection{}, err
	}
	claims, row, g, err := t.readAccess(ctx, raw)
	if CodeOf(err) == CodeInvalidGrant {
		return OAuthIntrospection{}, nil
	}
	if err != nil {
		return OAuthIntrospection{}, err
	}
	resource, _ := t.oauthResource(g.Request.Audience)
	if c.ID != g.Request.ClientID && (!g.Request.Resource || !slices.Contains(resource.IntrospectionClients, c.ID)) {
		return OAuthIntrospection{}, nil
	}
	if _, err := t.activeGrantUser(ctx, row.Subject); err != nil {
		if CodeOf(err) == CodeInvalidGrant {
			return OAuthIntrospection{}, nil
		}
		return OAuthIntrospection{}, err
	}
	scope, _ := claims.Extra["scope"].(string)
	return OAuthIntrospection{
		Active: true, Subject: claims.Subject, Issuer: claims.Issuer, Audience: claims.Audience, ClientID: g.Request.ClientID,
		Scope: scope, TokenType: "Bearer", IssuedAt: claims.IssuedAt.Unix(), ExpiresAt: claims.ExpiresAt.Unix(),
	}, nil
}

// Revoke invalidates the grant behind an access or refresh token issued to
// the caller. Unknown tokens are treated as already revoked.
func (t *Tenant) Revoke(ctx context.Context, a OAuthClientAuth, raw string) (err error) {
	o := t.observe(OpOAuthRevoke)
	var subject string
	defer func() { _ = o.done(ctx, subject, err) }()

	if err := t.openID(); err != nil {
		return err
	}
	c, err := t.authenticateOAuthClient(ctx, a, "/revoke")
	if err != nil {
		return err
	}
	row, _, _, _, err := t.readRefresh(ctx, c, raw)
	if CodeOf(err) == CodeInvalidGrant {
		var g oauthGrant
		_, row, g, err = t.readAccess(ctx, raw)
		if err == nil && g.Request.ClientID != c.ID {
			return nil
		}
	}
	if CodeOf(err) == CodeInvalidGrant {
		return nil
	}
	if err != nil {
		return err
	}
	subject = row.Subject
	return t.deleteGrant(ctx, row)
}

// UserInfo returns identity claims permitted by the access token's scopes.
func (t *Tenant) UserInfo(ctx context.Context, raw string) (out map[string]any, err error) {
	o := t.observe(OpUserInfo)
	defer func() {
		subject, _ := out["sub"].(string)
		_ = o.done(ctx, subject, err)
	}()

	if err := t.openID(); err != nil {
		return nil, err
	}
	claims, row, g, err := t.readAccess(ctx, raw)
	if err != nil {
		return nil, err
	}
	scope, _ := claims.Extra["scope"].(string)
	scopes := strings.Fields(scope)
	if g.Request.Resource || !slices.Contains(scopes, "openid") {
		return nil, oauthError(CodeInvalidGrant)
	}
	id, err := t.activeGrantUser(ctx, row.Subject)
	if err != nil {
		return nil, err
	}
	out = map[string]any{"sub": id.ID}
	if slices.Contains(scopes, "email") {
		out["email"], out["email_verified"] = id.Email, id.EmailVerified
	}
	return out, nil
}
