package authent

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/jwt"
	"github.com/tohshi/authent/internal/oidc"
)

// errProviderRejected is a code or token that the provider rejected, or
// that failed verification. It wraps ErrUnauthenticated, unlike failures
// to reach the provider.
var errProviderRejected = fmt.Errorf("authent: provider rejected the sign-in: %w", authn.ErrUnauthenticated)

// errStateMismatch is a callback whose state is not that of its flow.
var errStateMismatch = errors.New("authent: state mismatch")

// flowSecrets are the values of an authorization request that its
// callback must match.
type flowSecrets struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce,omitempty"`
	Verifier string `json:"verifier"`
}

// externalAccount is an account that a provider vouched for.
type externalAccount struct {
	Issuer, Subject string
	// Email is as the provider sent it, not normalized; it may be empty.
	Email         string
	EmailVerified bool
	// tokens are the tokens that the provider issued.
	tokens *providerTokens
}

// providerTokens are the tokens of an account at a provider.
type providerTokens struct {
	AccessToken  string    `json:"access_token"`
	TokenType    string    `json:"token_type,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	Expiry       time.Time `json:"expiry,omitzero"`
	// IDToken is the claims of the ID token of an OpenID Provider, which
	// a refreshed ID token must match.
	IDToken *jwt.Claims `json:"id_token,omitempty"`
	// expiresIn is the lifetime the provider gave, in seconds, from
	// which settle sets Expiry on authent's clock.
	expiresIn int64
}

// settle sets the expiry of the tokens, received at now.
func (p *providerTokens) settle(now time.Time) {
	if p.expiresIn > 0 {
		p.Expiry = now.Add(time.Duration(p.expiresIn) * time.Second)
	}
}

func newProviderTokens(tok *oauth2.Token, id *jwt.Claims) *providerTokens {
	if tok == nil || tok.AccessToken == "" {
		return nil
	}
	return &providerTokens{
		AccessToken: tok.AccessToken, TokenType: tok.Type(), RefreshToken: tok.RefreshToken, Expiry: tok.Expiry, IDToken: id,
		expiresIn: tok.ExpiresIn,
	}
}

var errNoRefresh = errors.New("authent: no usable provider refresh token")

var errRefreshRejected = errors.New("authent: provider rejected the refresh grant")

func refreshGrantRejected(err error) bool {
	re, ok := errors.AsType[*oauth2.RetrieveError](err)
	return ok && re.ErrorCode == "invalid_grant" && re.Response != nil &&
		(re.Response.StatusCode == http.StatusBadRequest || re.Response.StatusCode == http.StatusUnauthorized)
}

// connector talks to a provider.
type connector interface {
	// start returns the authorization URL of a new request.
	start(ctx context.Context) (string, flowSecrets, error)
	// finish redeems the code of the callback of the request f.
	finish(ctx context.Context, f flowSecrets, state, code string) (externalAccount, error)
	// refresh returns new tokens for t with its refresh token. A
	// provider that rejects the grant fails with errRefreshRejected.
	refresh(ctx context.Context, t providerTokens) (providerTokens, error)
}

// connectorTTL is how long a connector is reused before the provider
// metadata is discovered again.
const connectorTTL = time.Hour

// connectorFailureTTL is how long a failed discovery is remembered, so
// that a broken or unreachable issuer is not fetched again by every
// request.
const connectorFailureTTL = 30 * time.Second

// cachedConnector is a connector, or the error of the last attempt to
// create one.
type cachedConnector struct {
	c       connector
	err     error
	expires time.Time
}

// connectors keeps a connector per tenant and provider configuration, so
// that discovery and the key set of a provider are shared by requests.
type connectors struct {
	mu sync.Mutex
	m  map[string]cachedConnector
}

// connector returns the connector of provider p of tenant.
func (a *Auth) connector(ctx context.Context, tenant string, p Provider) (connector, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	key := tenant + "\x00" + hex.EncodeToString(sum[:])
	now := a.now()
	a.conns.mu.Lock()
	c, ok := a.conns.m[key]
	a.conns.mu.Unlock()
	if ok && now.Before(c.expires) {
		if c.err != nil {
			return nil, fmt.Errorf("authent: provider %q failed recently: %w", p.ID, c.err)
		}
		return c.c, nil
	}
	conn, err := a.newConnector(ctx, p)
	entry := cachedConnector{c: conn, expires: now.Add(connectorTTL)}
	if err != nil {
		if ctx.Err() != nil {
			// The request was abandoned; the provider may be fine.
			return nil, err
		}
		entry = cachedConnector{err: err, expires: now.Add(connectorFailureTTL)}
	}
	a.conns.mu.Lock()
	defer a.conns.mu.Unlock()
	for k, c := range a.conns.m {
		if !now.Before(c.expires) {
			delete(a.conns.m, k)
		}
	}
	a.conns.m[key] = entry
	return conn, err
}

func (a *Auth) newConnector(ctx context.Context, p Provider) (connector, error) {
	if p.Kind == ProviderGitHub {
		return &githubConnector{
			oauth: oauth2.Config{
				ClientID: p.ClientID, ClientSecret: p.ClientSecret, RedirectURL: p.RedirectURL,
				Scopes: append([]string{"user:email"}, p.Scopes...),
				Endpoint: oauth2.Endpoint{
					AuthURL:   a.githubWeb + "/login/oauth/authorize",
					TokenURL:  a.githubWeb + "/login/oauth/access_token",
					AuthStyle: oauth2.AuthStyleInParams,
				},
			},
			api:    a.githubAPI,
			client: a.httpClient,
		}, nil
	}
	meta, err := oidc.Discover(ctx, p.Issuer, a.httpClient)
	if err != nil {
		return nil, fmt.Errorf("authent: provider %q: %w", p.ID, err)
	}
	c, err := oidc.NewClient(meta, oidc.Config{
		ClientID: p.ClientID, ClientSecret: p.ClientSecret, RedirectURL: p.RedirectURL,
		Scopes:     append([]string{"email"}, p.Scopes...),
		HTTPClient: a.httpClient,
		Now:        a.now,
	})
	if err != nil {
		return nil, fmt.Errorf("authent: provider %q: %w", p.ID, err)
	}
	return &oidcConnector{c: c}, nil
}

type oidcConnector struct{ c *oidc.Client }

func (o *oidcConnector) start(ctx context.Context) (string, flowSecrets, error) {
	req, err := o.c.AuthCodeURL()
	if errors.Is(err, oidc.ErrPARRequired) {
		req, err = o.c.PushAuthCodeURL(ctx)
	}
	if err != nil {
		return "", flowSecrets{}, err
	}
	return req.URL, flowSecrets{State: req.State, Nonce: req.Nonce, Verifier: req.CodeVerifier}, nil
}

func (o *oidcConnector) finish(ctx context.Context, f flowSecrets, state, code string) (externalAccount, error) {
	res, err := o.c.Exchange(ctx, oidc.AuthRequest{State: f.State, Nonce: f.Nonce, CodeVerifier: f.Verifier}, state, code)
	switch {
	case errors.Is(err, oidc.ErrStateMismatch):
		return externalAccount{}, errStateMismatch
	case misconfigured(err):
		// Such as invalid_client: the configuration is wrong, not the
		// user's sign-in, so the error must not wrap ErrUnauthenticated.
		re, _ := errors.AsType[*oauth2.RetrieveError](err)
		return externalAccount{}, fmt.Errorf("authent: token exchange rejected: %w", re)
	case errors.Is(err, authn.ErrUnauthenticated):
		return externalAccount{}, fmt.Errorf("%w: %w", errProviderRejected, err)
	case err != nil:
		return externalAccount{}, err
	}
	acct := externalAccount{Issuer: res.IDToken.Issuer, Subject: res.IDToken.Subject, tokens: newProviderTokens(res.Token, res.IDToken)}
	claims := res.IDToken.Extra
	if _, ok := claims["email"]; !ok {
		// Some providers put the email in UserInfo only.
		info, err := o.c.UserInfo(ctx, res.Token, acct.Subject)
		switch {
		case errors.Is(err, oidc.ErrNoUserInfoEndpoint):
		case errors.Is(err, authn.ErrUnauthenticated):
			return externalAccount{}, fmt.Errorf("%w: %w", errProviderRejected, err)
		case err != nil:
			return externalAccount{}, err
		default:
			claims = info.Claims
		}
	}
	acct.Email, _ = claims["email"].(string)
	// A string "true" is not accepted: the claim is a boolean.
	acct.EmailVerified, _ = claims["email_verified"].(bool)
	return acct, nil
}

func (o *oidcConnector) refresh(ctx context.Context, t providerTokens) (providerTokens, error) {
	if t.RefreshToken == "" || t.IDToken == nil {
		return providerTokens{}, errNoRefresh
	}
	res, err := o.c.Refresh(ctx, &oidc.Result{IDToken: t.IDToken, Token: &oauth2.Token{RefreshToken: t.RefreshToken}})
	if refreshGrantRejected(err) {
		return providerTokens{}, fmt.Errorf("%w: %w", errRefreshRejected, err)
	}
	if err != nil {
		return providerTokens{}, err
	}
	out := newProviderTokens(res.Token, res.IDToken)
	if out == nil {
		return providerTokens{}, errors.New("authent: the provider returned no access token")
	}
	return *out, nil
}

// codeRejected reports whether err is a token endpoint error with the
// error code that means the code of the callback is invalid, expired or
// used: a rejected sign-in rather than a broken configuration.
func codeRejected(err error, code string) bool {
	re, ok := errors.AsType[*oauth2.RetrieveError](err)
	return ok && re.ErrorCode == code
}

// misconfigured reports whether err is a token endpoint error other than
// invalid_grant, the one error a callback's code can cause.
func misconfigured(err error) bool {
	re, ok := errors.AsType[*oauth2.RetrieveError](err)
	return ok && re.ErrorCode != "" && re.ErrorCode != "invalid_grant"
}

// githubConnector signs users in with GitHub, which has OAuth 2.0 but no
// ID token: the account is read from the API with the access token.
type githubConnector struct {
	oauth  oauth2.Config
	api    string
	client *http.Client
}

func (g *githubConnector) start(context.Context) (string, flowSecrets, error) {
	state, err := randomToken()
	if err != nil {
		return "", flowSecrets{}, err
	}
	f := flowSecrets{State: state, Verifier: oauth2.GenerateVerifier()}
	return g.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(f.Verifier)), f, nil
}

func (g *githubConnector) finish(ctx context.Context, f flowSecrets, state, code string) (externalAccount, error) {
	if f.State == "" || subtle.ConstantTimeCompare([]byte(state), []byte(f.State)) != 1 {
		return externalAccount{}, errStateMismatch
	}
	if code == "" {
		return externalAccount{}, fmt.Errorf("%w: empty code", errProviderRejected)
	}
	tok, err := g.oauth.Exchange(context.WithValue(ctx, oauth2.HTTPClient, g.client), code, oauth2.VerifierOption(f.Verifier))
	if err != nil {
		// GitHub reports a bad code with status 200 and an error code.
		// Other codes, such as incorrect_client_credentials, mean that
		// the configuration is wrong.
		if codeRejected(err, "bad_verification_code") {
			return externalAccount{}, fmt.Errorf("%w: %w", errProviderRejected, err)
		}
		return externalAccount{}, fmt.Errorf("authent: GitHub token exchange: %w", err)
	}
	var user struct {
		ID int64 `json:"id"`
	}
	if err := g.get(ctx, tok, "/user", &user); err != nil {
		return externalAccount{}, err
	}
	if user.ID <= 0 {
		return externalAccount{}, errors.New("authent: GitHub user has no ID")
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := g.get(ctx, tok, "/user/emails", &emails); err != nil {
		return externalAccount{}, err
	}
	acct := externalAccount{Issuer: GitHubIssuer, Subject: strconv.FormatInt(user.ID, 10), tokens: newProviderTokens(tok, nil)}
	for _, e := range emails {
		if e.Primary {
			acct.Email, acct.EmailVerified = e.Email, e.Verified
			break
		}
	}
	return acct, nil
}

func (g *githubConnector) refresh(ctx context.Context, t providerTokens) (providerTokens, error) {
	if t.RefreshToken == "" {
		return providerTokens{}, errNoRefresh
	}
	tok, err := g.oauth.TokenSource(context.WithValue(ctx, oauth2.HTTPClient, g.client), &oauth2.Token{RefreshToken: t.RefreshToken}).Token()
	if err != nil {
		if refreshGrantRejected(err) {
			return providerTokens{}, fmt.Errorf("%w: %w", errRefreshRejected, err)
		}
		return providerTokens{}, fmt.Errorf("authent: GitHub token refresh: %w", err)
	}
	out := newProviderTokens(tok, nil)
	if out == nil {
		return providerTokens{}, errors.New("authent: GitHub returned no access token")
	}
	return *out, nil
}

// get reads a GitHub API resource into v.
func (g *githubConnector) get(ctx context.Context, tok *oauth2.Token, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.api+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	client := *g.client
	// The token goes to the API only, never to where it redirects.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("authent: GitHub %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("authent: GitHub %s: status %s", path, resp.Status)
	}
	const maxBody = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("authent: GitHub %s: %w", path, err)
	}
	if len(body) > maxBody {
		return fmt.Errorf("authent: GitHub %s: response too large", path)
	}
	if mt, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";"); strings.TrimSpace(mt) != "application/json" {
		return fmt.Errorf("authent: GitHub %s: content type %q", path, mt)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("authent: GitHub %s: %w", path, err)
	}
	return nil
}
