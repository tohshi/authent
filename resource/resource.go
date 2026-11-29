// Package resource verifies OAuth access tokens and advertises protected
// resource metadata (RFC 9728) for APIs such as MCP servers.
package resource

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/dpop"
	"github.com/tohshi/authent/internal/jwt"
	"github.com/tohshi/authent/internal/oauthuri"
	"github.com/tohshi/authent/store"
)

var (
	// ErrInvalidToken means the credential is missing or invalid.
	ErrInvalidToken = errors.New("resource: invalid access token")
	// ErrInsufficientScope means the token lacks a required scope.
	ErrInsufficientScope = errors.New("resource: insufficient scope")
)

// Config selects one trusted authorization server and its verification mode.
type Config struct {
	// Resource is the canonical resource URI and required JWT audience.
	Resource string
	// Issuer is the exact identifier of the trusted authorization server.
	Issuer string
	// JWKSURL and Introspection are mutually exclusive. JWKSURL verifies
	// RFC 9068 access tokens without contacting the issuer for every request.
	JWKSURL       string
	Introspection *Introspection
	// Algorithms overrides the asymmetric JWT algorithms. The default is
	// RS256 and ES256. Used only with JWKSURL.
	Algorithms []string
	// ScopesSupported is published in the RFC 9728 metadata. Required
	// scopes are set for each request or route.
	ScopesSupported []string
	// HTTPClient may pin certificates or configure the transport to the
	// configured issuer. Redirects are refused.
	HTTPClient *http.Client
	// DPoP enables proof verification for sender-constrained tokens.
	DPoP *DPoPConfig
}

// Introspection supplies credentials for an RFC 7662 endpoint.
type Introspection struct {
	Endpoint, ClientID, ClientSecret string
}

// DPoPConfig selects the shared store used to reject previously seen
// proofs. Use the same namespace on all instances of a deployment.
type DPoPConfig struct {
	Store     store.PendingStore
	Namespace string
}

// AccessToken holds validated claims. It carries no raw token or proof.
type AccessToken struct {
	Subject, Issuer, ClientID string
	Audiences, Scopes         []string
	ExpiresAt                 time.Time
}

// Request holds the relevant request data. URL is the externally visible
// absolute request URI, needed when checking a DPoP proof.
type Request struct {
	Authorization, Method, URL string
	DPoP                       []string
}

// Verifier validates access tokens for a single protected resource.
type Verifier struct {
	resource, issuer, origin, metadataURL string
	scopes                                []string
	tokens                                dpop.TokenVerifier
	proofs                                *dpop.Verifier
}

// New configures a verifier. For local JWT verification the issuer's
// tokens must carry `typ: at+jwt`; introspection can accept opaque tokens.
func New(c Config) (*Verifier, error) {
	res, ok := oauthuri.Resource(c.Resource)
	if !ok {
		return nil, errors.New("resource: invalid resource URI")
	}
	issuer, ok := oauthuri.HTTPS(c.Issuer)
	if !ok || issuer.ForceQuery || issuer.RawQuery != "" {
		return nil, errors.New("resource: invalid issuer")
	}
	if (c.JWKSURL == "") == (c.Introspection == nil) {
		return nil, errors.New("resource: configure JWKSURL or Introspection")
	}
	for _, scope := range c.ScopesSupported {
		if !validScope(scope) {
			return nil, errors.New("resource: invalid advertised scope")
		}
	}
	u, _ := oauthuri.HTTPS(res)
	v := &Verifier{
		resource: res, issuer: c.Issuer, origin: u.Scheme + "://" + u.Host,
		scopes: slices.Clone(c.ScopesSupported), metadataURL: oauthuri.WellKnown(u, "oauth-protected-resource"),
	}
	if c.DPoP != nil {
		if c.DPoP.Store == nil || len(c.DPoP.Namespace) > 64 {
			return nil, errors.New("resource: invalid DPoP replay store configuration")
		}
		ns := c.DPoP.Namespace
		if ns == "" {
			digest := sha256.Sum256([]byte(res + "\x00" + c.Issuer))
			ns = hex.EncodeToString(digest[:])
		}
		proofs, err := dpop.NewVerifier(
			dpop.WithAlgorithms(jwt.ES256, jwt.RS256, jwt.PS256, jwt.EdDSA),
			dpop.WithReplayCache(replayStore{c.DPoP.Store, ns}),
		)
		if err != nil {
			return nil, err
		}
		v.proofs = proofs
	}
	client := &http.Client{Timeout: 10 * time.Second}
	if c.HTTPClient != nil {
		*client = *c.HTTPClient
		if client.Timeout <= 0 || client.Timeout > 10*time.Second {
			client.Timeout = 10 * time.Second
		}
	}
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	tokens, err := tokenVerifier(c, res, client, v.proofs != nil)
	if err != nil {
		return nil, err
	}
	v.tokens = tokens
	return v, nil
}

func tokenVerifier(c Config, audience string, client *http.Client, dpopEnabled bool) (dpop.TokenVerifier, error) {
	if in := c.Introspection; in != nil {
		if u, ok := oauthuri.HTTPS(in.Endpoint); !ok || u.Scheme != "https" {
			return nil, errors.New("resource: invalid introspection endpoint")
		}
		return dpop.NewIntrospector(dpop.IntrospectionConfig{
			Endpoint: in.Endpoint, ClientID: in.ClientID, ClientSecret: in.ClientSecret,
			Issuer: c.Issuer, Audiences: []string{audience},
			ConfirmationClaim: dpopEnabled, HTTPClient: client,
		})
	}
	if u, ok := oauthuri.HTTPS(c.JWKSURL); !ok || u.Scheme != "https" {
		return nil, errors.New("resource: invalid JWKS URL")
	}
	algs := []jwt.Algorithm{jwt.RS256, jwt.ES256}
	if len(c.Algorithms) != 0 {
		algs = make([]jwt.Algorithm, 0, len(c.Algorithms))
		for _, name := range c.Algorithms {
			a := jwt.Algorithm(name)
			if a.IsSymmetric() {
				return nil, errors.New("resource: only asymmetric signing algorithms are allowed")
			}
			algs = append(algs, a)
		}
	}
	keys, err := jwt.NewRemoteKeySet(c.JWKSURL, jwt.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	options := []jwt.VerifierOption{
		jwt.WithIssuer(c.Issuer), jwt.WithAudience(audience), jwt.WithAlgorithms(algs...),
		jwt.WithExpectedType("at+jwt"),
	}
	if dpopEnabled {
		options = append(options, jwt.WithConfirmationClaim())
	}
	v, err := jwt.NewVerifier(keys, options...)
	if err != nil {
		return nil, err
	}
	return jwtAccessToken{v}, nil
}

type jwtAccessToken struct{ *jwt.Verifier }

func (v jwtAccessToken) Verify(ctx context.Context, raw string) (*jwt.Claims, error) {
	c, err := v.Verifier.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	clientID, _ := c.Extra["client_id"].(string)
	if clientID == "" || c.ID == "" || c.IssuedAt.IsZero() {
		return nil, ErrInvalidToken
	}
	return c, nil
}

type replayStore struct {
	store     store.PendingStore
	namespace string
}

func (r replayStore) Add(ctx context.Context, id string, ttl time.Duration) (bool, error) {
	key := sha256.Sum256([]byte("resource-dpop\x00" + id))
	err := r.store.PutPending(ctx, r.namespace, hex.EncodeToString(key[:]), store.Pending{
		Kind: "dpop", ExpiresAt: time.Now().Add(max(ttl, time.Second)),
	})
	if errors.Is(err, store.ErrConflict) {
		return false, nil
	}
	return err == nil, err
}

func validScope(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r >= 127 || r == '"' || r == '\\' })
}

// Verify validates the token, any DPoP proof and all required scopes.
func (v *Verifier) Verify(ctx context.Context, r Request, required ...string) (*AccessToken, error) {
	scheme, raw, ok := strings.Cut(r.Authorization, " ")
	raw = strings.TrimLeft(raw, " ")
	if !ok || len(raw) > jwt.DefaultMaxTokenSize || !token68(raw) ||
		!strings.EqualFold(scheme, "Bearer") && !strings.EqualFold(scheme, "DPoP") {
		return nil, ErrInvalidToken
	}
	c, err := v.tokens.Verify(ctx, raw)
	if errors.Is(err, authn.ErrUnauthenticated) || errors.Is(err, ErrInvalidToken) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, err
	}
	if c.Subject == "" || !slices.Contains(c.Audience, v.resource) {
		return nil, ErrInvalidToken
	}
	confirmation, bound := c.Extra["cnf"]
	switch {
	case strings.EqualFold(scheme, "DPoP"):
		cnf, _ := confirmation.(map[string]any)
		jkt, _ := cnf["jkt"].(string)
		if v.proofs == nil || jkt == "" || len(cnf) != 1 {
			return nil, ErrInvalidToken
		}
		_, err := v.proofs.Verify(ctx, dpop.Request{Method: r.Method, URL: r.URL, Proofs: r.DPoP, JKT: jkt, AccessToken: raw})
		if errors.Is(err, authn.ErrUnauthenticated) {
			return nil, ErrInvalidToken
		}
		if err != nil {
			return nil, err
		}
	case bound || len(r.DPoP) != 0:
		return nil, ErrInvalidToken
	}
	scope, isString := c.Extra["scope"].(string)
	if _, present := c.Extra["scope"]; present && !isString {
		return nil, ErrInvalidToken
	}
	var scopes []string
	if scope != "" {
		scopes = strings.Split(scope, " ")
	}
	for _, s := range scopes {
		if !validScope(s) {
			return nil, ErrInvalidToken
		}
	}
	for _, want := range required {
		if !validScope(want) {
			return nil, errors.New("resource: invalid required scope")
		}
		if !slices.Contains(scopes, want) {
			return nil, ErrInsufficientScope
		}
	}
	clientID, _ := c.Extra["client_id"].(string)
	return &AccessToken{
		Subject: c.Subject, Issuer: v.issuer, ClientID: clientID,
		Audiences: slices.Clone(c.Audience), Scopes: scopes, ExpiresAt: c.ExpiresAt.Time,
	}, nil
}

func token68(raw string) bool {
	s := strings.TrimRight(raw, "=")
	return s != "" && !strings.ContainsFunc(s, func(c rune) bool {
		return !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~+/", c))
	})
}
