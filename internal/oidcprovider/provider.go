// Package oidcprovider provides the authorization-code protocol core for an
// OpenID Connect provider. Applications supply user authentication and HTTP UI.
package oidcprovider

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/tohshi/authent/internal/jwt"
)

var (
	ErrInvalidRequest = errors.New("oidcprovider: invalid authorization request")
	ErrInvalidClient  = errors.New("oidcprovider: invalid client")
	ErrInvalidGrant   = errors.New("oidcprovider: invalid grant")
)

type Client struct {
	ID, Secret, RedirectURI, Audience string
}

type AuthorizationRequest struct {
	ClientID, RedirectURI, State, Nonce, CodeChallenge string
	validationHash                                     [32]byte
}

type Code struct {
	Request  AuthorizationRequest
	Subject  string
	AuthTime time.Time
	Expires  time.Time
}

type AccessToken struct {
	Subject, Issuer, Audience, ClientID string
	Expires                             time.Time
}

// Store must atomically consume codes. Keys are SHA-256 hashes of raw bearer
// values; implementations must never store the raw code or access token.
type Store interface {
	SaveCode(context.Context, [32]byte, Code) error
	ConsumeCode(context.Context, [32]byte) (Code, error)
	SaveAccessToken(context.Context, [32]byte, AccessToken) error
	LookupAccessToken(context.Context, [32]byte) (AccessToken, error)
}

type Config struct {
	Issuer  string
	Clients []Client
	Signer  *jwt.Signer
	Store   Store
	Now     func() time.Time
}

type Provider struct {
	issuer  string
	clients map[string]Client
	signer  *jwt.Signer
	store   Store
	now     func() time.Time
}

func New(cfg Config) (*Provider, error) {
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(cfg.Issuer, "/") {
		return nil, errors.New("oidcprovider: issuer must be an absolute HTTPS URL without trailing slash")
	}
	if cfg.Signer == nil || cfg.Store == nil || cfg.Signer.VerificationKey().Algorithm.IsSymmetric() {
		return nil, errors.New("oidcprovider: asymmetric signer and store required")
	}
	p := &Provider{issuer: cfg.Issuer, signer: cfg.Signer, store: cfg.Store, now: cfg.Now, clients: make(map[string]Client)}
	if p.now == nil {
		p.now = time.Now
	}
	for _, c := range cfg.Clients {
		r, err := url.Parse(c.RedirectURI)
		if err != nil || r.Host == "" || (r.Scheme != "https" && !(r.Scheme == "http" && (r.Hostname() == "localhost" || r.Hostname() == "127.0.0.1"))) || r.Fragment != "" || c.ID == "" || c.Secret == "" || c.Audience == "" {
			return nil, fmt.Errorf("oidcprovider: invalid client %q", c.ID)
		}
		if _, exists := p.clients[c.ID]; exists {
			return nil, fmt.Errorf("oidcprovider: duplicate client %q", c.ID)
		}
		p.clients[c.ID] = c
	}
	if len(p.clients) == 0 {
		return nil, errors.New("oidcprovider: no clients")
	}
	return p, nil
}

// ValidateAuthorizationRequest requires an exact registered redirect URI,
// OpenID code flow, S256 PKCE and one value for each security parameter.
func (p *Provider) ValidateAuthorizationRequest(v url.Values) (AuthorizationRequest, error) {
	for _, key := range []string{"response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method"} {
		if len(v[key]) != 1 || v.Get(key) == "" {
			return AuthorizationRequest{}, ErrInvalidRequest
		}
	}
	c, ok := p.clients[v.Get("client_id")]
	if !ok || c.RedirectURI != v.Get("redirect_uri") || v.Get("response_type") != "code" || v.Get("code_challenge_method") != "S256" || !slices.Contains(strings.Fields(v.Get("scope")), "openid") {
		return AuthorizationRequest{}, ErrInvalidRequest
	}
	challenge := v.Get("code_challenge")
	b, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil || len(b) != sha256.Size || base64.RawURLEncoding.EncodeToString(b) != challenge || len(v.Get("state")) > 512 || len(v.Get("nonce")) > 512 {
		return AuthorizationRequest{}, ErrInvalidRequest
	}
	req := AuthorizationRequest{ClientID: c.ID, RedirectURI: c.RedirectURI, State: v.Get("state"), Nonce: v.Get("nonce"), CodeChallenge: challenge}
	req.validationHash = req.hash()
	return req, nil
}

func (p *Provider) Authorize(ctx context.Context, req AuthorizationRequest, subject string, authTime time.Time) (string, error) {
	c, ok := p.clients[req.ClientID]
	if !ok || req.validationHash == ([32]byte{}) || req.validationHash != req.hash() || req.RedirectURI != c.RedirectURI || req.State == "" || req.Nonce == "" || req.CodeChallenge == "" || subject == "" {
		return "", ErrInvalidRequest
	}
	raw, hash, err := randomValue()
	if err != nil {
		return "", err
	}
	if err := p.store.SaveCode(ctx, hash, Code{Request: req, Subject: subject, AuthTime: authTime, Expires: p.now().Add(5 * time.Minute)}); err != nil {
		return "", err
	}
	u, _ := url.Parse(req.RedirectURI)
	q := u.Query()
	q.Set("code", raw)
	q.Set("state", req.State)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (req AuthorizationRequest) hash() [32]byte {
	return sha256.Sum256([]byte(url.Values{
		"client_id": {req.ClientID}, "redirect_uri": {req.RedirectURI}, "state": {req.State},
		"nonce": {req.Nonce}, "code_challenge": {req.CodeChallenge},
	}.Encode()))
}

type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	IDToken     string `json:"id_token"`
}

func (p *Provider) Exchange(ctx context.Context, clientID, secret, code, redirectURI, verifier string) (TokenResponse, error) {
	c, ok := p.clients[clientID]
	if !ok || subtle.ConstantTimeCompare([]byte(c.Secret), []byte(secret)) != 1 {
		return TokenResponse{}, ErrInvalidClient
	}
	if code == "" {
		return TokenResponse{}, ErrInvalidGrant
	}
	record, err := p.store.ConsumeCode(ctx, sha256.Sum256([]byte(code)))
	if err != nil {
		return TokenResponse{}, err
	}
	if record.Request.ClientID != clientID || record.Request.RedirectURI != redirectURI || !p.now().Before(record.Expires) || !VerifyPKCE(verifier, record.Request.CodeChallenge) {
		return TokenResponse{}, ErrInvalidGrant
	}
	now := p.now()
	id, err := p.signer.Sign(jwt.Claims{Issuer: p.issuer, Subject: record.Subject, Audience: jwt.Audience{clientID}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)), Extra: map[string]any{"nonce": record.Request.Nonce, "auth_time": record.AuthTime.Unix()}})
	if err != nil {
		return TokenResponse{}, err
	}
	raw, hash, err := randomValue()
	if err != nil {
		return TokenResponse{}, err
	}
	if err := p.store.SaveAccessToken(ctx, hash, AccessToken{Subject: record.Subject, Issuer: p.issuer, Audience: c.Audience, ClientID: clientID, Expires: now.Add(5 * time.Minute)}); err != nil {
		return TokenResponse{}, err
	}
	return TokenResponse{AccessToken: raw, TokenType: "Bearer", ExpiresIn: 300, IDToken: id}, nil
}

func (p *Provider) Introspect(ctx context.Context, clientID, secret, raw string) (AccessToken, bool, error) {
	c, ok := p.clients[clientID]
	if !ok || subtle.ConstantTimeCompare([]byte(c.Secret), []byte(secret)) != 1 {
		return AccessToken{}, false, ErrInvalidClient
	}
	if raw == "" {
		return AccessToken{}, false, nil
	}
	a, err := p.store.LookupAccessToken(ctx, sha256.Sum256([]byte(raw)))
	if errors.Is(err, ErrInvalidGrant) {
		return AccessToken{}, false, nil
	}
	if err != nil {
		return AccessToken{}, false, err
	}
	if !p.now().Before(a.Expires) || a.Audience != clientID {
		return AccessToken{}, false, nil
	}
	return a, true, nil
}

func (p *Provider) Issuer() string { return p.issuer }
func (p *Provider) JWKS() jwt.JWKSet {
	return jwt.JWKSet{Keys: []jwt.JWK{p.signer.VerificationKey()}}
}

func randomValue() (string, [32]byte, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", [32]byte{}, err
	}
	raw := base64.RawURLEncoding.EncodeToString(b[:])
	return raw, sha256.Sum256([]byte(raw)), nil
}

// VerifyPKCE verifies an S256 PKCE verifier against its challenge.
func VerifyPKCE(verifier, challenge string) bool {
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
