package authent

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/core"
)

// CodeProviderTokenNotFound is a request for the provider token of a
// user who has no account at the provider linked, or whose provider did
// not issue a token since the provider stores tokens, or whose token
// expired and cannot be refreshed.
const CodeProviderTokenNotFound Code = "provider_token_not_found"

// providerTokenLeeway is how long before it expires a token is
// refreshed.
const providerTokenLeeway = time.Minute

// ProviderToken is an access token of a user at a social login provider.
type ProviderToken struct {
	// Provider is the ID of the provider.
	Provider    string
	AccessToken string
	// TokenType is the type of the token, such as "Bearer".
	TokenType string
	// ExpiresAt is when the token expires, or zero if the provider did
	// not say.
	ExpiresAt time.Time
}

// storedProviderToken is the record of the tokens of a linked account.
type storedProviderToken struct {
	Provider string `json:"provider"`
	// Sealed is the providerTokens, sealed with the tenant, the user and
	// the linked account.
	Sealed []byte `json:"sealed"`
}

// sealedTokens are the tokens of an account at a provider for a user,
// sealed and ready to store, as a sign-in that waits for a second factor
// carries them.
type sealedTokens struct {
	Provider      string `json:"provider"`
	Issuer        string `json:"iss"`
	Subject       string `json:"sub"`
	Sealed        []byte `json:"sealed"`
	ProviderBound bool   `json:"provider_bound,omitempty"`
}

func providerTokenAAD(tenant, user, provider, issuer, subject string) []byte {
	if provider == "" {
		return secretAAD("provider_token", tenant, user, issuer, subject)
	}
	return secretAAD("provider_token", tenant, user, provider, issuer, subject)
}

// sealProviderTokens seals the tokens of acct for user, if provider p
// stores them and issued some; otherwise it returns nil.
func (t *Tenant) sealProviderTokens(user string, p Provider, acct externalAccount) (*sealedTokens, error) {
	if !p.StoreTokens || acct.tokens == nil {
		return nil, nil
	}
	if t.a.secrets == nil {
		return nil, errors.New("authent: storing provider tokens needs Config.Secrets")
	}
	tokens := *acct.tokens
	tokens.settle(t.a.now())
	raw, err := json.Marshal(tokens)
	if err != nil {
		return nil, err
	}
	sealed, err := t.a.secrets.Seal(raw, providerTokenAAD(t.id, user, p.ID, acct.Issuer, acct.Subject))
	if err != nil {
		return nil, fmt.Errorf("authent: sealing provider tokens: %w", err)
	}
	return &sealedTokens{Provider: p.ID, Issuer: acct.Issuer, Subject: acct.Subject, Sealed: sealed, ProviderBound: true}, nil
}

// saveProviderTokens stores sealed tokens of user, replacing those of
// an earlier sign-in.
func (t *Tenant) saveProviderTokens(ctx context.Context, user string, s *sealedTokens) error {
	if s == nil {
		return nil
	}
	link := core.Link{Issuer: s.Issuer, Subject: s.Subject}
	key := core.ProviderTokenKey(user, s.Provider, s.Issuer, s.Subject)
	st := storedProviderToken{Provider: s.Provider, Sealed: s.Sealed}
	if !s.ProviderBound {
		var err error
		st.Sealed, err = t.bindLegacyTokens(user, s.Provider, link, st.Sealed)
		if err != nil {
			return err
		}
	}
	for range 3 {
		row, err := t.a.core.OAuth(ctx, t.id, core.ProviderTokenKind, key)
		if errors.Is(err, core.ErrNotFound) {
			row = core.OAuthRecord{Kind: core.ProviderTokenKind, Key: key, Subject: user}
		} else if err != nil {
			return err
		}
		legacy, _, err := t.legacyProviderToken(ctx, user, s.Provider, link)
		if err != nil {
			return err
		}
		change := core.ProviderTokenChange{Link: &link, Expected: row.Data, Legacy: legacy}
		err = oauthWrite(core.WithProviderTokenChange(ctx, change), t, row, st)
		if !errors.Is(err, core.ErrOAuthChanged) {
			if err != nil {
				return fmt.Errorf("authent: storing provider tokens: %w", err)
			}
			return nil
		}
	}
	return reject(ErrConflict, CodeOAuthChanged)
}

func (t *Tenant) legacyProviderToken(ctx context.Context, user, provider string, l core.Link) (*core.OAuthRecord, storedProviderToken, error) {
	var st storedProviderToken
	key := core.ProviderTokenLinkKey(user, l.Issuer, l.Subject)
	row, err := t.a.core.OAuth(ctx, t.id, core.ProviderTokenKind, key)
	if errors.Is(err, core.ErrNotFound) {
		return nil, st, nil
	}
	if err != nil {
		return nil, st, err
	}
	if err := json.Unmarshal(row.Data, &st); err != nil {
		return nil, st, fmt.Errorf("authent: reading legacy provider tokens: %w", err)
	}
	if row.Subject != user || st.Provider != provider {
		return nil, st, nil
	}
	return &row, st, nil
}

func (t *Tenant) bindLegacyTokens(user, provider string, l core.Link, sealed []byte) ([]byte, error) {
	raw, err := t.a.secrets.Open(sealed, providerTokenAAD(t.id, user, "", l.Issuer, l.Subject))
	if err != nil {
		return nil, fmt.Errorf("authent: opening legacy provider tokens: %w", err)
	}
	return t.a.secrets.Seal(raw, providerTokenAAD(t.id, user, provider, l.Issuer, l.Subject))
}

// ProviderToken returns the access token of user id at the social login
// provider with the given ID, which must have StoreTokens, from the
// latest sign-in or link with the account linked to the user. A token
// that expires within a minute is refreshed first, if the provider
// issued a refresh token. Use the token to call the provider's API for
// the user; do not show it to others.
//
// A user without the account linked, or without a stored token, or
// whose token expired and cannot be refreshed, fails with
// CodeProviderTokenNotFound; the user signs in with the provider again.
func (u *Users) ProviderToken(ctx context.Context, id, provider string) (*ProviderToken, error) {
	o := u.t.observe(OpProviderToken)
	tok, err := u.t.providerToken(ctx, id, provider, false)
	return tok, o.done(ctx, id, err)
}

// RefreshProviderToken refreshes the access token of user id at the
// provider now, as when the provider rejected it before it expired, and
// returns the new one. It fails as ProviderToken does.
func (u *Users) RefreshProviderToken(ctx context.Context, id, provider string) (*ProviderToken, error) {
	o := u.t.observe(OpProviderToken)
	tok, err := u.t.providerToken(ctx, id, provider, true)
	return tok, o.done(ctx, id, err)
}

func (t *Tenant) providerToken(ctx context.Context, user, provider string, force bool) (*ProviderToken, error) {
	if err := t.usable(); err != nil {
		return nil, err
	}
	notFound := reject(ErrNotFound, CodeProviderTokenNotFound)
	p, ok := t.provider(provider)
	if !ok {
		return nil, reject(ErrNotFound, CodeProviderNotFound)
	}
	if !p.StoreTokens {
		return nil, notFound
	}
	switch id, err := t.a.core.Identity(ctx, t.id, user); {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		return nil, fmt.Errorf("authent: loading user: %w", err)
	case id.Disabled:
		return nil, notFound
	}
	for range 3 {
		tok, err := t.linkedProviderToken(ctx, p, user, force)
		if !errors.Is(err, core.ErrOAuthChanged) {
			return tok, err
		}
		// Another operation wrote a newer snapshot. Read it before
		// attempting to refresh again.
		force = false
	}
	return nil, reject(ErrConflict, CodeOAuthChanged)
}

func (t *Tenant) linkedProviderToken(ctx context.Context, p Provider, user string, force bool) (*ProviderToken, error) {
	links, err := t.a.core.Links(ctx, t.id, user)
	if err != nil {
		return nil, fmt.Errorf("authent: listing links: %w", err)
	}
	// The newest link of the provider's issuer, so that the token is
	// one of an account still linked.
	issuer := p.issuer()
	for _, l := range slices.Backward(links) {
		if l.Issuer != issuer {
			continue
		}
		key := core.ProviderTokenKey(user, p.ID, l.Issuer, l.Subject)
		row, err := t.a.core.OAuth(ctx, t.id, core.ProviderTokenKind, key)
		if errors.Is(err, core.ErrNotFound) {
			legacy, st, legacyErr := t.legacyProviderToken(ctx, user, p.ID, l)
			if legacyErr != nil {
				return nil, legacyErr
			}
			if legacy == nil {
				continue
			}
			st.Sealed, err = t.bindLegacyTokens(user, p.ID, l, st.Sealed)
			if err != nil {
				return nil, err
			}
			migrated := core.OAuthRecord{Kind: core.ProviderTokenKind, Key: key, Subject: user}
			change := core.ProviderTokenChange{Link: &l, Legacy: legacy}
			if err := oauthWrite(core.WithProviderTokenChange(ctx, change), t, migrated, st); err != nil {
				if errors.Is(err, core.ErrNotFound) {
					break
				}
				return nil, err
			}
			row, err = t.a.core.OAuth(ctx, t.id, core.ProviderTokenKind, key)
		}
		if errors.Is(err, core.ErrNotFound) {
			return nil, core.ErrOAuthChanged
		}
		if err != nil {
			return nil, err
		}
		return t.useProviderToken(ctx, p, user, l, row, force)
	}
	return nil, reject(ErrNotFound, CodeProviderTokenNotFound)
}

func (t *Tenant) useProviderToken(ctx context.Context, p Provider, user string, l core.Link, row core.OAuthRecord, force bool) (*ProviderToken, error) {
	var st storedProviderToken
	if err := json.Unmarshal(row.Data, &st); err != nil {
		return nil, fmt.Errorf("authent: reading provider tokens: %w", err)
	}
	if st.Provider != p.ID || row.Subject != user {
		return nil, reject(ErrNotFound, CodeProviderTokenNotFound)
	}
	aad := providerTokenAAD(t.id, user, p.ID, l.Issuer, l.Subject)
	raw, err := t.a.secrets.Open(st.Sealed, aad)
	if err != nil {
		return nil, fmt.Errorf("authent: opening provider tokens: %w", err)
	}
	var tokens providerTokens
	if err := json.Unmarshal(raw, &tokens); err != nil {
		return nil, fmt.Errorf("authent: reading provider tokens: %w", err)
	}
	now := t.a.now()
	fresh := tokens.Expiry.IsZero() || tokens.Expiry.After(now.Add(providerTokenLeeway))
	if fresh && !force {
		return describeProviderToken(p.ID, tokens), nil
	}
	conn, err := t.a.connector(ctx, t.id, p)
	if err != nil {
		return nil, err
	}
	next, err := conn.refresh(ctx, tokens)
	if errors.Is(err, errRefreshRejected) || errors.Is(err, errNoRefresh) {
		if errors.Is(err, errRefreshRejected) {
			// A later refresh or re-link must keep its own record.
			change := core.ProviderTokenChange{Expected: row.Data}
			row.Data = nil
			if err := t.a.core.WriteOAuth(core.WithProviderTokenChange(ctx, change), t.id, row); err != nil {
				return nil, err
			}
		}
		if fresh {
			return describeProviderToken(p.ID, tokens), nil
		}
		return nil, &Error{Code: CodeProviderTokenNotFound, Kind: ErrNotFound, Err: err}
	}
	if err != nil {
		return nil, fmt.Errorf("authent: refreshing the token of provider %q: %w", p.ID, err)
	}
	next.settle(now)
	if next.RefreshToken == "" {
		next.RefreshToken = tokens.RefreshToken
	}
	if next.IDToken == nil {
		next.IDToken = tokens.IDToken
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	sealed, err := t.a.secrets.Seal(encoded, aad)
	if err != nil {
		return nil, fmt.Errorf("authent: sealing provider tokens: %w", err)
	}
	change := core.ProviderTokenChange{Link: &l, Expected: row.Data}
	if err := oauthWrite(core.WithProviderTokenChange(ctx, change), t, row, storedProviderToken{Provider: p.ID, Sealed: sealed}); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			return nil, reject(ErrNotFound, CodeProviderTokenNotFound)
		}
		return nil, err
	}
	return describeProviderToken(p.ID, next), nil
}

func describeProviderToken(provider string, t providerTokens) *ProviderToken {
	typ := t.TokenType
	if typ == "" {
		typ = "Bearer"
	}
	return &ProviderToken{Provider: provider, AccessToken: t.AccessToken, TokenType: typ, ExpiresAt: t.Expiry}
}
