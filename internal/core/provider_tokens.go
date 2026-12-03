package core

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

const ProviderTokenKind = "provider_token"

// ProviderTokenLinkKey identifies the link and is the key of legacy tokens.
func ProviderTokenLinkKey(user, issuer, subject string) string {
	digest := sha256.Sum256([]byte("provider-token\x00" + user + "\x00" + issuer + "\x00" + subject))
	return hex.EncodeToString(digest[:])
}

// ProviderTokenKey also identifies the provider that obtained the tokens.
func ProviderTokenKey(user, provider, issuer, subject string) string {
	digest := sha256.Sum256([]byte(provider))
	return ProviderTokenLinkKey(user, issuer, subject) + "." + base64.RawURLEncoding.EncodeToString(digest[:])
}

// ProviderTokenChange restricts an OAuth record mutation to its snapshot
// and, for writes, a link that still belongs to the user.
type ProviderTokenChange struct {
	Link     *Link
	Expected []byte
	Legacy   *OAuthRecord
}

type providerTokenChangeKey struct{}

func WithProviderTokenChange(ctx context.Context, change ProviderTokenChange) context.Context {
	return context.WithValue(ctx, providerTokenChangeKey{}, change)
}

func ProviderTokenChangeFrom(ctx context.Context) ProviderTokenChange {
	change, _ := ctx.Value(providerTokenChangeKey{}).(ProviderTokenChange)
	return change
}
