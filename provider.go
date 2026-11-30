package authent

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// ProviderKind is the protocol of a social login provider.
type ProviderKind string

const (
	// ProviderOIDC is an OpenID Provider, such as Google or the identity
	// provider of a customer. authent finds its endpoints and keys by
	// OpenID Connect Discovery from its issuer.
	ProviderOIDC ProviderKind = "oidc"
	// ProviderGitHub is GitHub (github.com), which signs users in with
	// OAuth 2.0 but not OpenID Connect. authent reads the user's ID and
	// primary email from the GitHub API.
	ProviderGitHub ProviderKind = "github"
)

// GitHubIssuer identifies GitHub in the links of users, where an OpenID
// Provider is identified by its issuer.
const GitHubIssuer = "https://github.com"

// GoogleIssuer is the issuer of Google's OpenID Provider.
const GoogleIssuer = "https://accounts.google.com"

// Provider is a social login provider of a tenant. Users sign in with an
// account at the provider, which authent links to a user of the tenant.
//
// An account is identified by the issuer of the provider and the subject
// the provider gives it, never by its email address, so an account stays
// linked when its address changes. Changing the Issuer of a provider
// leaves its accounts linked to an issuer that no longer signs anyone in.
type Provider struct {
	// ID names the provider within the tenant, as in Tenant.StartSocial
	// and the paths of authhttp: 1 to 32 lowercase ASCII letters, digits,
	// hyphens and underscores.
	ID string
	// Kind is the protocol of the provider.
	Kind ProviderKind
	// Issuer is the issuer URL of a ProviderOIDC, an https URL. It is
	// empty for ProviderGitHub.
	Issuer string
	// ClientID is the ID of the client registered at the provider.
	ClientID string
	// ClientSecret authenticates the client to the provider. It may be
	// empty for a ProviderOIDC registered as a public client, which
	// relies on PKCE alone. authent stores it encrypted with
	// Config.Secrets.
	ClientSecret string
	// RedirectURL is the callback URL registered at the provider, where
	// the provider sends the user back with a code: https, or http on a
	// loopback host. With authhttp, it is the URL of
	// /social/{ID}/callback.
	RedirectURL string
	// Scopes are requested in addition to "openid" and "email" for a
	// ProviderOIDC, and "user:email" for ProviderGitHub.
	Scopes []string
	// TrustEmail means that the provider asserts an email address only
	// after verifying that the account controls it, so that its
	// assertion counts as a verification by authent.
	//
	// With TrustEmail, a sign-in with an account that the provider says
	// has a verified address links the account to the user with that
	// address, if the user's address is verified too, and a new user
	// gets a verified address. Without it, a sign-in for the address of
	// an existing user fails with CodeAccountExists; the user signs in
	// and links the account with StartSocial and a session. Set it only
	// for providers that verify every address they assert, for every
	// domain: a provider that asserts an address it does not control can
	// take over the account of its owner.
	TrustEmail bool
	// StoreTokens keeps the access and refresh tokens that the provider
	// issues when a user signs in or links an account, encrypted with
	// Config.Secrets, so that the application can call the provider's
	// API for the user with Users.ProviderToken. It needs Config.Secrets.
	StoreTokens bool
}

// Google returns a Provider with the ID "google" for Google's OpenID
// Provider. Google verifies the addresses it asserts, so TrustEmail is
// set.
func Google(clientID, clientSecret, redirectURL string) Provider {
	return Provider{
		ID: "google", Kind: ProviderOIDC, Issuer: GoogleIssuer,
		ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL,
		TrustEmail: true,
	}
}

// GitHub returns a Provider with the ID "github" for an OAuth app or a
// GitHub App on github.com. GitHub marks the addresses of an account that
// it verified, and authent uses the primary address, so TrustEmail is
// set. A GitHub App needs read access to the email addresses of users.
func GitHub(clientID, clientSecret, redirectURL string) Provider {
	return Provider{
		ID: "github", Kind: ProviderGitHub,
		ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL,
		TrustEmail: true,
	}
}

// issuer returns the issuer that identifies the accounts of p.
func (p Provider) issuer() string {
	if p.Kind == ProviderGitHub {
		return GitHubIssuer
	}
	return p.Issuer
}

// normalizeProviders checks the providers of a tenant and returns copies.
func normalizeProviders(ps []Provider) ([]Provider, error) {
	if len(ps) == 0 {
		return nil, nil
	}
	out := make([]Provider, len(ps))
	seen := map[string]bool{}
	for i, p := range ps {
		p.Scopes = slices.Clone(p.Scopes)
		if err := checkProvider(p); err != nil {
			return nil, fmt.Errorf("provider %q: %w", p.ID, err)
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("provider %q is listed twice", p.ID)
		}
		seen[p.ID] = true
		out[i] = p
	}
	return out, nil
}

func checkProvider(p Provider) error {
	if !validProviderID(p.ID) {
		return errors.New("invalid ID")
	}
	switch p.Kind {
	case ProviderOIDC:
		if len(p.Issuer) > 512 {
			return errors.New("issuer is longer than 512 bytes")
		}
		u, err := url.Parse(p.Issuer)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(p.Issuer, "#") {
			return fmt.Errorf("issuer %q is not an https URL without query", p.Issuer)
		}
	case ProviderGitHub:
		if p.Issuer != "" {
			return errors.New("issuer is set for GitHub")
		}
		if p.ClientSecret == "" {
			return errors.New("GitHub needs a client secret")
		}
	default:
		return fmt.Errorf("unknown kind %q", p.Kind)
	}
	if p.ClientID == "" || len(p.ClientID) > 255 || !printableASCII(p.ClientID) {
		return errors.New("invalid client ID")
	}
	if len(p.ClientSecret) > 1024 || strings.ContainsFunc(p.ClientSecret, isControl) {
		return errors.New("invalid client secret")
	}
	if err := checkRedirectURL(p.RedirectURL); err != nil {
		return err
	}
	for _, s := range p.Scopes {
		// RFC 6749 §3.3: scope-token = 1*( %x21 / %x23-5B / %x5D-7E ).
		if s == "" || strings.ContainsAny(s, "\"\\") || !printableASCII(s) {
			return fmt.Errorf("invalid scope %q", s)
		}
	}
	return nil
}

func validProviderID(id string) bool {
	return len(id) <= 32 && validTenantID(id)
}

// printableASCII reports whether s has only ASCII characters from '!' to
// '~'.
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

func checkRedirectURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") || len(raw) > 2048 {
		return fmt.Errorf("invalid redirect URL %q", raw)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return fmt.Errorf("redirect URL %q is not https", raw)
	}
	return nil
}

// provider returns the provider of t with the given ID.
func (t *Tenant) provider(id string) (Provider, bool) {
	for _, p := range t.settings.Providers {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}
