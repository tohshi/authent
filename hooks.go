package authent

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/tohshi/authent/internal/authn"
)

// SignInAttempt describes a sign-in whose first credential was accepted.
type SignInAttempt struct {
	Tenant  string
	Subject string
	// Method is the authentication method, such as "password", "email",
	// "webauthn" or "social".
	Method string
}

func (t *Tenant) allowSignUp(ctx context.Context, email string, verified bool) bool {
	h := t.a.hooks.BeforeSignUp
	return h == nil || h(ctx, NewUser{Tenant: t.id, Email: email, EmailVerified: verified})
}

func (t *Tenant) beforeSignIn(ctx context.Context, subject string, method authn.Method) error {
	if h := t.a.hooks.BeforeSignIn; h != nil && !h(ctx, SignInAttempt{Tenant: t.id, Subject: subject, Method: string(method)}) {
		return reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	return nil
}

// ClaimsTarget identifies the output that receives custom claims.
type ClaimsTarget string

const (
	ClaimsAccessToken ClaimsTarget = "access_token"
	ClaimsIDToken     ClaimsTarget = "id_token"
	ClaimsUserInfo    ClaimsTarget = "userinfo"
)

// ClaimsRequest describes the subject and delegation for an OAuth output.
type ClaimsRequest struct {
	Target  ClaimsTarget
	Tenant  string
	Subject string
	// SubjectIsClient is true for client credentials, where Subject is
	// a client ID and has no associated user.
	SubjectIsClient bool
	ClientID        string
	Audience        string
	Scopes          []string
}

func (t *Tenant) customClaims(ctx context.Context, target ClaimsTarget, subject string, subjectIsClient bool, r authorizationRequest, claims map[string]any) error {
	h := t.a.hooks.Claims
	if h == nil {
		return nil
	}
	audience := r.Audience
	if target == ClaimsIDToken {
		audience = r.ClientID
	}
	extra, err := h(ctx, ClaimsRequest{
		Target: target, Tenant: t.id, Subject: subject, SubjectIsClient: subjectIsClient, ClientID: r.ClientID,
		Audience: audience, Scopes: slices.Clone(r.Scopes),
	})
	if err != nil {
		return fmt.Errorf("authent: building custom claims: %w", err)
	}
	for name := range extra {
		if _, exists := claims[name]; exists || reservedClaim(name) {
			return fmt.Errorf("authent: custom claim %q is reserved", name)
		}
	}
	maps.Copy(claims, extra)
	return nil
}

// Reserve authent's claims even on outputs where they are absent, so a
// custom claim cannot bypass an audience, protocol or scope check.
func reservedClaim(name string) bool {
	switch name {
	case "iss", "sub", "aud", "exp", "nbf", "iat", "jti",
		"client_id", "scope", "grant_id", "cnf", "act", "may_act", "auth_time", "amr", "acr", "sid",
		"nonce", "azp", "at_hash", "c_hash", "s_hash", "email", "email_verified":
		return true
	}
	return false
}
