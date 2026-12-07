package authent

import (
	"context"
	"errors"
	"fmt"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/session"
)

// SSOStart is a request to sign in through an organization's provider.
type SSOStart struct {
	// Email routes the sign-in to the organization that has verified the
	// domain of the address. The provider may still sign in another
	// account.
	Email string
	// Organization selects the organization whose membership and policy apply.
	Organization string
	// InvitationToken selects the invited organization and account. If
	// Organization is also set, it must match the invitation.
	InvitationToken string
	// Interaction and ReturnTo are as in SocialStart.
	Interaction string
	ReturnTo    string
}

// ssoProvider returns organization org and its settings, which have an
// OpenID or SAML provider, or fails with CodeSSONotConfigured.
func (t *Tenant) ssoProvider(ctx context.Context, org string) (core.Organization, OrganizationSettings, error) {
	notConfigured := reject(ErrNotFound, CodeSSONotConfigured)
	if t.policy.orgs == nil || org == "" {
		return core.Organization{}, OrganizationSettings{}, notConfigured
	}
	o, err := t.a.core.Organization(ctx, t.id, org)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return core.Organization{}, OrganizationSettings{}, notConfigured
	case err != nil:
		return core.Organization{}, OrganizationSettings{}, fmt.Errorf("authent: loading organization: %w", err)
	}
	s, err := t.a.decodeOrgSettings(t.id, o.ID, o.Settings)
	if err != nil {
		return core.Organization{}, OrganizationSettings{}, err
	}
	if s.Provider == nil && s.SAML == nil {
		return core.Organization{}, OrganizationSettings{}, notConfigured
	}
	return o, s, nil
}

// StartSSO starts a sign-in through the provider of an organization,
// selected by SSOStart.Organization or SSOStart.InvitationToken.
// With Email alone it routes to the sole organization that verified the
// domain, or returns CodeSSOOrganizationRequired for a shared domain.
// Send the user to Redirect.URL; an
// OpenID Provider sends them back to its RedirectURL, and a SAML identity
// provider posts its response to the ACSURL, where CompleteSSO ends the
// flow, as for StartSocial.
//
// It fails with CodeSSONotConfigured if there is no such organization or
// it has no provider, so that a sign-in page can ask for a password
// instead, and with CodeInvalidEmail for an Email that is not an address.
func (t *Tenant) StartSSO(ctx context.Context, in SSOStart) (*Redirect, error) {
	if err := t.usable(); err != nil {
		return nil, err
	}
	scope, err := t.resolveOrganizationSignIn(ctx, in.Organization, in.InvitationToken)
	if err != nil {
		return nil, err
	}
	st := socialState{Organization: scope.ID, Scope: scope}
	if st.Organization == "" && in.Email != "" && t.policy.orgs != nil {
		email, err := NormalizeEmail(in.Email)
		if err != nil {
			return nil, err
		}
		o, ok, err := t.organizationByEmail(ctx, email)
		if err != nil {
			return nil, err
		}
		if ok {
			st.Organization, st.RoutingEmail = o.ID, email
		}
	}
	_, s, err := t.ssoProvider(ctx, st.Organization)
	if err != nil {
		return nil, err
	}
	start := SocialStart{Interaction: in.Interaction, ReturnTo: in.ReturnTo}
	if s.SAML != nil {
		return t.startSAML(ctx, *s.SAML, st, start)
	}
	return t.startFlow(ctx, pendingSSO, *s.Provider, st, start)
}

// CompleteSSO ends a flow of StartSSO with the callback of the
// organization's provider: State and Code, or the SAMLResponse that a
// SAML identity provider posts. cb.Provider and cb.SessionToken are
// ignored.
//
// It signs users in as CompleteSocial does, with one difference: the
// provider vouches for an address only if its domain is a verified
// domain of the organization. Such an address links the account to the
// user with the address, or creates a user with it verified; others need
// an account that is linked already, or are handled as for a provider
// without TrustEmail.
//
// The session records that the organization's provider signed the user
// in, which OrganizationSettings.RequireProvider asks for. With
// OrganizationSettings.JoinRole, a user who is not a member joins the
// organization when the session starts.
func (t *Tenant) CompleteSSO(ctx context.Context, cb SocialCallback) (*Result, error) {
	o := t.observe(OpCompleteSSO)
	cb.Provider, cb.SessionToken = "", ""
	res, subject, code, err := t.completeFlow(ctx, pendingSSO, cb)
	o.code = code
	return res, o.signInResult(ctx, res, subject, err)
}

// startSession creates a session for principals, the factors that the
// user passed, after adding the user to the organizations that
// just-in-time provisioning gives them.
func (t *Tenant) startSession(ctx context.Context, principals ...authn.Principal) (string, *session.Session, error) {
	if len(principals) > 0 {
		if t.policy.requireMFA {
			var a assurance
			for _, p := range principals {
				t.addAssurance(&a, p.Method, p.Via)
			}
			if !a.mfa() {
				return "", nil, reject(ErrForbidden, CodeMFARequired)
			}
		}
		if err := t.join(ctx, principals[0].Subject, principals[0].Via); err != nil {
			return "", nil, err
		}
	}
	return t.sessions.CreateFactors(core.WithSessionEvent(ctx, core.AccountSignInSucceeded), principals...)
}

// join adds a user to the sole organization that verified the domain
// of their verified address, if it has a JoinRole. If an organization
// provider signed them in, only that organization is eligible.
func (t *Tenant) join(ctx context.Context, user, via string) error {
	if t.policy.orgs == nil {
		return nil
	}
	id, err := t.a.core.Identity(ctx, t.id, user)
	if err != nil {
		return fmt.Errorf("authent: loading user: %w", err)
	}
	if !id.EmailVerified {
		return nil
	}
	o, ok, err := t.organizationByEmail(ctx, id.Email)
	if CodeOf(err) == CodeSSOOrganizationRequired {
		return nil
	}
	if err != nil {
		return err
	}
	if !ok || via != "" && via != o.ID {
		return nil
	}
	return t.joinOrganization(ctx, o.ID, user)
}

func (t *Tenant) joinOrganization(ctx context.Context, org, user string) error {
	p := t.policy.orgs
	o, err := t.a.core.Organization(ctx, t.id, org)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("authent: loading organization: %w", err)
	}
	s, err := readOrgPolicy(o.ID, o.Settings)
	if err != nil {
		return err
	}
	if s.JoinRole == "" || p.roleRank(s.JoinRole) < 0 {
		return nil
	}
	switch _, _, err := t.a.core.JoinOrganization(adminOperation(ctx, "sso"), t.id, org, user, s.JoinRole, p.Roles); {
	case errors.Is(err, core.ErrNotFound):
		// The organization was deleted meanwhile.
		return nil
	case err != nil:
		return fmt.Errorf("authent: adding member: %w", err)
	}
	return nil
}
