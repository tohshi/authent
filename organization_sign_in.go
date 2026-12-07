package authent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/session"
)

// organizationSignIn is the server-side scope of an explicitly selected
// organization. Only the invitation hash is carried in pending state.
type organizationSignIn struct {
	ID             string
	InvitationHash string
}

func (t *Tenant) resolveOrganizationSignIn(ctx context.Context, org, token string) (organizationSignIn, error) {
	scope := organizationSignIn{ID: org}
	if token == "" {
		return scope, nil
	}
	if len(token) != 43 {
		return organizationSignIn{}, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	scope.InvitationHash = pendingHash(token)
	inv, err := t.signInInvitation(ctx, scope)
	if err != nil {
		return organizationSignIn{}, err
	}
	scope.ID = inv.Organization
	return scope, nil
}

func (t *Tenant) signInInvitation(ctx context.Context, scope organizationSignIn) (core.Invitation, error) {
	inv, err := t.a.core.InvitationByToken(ctx, t.id, scope.InvitationHash, t.a.now())
	switch {
	case errors.Is(err, core.ErrNotFound):
		return core.Invitation{}, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	case err != nil:
		return core.Invitation{}, fmt.Errorf("authent: loading sign-in invitation: %w", err)
	case scope.ID != "" && inv.Organization != scope.ID:
		return core.Invitation{}, reject(ErrForbidden, CodeInvitationMismatch)
	default:
		return inv, nil
	}
}

// organizationSignInPolicy checks the current policy and eligibility. An
// empty subject is allowed only for a new account with a valid invitation.
func (t *Tenant) organizationSignInPolicy(ctx context.Context, scope organizationSignIn, id core.Identity, via string) (storedOrgPolicy, core.Invitation, error) {
	orgs := t.Organizations()
	org, err := orgs.load(ctx, scope.ID)
	if err != nil {
		return storedOrgPolicy{}, core.Invitation{}, err
	}
	settings, err := readOrgPolicy(org.ID, org.Settings)
	if err != nil {
		return storedOrgPolicy{}, core.Invitation{}, err
	}
	var inv core.Invitation
	if scope.InvitationHash != "" {
		inv, err = t.signInInvitation(ctx, scope)
		if err != nil {
			return storedOrgPolicy{}, core.Invitation{}, err
		}
		if id.Email == "" || id.Email != inv.Email {
			return storedOrgPolicy{}, core.Invitation{}, reject(ErrForbidden, CodeInvitationMismatch)
		}
		if t.policy.orgs.roleRank(inv.Role) < 0 {
			return storedOrgPolicy{}, core.Invitation{}, reject(ErrInvalidInput, CodeInvalidRole)
		}
	} else {
		if id.ID == "" {
			return storedOrgPolicy{}, core.Invitation{}, reject(ErrForbidden, CodeOrganizationMembershipRequired)
		}
		role, err := orgs.role(ctx, t.policy.orgs, org.ID, id.ID)
		if err != nil {
			return storedOrgPolicy{}, core.Invitation{}, err
		}
		if role == "" {
			return storedOrgPolicy{}, core.Invitation{}, reject(ErrForbidden, CodeOrganizationMembershipRequired)
		}
	}
	if settings.RequireProvider && via != org.ID {
		return storedOrgPolicy{}, core.Invitation{}, organizationPolicyRejection(org.ID, CodeSSORequired)
	}
	return settings, inv, nil
}

func organizationPolicyRejection(org string, code Code) error {
	return &Error{Code: code, Kind: ErrForbidden, Err: &OrganizationPolicyError{Organization: org}}
}

func (t *Tenant) signInIdentity(ctx context.Context, subject string) (core.Identity, error) {
	id, err := t.a.core.Identity(ctx, t.id, subject)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return core.Identity{}, reject(ErrUnauthenticated, CodeInvalidCredentials)
	case err != nil:
		return core.Identity{}, fmt.Errorf("authent: loading sign-in identity: %w", err)
	case id.Disabled || t.policy.verifiedEmail && !id.EmailVerified:
		return core.Identity{}, reject(ErrUnauthenticated, CodeInvalidCredentials)
	default:
		return id, nil
	}
}

// completeSignIn checks the scope again after continuations, then applies
// any deferred sign-in changes and issues the session for that scope.
func (t *Tenant) completeSignIn(ctx context.Context, state mfaState, principals ...authn.Principal) (*Result, error) {
	subject := principals[0].Subject
	if t.policy.requireMFA && !t.signInAssurance(principals).mfa() {
		return nil, reject(ErrForbidden, CodeMFARequired)
	}
	var inv core.Invitation
	if state.Scope.ID != "" {
		id, err := t.signInIdentity(ctx, subject)
		if err != nil {
			return nil, err
		}
		settings, invitation, err := t.organizationSignInPolicy(ctx, state.Scope, id, state.Via)
		if err != nil {
			return nil, err
		}
		if settings.RequireMFA && !t.signInAssurance(principals).mfa() {
			return nil, organizationPolicyRejection(state.Scope.ID, CodeMFARequired)
		}
		inv = invitation
	}
	if state.CredentialBinding != nil {
		if err := t.checkCredentialBinding(ctx, subject, *state.CredentialBinding); err != nil {
			return nil, err
		}
	}
	if inv.ID != "" {
		if _, _, err := t.a.core.AcceptInvitation(adminOperation(ctx, "invitation"), t.id, inv, subject, t.a.now(), t.policy.orgs.Roles); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				return nil, reject(ErrUnauthenticated, CodeInvalidFlowToken)
			}
			return nil, fmt.Errorf("authent: accepting sign-in invitation: %w", err)
		}
	}
	if state.Link != nil {
		link := core.Link{Issuer: state.Link.Issuer, Subject: state.Link.Subject, CreatedAt: time.Unix(0, state.Link.Created)}
		if err := t.addSocialLink(ctx, subject, link); err != nil {
			return nil, err
		}
	}
	if err := t.saveProviderTokens(ctx, subject, state.Tokens); err != nil {
		return nil, err
	}
	var token string
	var s *session.Session
	var err error
	if state.Scope.ID == "" {
		token, s, err = t.startSession(ctx, principals...)
	} else {
		token, s, err = t.sessions.CreateOrganizationFactors(core.WithSessionEvent(ctx, core.AccountSignInSucceeded), state.Scope.ID, principals...)
	}
	if err != nil {
		return nil, fmt.Errorf("authent: creating session: %w", err)
	}
	return &Result{
		Next: StepDone, Organization: state.Scope.ID, ReturnTo: state.ReturnTo,
		Session: &IssuedSession{Token: token, ExpiresAt: s.CreatedAt().Add(t.absolute)},
	}, nil
}

func (t *Tenant) signInAssurance(principals []authn.Principal) assurance {
	var a assurance
	for _, p := range principals {
		if p.UnverifiedWebAuthn && t.methodAllowed(p.Method) && t.methodAllowed(authn.MethodPassword) &&
			!boolOverride(t.policy.PasswordWebAuthnUserVerification, true) {
			a.second = true
		} else if !p.UnverifiedWebAuthn {
			t.addAssurance(&a, p.Method, p.Via)
		}
	}
	return a
}
