package authent

import (
	"errors"

	"github.com/tohshi/authent/internal/authn"
)

// The kinds of errors that flows return. Every rejection is an *Error
// that wraps one of them, so a caller can branch with errors.Is and read
// the detail with CodeOf.
//
// Failures of the store, the network or the configuration wrap none of
// them, so that a rejected credential is never confused with an outage.
var (
	// ErrUnauthenticated is a rejected or missing credential or session.
	ErrUnauthenticated = authn.ErrUnauthenticated
	// ErrForbidden is an authenticated request that is not allowed.
	ErrForbidden = errors.New("authent: forbidden")
	// ErrConflict is a request that conflicts with existing data.
	ErrConflict = errors.New("authent: conflict")
	// ErrInvalidInput is a malformed or unacceptable request.
	ErrInvalidInput = errors.New("authent: invalid input")
	// ErrRateLimited is a request refused because of too many attempts.
	ErrRateLimited = errors.New("authent: rate limited")
	// ErrNotFound is a request for something that does not exist.
	ErrNotFound = errors.New("authent: not found")
)

// Code is a stable, machine-readable reason for an error or an Event. It
// is safe to return to clients: it never reveals more than the response
// to the request already does. For example, a sign-in for an unknown
// email has the same Code as one with a wrong password.
type Code string

const (
	// CodeInvalidRequest is a request that cannot be decoded.
	CodeInvalidRequest Code = "invalid_request"
	// CodeUnauthenticated is a request without credentials or a session.
	CodeUnauthenticated Code = "unauthenticated"
	// CodeForbidden is a request refused without a more specific reason,
	// such as a cross-origin request.
	CodeForbidden Code = "forbidden"
	// CodeRateLimited means the configured limiter refused a request.
	CodeRateLimited       Code = "rate_limited"
	CodeAccountLocked     Code = "account_locked"
	CodeChallengeRequired Code = "challenge_required"
	CodeInvalidChallenge  Code = "invalid_challenge"
	// CodeReauthenticationRequired is a request to enroll a factor from a
	// session that did not authenticate recently enough. StepUp makes it
	// recent.
	CodeReauthenticationRequired Code = "reauthentication_required"
	// CodeMethodDisabled is a request for an operation that is not
	// configured, such as password sign-in without Config.Password.
	CodeMethodDisabled Code = "method_disabled"

	// CodeInvalidCredentials is a wrong email or password.
	CodeInvalidCredentials Code = "invalid_credentials"
	// CodeInvalidSession is a session token that is malformed, unknown,
	// expired, or whose user no longer exists or is disabled.
	CodeInvalidSession         Code = "invalid_session"
	CodeInvalidPending         Code = "invalid_pending"
	CodeInvalidSecondFactor    Code = "invalid_second_factor"
	CodeInvalidSignInChallenge Code = "invalid_sign_in_challenge"
	CodeInvalidFlowToken       Code = "invalid_flow_token"
	CodeEmailNotVerified       Code = "email_not_verified"
	// CodeFactorAlreadyEnrolled is an enrollment of a TOTP key while one
	// is enrolled, or of a passkey that is already registered or that
	// conflicts with one registered meanwhile.
	CodeFactorAlreadyEnrolled Code = "factor_already_enrolled"
	// CodeFactorNotFound is a request for a passkey that the user does not
	// have, or one that needs a TOTP key when the user has none.
	CodeFactorNotFound Code = "factor_not_found"
	// CodeLastSignInMethod is a request to remove the user's last
	// password, passkey or linked account.
	CodeLastSignInMethod Code = "last_sign_in_method"
	// CodeInvalidPasskeyName is a passkey name longer than 64 characters,
	// or with control characters or invalid UTF-8.
	CodeInvalidPasskeyName Code = "invalid_passkey_name"
	// CodeNoPassword is a password change of a user who has no password.
	// AddPassword sets one.
	CodeNoPassword Code = "no_password"
	// CodePasswordExists is an AddPassword for a user who has a password.
	// ChangePassword changes it.
	CodePasswordExists Code = "password_exists"

	// CodeInvalidEmail is an email address that NormalizeEmail rejects.
	CodeInvalidEmail Code = "invalid_email"
	// CodeInvalidPassword is a password that is not valid UTF-8.
	CodeInvalidPassword Code = "invalid_password"
	// CodePasswordTooShort and CodePasswordTooLong are new passwords
	// outside the lengths of the PasswordPolicy.
	CodePasswordTooShort Code = "password_too_short"
	CodePasswordTooLong  Code = "password_too_long"
	// CodePasswordBlocked is a new password on the blocklist of the
	// PasswordPolicy.
	CodePasswordBlocked Code = "password_blocked"
	// CodePasswordBreached is a new password found in breach data.
	CodePasswordBreached Code = "password_breached"
	// CodePasswordContextual advises against a context-specific password.
	CodePasswordContextual Code = "password_contextual"
	// CodePasswordReused rejects a current or recently used password.
	CodePasswordReused Code = "password_reused"
	// CodePasswordChanged asks the caller to retry a concurrent password change.
	CodePasswordChanged Code = "password_changed"
	// CodeAccountExists is a trusted provisioning request for an existing
	// email, or a social login that cannot automatically link to its user.
	CodeAccountExists Code = "account_exists"
	// CodeUserNotFound is a management request for a user that does not
	// exist.
	CodeUserNotFound Code = "user_not_found"
	// CodeInvalidPasswordHash is a password hash that ImportPasswordHash
	// does not accept.
	CodeInvalidPasswordHash Code = "invalid_password_hash"

	// CodeTenantNotFound is a request for a tenant that does not exist.
	CodeTenantNotFound Code = "tenant_not_found"
	// CodeTenantDisabled is a flow of a disabled tenant.
	CodeTenantDisabled Code = "tenant_disabled"
	// CodeTenantExists is a CreateTenant with the ID of an existing
	// tenant.
	CodeTenantExists Code = "tenant_exists"
	// CodeDomainInUse is a tenant domain that another tenant has.
	CodeDomainInUse Code = "domain_in_use"
	// CodeInvalidTenantID is a tenant ID that CreateTenant does not
	// accept.
	CodeInvalidTenantID Code = "invalid_tenant_id"
	// CodeInvalidTenantSettings is a TenantSettings that is not valid.
	CodeInvalidTenantSettings Code = "invalid_tenant_settings"
	// CodeDefaultTenant is a change to the default tenant that only
	// Config can make.
	CodeDefaultTenant Code = "default_tenant"

	// CodeProviderNotFound is a social login with a provider that the
	// tenant does not have.
	CodeProviderNotFound Code = "provider_not_found"
	// CodeProviderDenied is a callback in which the provider reports an
	// error, such as a user who did not consent.
	CodeProviderDenied Code = "provider_denied"
	// CodeInvalidReturnTo is a SocialStart.ReturnTo that is neither a
	// path nor a URL on an origin of the tenant.
	CodeInvalidReturnTo Code = "invalid_return_to"
	// CodeAccountLinked is an account at a provider that is linked to
	// another user.
	CodeAccountLinked Code = "account_linked"
	// CodeLinkNotFound is a request to unlink an account that the user
	// has not linked.
	CodeLinkNotFound Code = "link_not_found"
	// CodeLinkRequired is a social login, with Config.Mailer, with an
	// account that is not linked and whose address the provider does not
	// vouch for. The user signs in another way and links the account.
	CodeLinkRequired Code = "link_required"

	// CodeSSOOrganizationRequired means the email domain has multiple SSO routing candidates.
	CodeSSOOrganizationRequired Code = "sso_organization_required"
	// CodeOrganizationMembershipRequired means the user needs membership or an invitation.
	CodeOrganizationMembershipRequired Code = "organization_membership_required"
	// CodeOrganizationNotFound is a request for an organization that does
	// not exist.
	CodeOrganizationNotFound Code = "organization_not_found"
	// CodeInvalidOrganizationName is an organization name that is empty,
	// longer than 200 bytes, or has control characters.
	CodeInvalidOrganizationName Code = "invalid_organization_name"
	// CodeInvalidRole is a role that is not in OrganizationPolicy.Roles.
	CodeInvalidRole Code = "invalid_role"
	// CodeAlreadyMember is an invitation for the address of a member.
	CodeAlreadyMember Code = "already_member"
	// CodeNotMember is a request to remove a user who is not a member.
	CodeNotMember Code = "not_member"
	// CodeInvitationExists is an invitation for an address that the
	// organization has invited already. Resend that invitation instead.
	CodeInvitationExists Code = "invitation_exists"
	// CodeInvitationNotFound is a request for an invitation that does not
	// exist, or was accepted or revoked.
	CodeInvitationNotFound Code = "invitation_not_found"
	// CodeInvitationMismatch is an invitation accepted from the session
	// of a user whose email is not the invited address.
	CodeInvitationMismatch Code = "invitation_mismatch"
	// CodeInvalidOrganizationSettings is an OrganizationSettings that is
	// not valid.
	CodeInvalidOrganizationSettings Code = "invalid_organization_settings"
	// CodeInvalidDomain is a name that is not an email domain.
	CodeInvalidDomain Code = "invalid_domain"
	// CodeDomainExists is a domain that the organization claims already.
	CodeDomainExists Code = "domain_exists"
	// CodeDomainNotFound is a domain that the organization does not
	// claim.
	CodeDomainNotFound Code = "domain_not_found"
	// CodeDomainVerificationFailed is a domain whose TXT record does not
	// have the expected value.
	CodeDomainVerificationFailed Code = "domain_verification_failed"
	// CodeSSONotConfigured means the tenant has no SAML identity provider,
	// or an inbound SSO request has no matching organization provider.
	CodeSSONotConfigured Code = "sso_not_configured"
	// CodeSSORequired is a permission check that an organization denies
	// because the session did not sign in through its provider.
	CodeSSORequired Code = "sso_required"
	// CodeMFARequired means authentication failed the tenant's or
	// organization's MFA requirement.
	CodeMFARequired Code = "mfa_required"
	// CodeSCIMConnectionNotFound is a request for a SCIM connection that
	// the organization does not have.
	CodeSCIMConnectionNotFound Code = "scim_connection_not_found"
	// CodeInvalidSCIMToken is a SCIM request with a bearer token that no
	// connection of the tenant has.
	CodeInvalidSCIMToken Code = "invalid_scim_token"
	// CodeSCIMUnverifiedDomain means the organization has not verified the address domain.
	CodeSCIMUnverifiedDomain Code = "scim_unverified_domain"
	// CodeSCIMUserExists is a SCIM user that the connection provisioned
	// already.
	CodeSCIMUserExists Code = "scim_user_exists"
	// CodeSCIMChanged is a change of a SCIM user or group that was
	// changed since the version the request names.
	CodeSCIMChanged Code = "scim_changed"
	// CodeGroupNotFound is a SCIM group that the connection has not
	// provisioned.
	CodeGroupNotFound Code = "group_not_found"
	// CodeInvalidAPIKey is an API key that is malformed, unknown,
	// revoked or expired, or whose owner no longer exists or is
	// disabled.
	CodeInvalidAPIKey Code = "invalid_api_key"
	// CodeAPIKeyNotFound is a management request for an API key that
	// does not exist.
	CodeAPIKeyNotFound Code = "api_key_not_found"
	// CodeInvalidToken is an access token that is malformed, expired,
	// revoked or for another audience, or whose user or client no
	// longer exists or is disabled.
	CodeInvalidToken Code = "invalid_token"
	// CodeInvalidUserCode is a user code of the device authorization
	// grant that is malformed, unknown, expired or already used.
	CodeInvalidUserCode Code = "invalid_user_code"
)

// Codes that appear only in Events. Errors carry CodeInvalidCredentials
// or CodeInvalidSession instead, so that clients cannot tell these cases
// apart.
const (
	// CodeUnknownUser is a sign-in for an email without an account.
	CodeUnknownUser Code = "unknown_user"
	// CodeAPIKeyRevoked and CodeAPIKeyExpired are API keys that were
	// revoked or expired.
	CodeAPIKeyRevoked Code = "api_key_revoked"
	CodeAPIKeyExpired Code = "api_key_expired"
	// CodeAccountDisabled is a sign-in or session of a disabled user.
	CodeAccountDisabled Code = "account_disabled"
)

// Error is a rejection by authent.
type Error struct {
	// Code says why the request was rejected.
	Code Code
	// Kind is one of the error kinds, such as ErrUnauthenticated.
	Kind error
	// Err is the underlying cause, if any. It is meant for logs, not for
	// clients.
	Err error
}

func (e *Error) Error() string {
	msg := "authent: " + string(e.Code)
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap returns Kind and Err, so errors.Is matches either.
func (e *Error) Unwrap() []error {
	errs := make([]error, 0, 2)
	for _, err := range []error{e.Kind, e.Err} {
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// CodeOf returns the Code of the first *Error in err's tree, or "" if
// there is none, as for a store failure.
func CodeOf(err error) Code {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Code
	}
	return ""
}

func reject(kind error, code Code) *Error { return &Error{Code: code, Kind: kind} }
