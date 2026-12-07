package authent

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/tohshi/authent/internal/session"
)

// Observer receives an Event for every flow that a Tenant runs. Adapt it
// to logs, metrics or traces.
//
// Observe is called synchronously, after the result is decided and before
// it is returned, so it cannot change the result. It must return quickly
// and be safe for concurrent use. A panic in Observe is recovered and
// discarded, so that an Observer bug cannot abort an authentication.
type Observer interface {
	Observe(ctx context.Context, e Event)
}

// ObserverFunc adapts a function to Observer.
type ObserverFunc func(ctx context.Context, e Event)

func (f ObserverFunc) Observe(ctx context.Context, e Event) { f(ctx, e) }

// Event describes one flow. It never carries credentials or values derived
// from them: no passwords, tokens, their hashes, or email addresses. Its
// request details describe the client and may be high-cardinality.
type Event struct {
	Tenant  string
	Op      Op
	Outcome Outcome
	// Code says why the flow was rejected. It is more specific than the
	// Code of the returned error in a few cases, such as CodeUnknownUser.
	// It is empty on success and for most failures.
	Code Code
	// Advisory is a credential-free password assessment finding.
	Advisory Code
	// AdaptiveMFA is set when a password sign-in was assessed for adaptive MFA.
	AdaptiveMFA AdaptiveMFAAssessment
	// Subject is the user the flow was for. It is set only on success
	// and when the flow is pending.
	Subject string
	// Duration is how long the flow took.
	Duration time.Duration
	// IP and UserAgent are the bounded request details from WithClientInfo.
	IP        string
	UserAgent string
}

// Op names a flow.
type Op string

const (
	OpRecordAdminAudit        Op = "record_admin_audit"
	OpRecordAccountEvent      Op = "record_account_event"
	OpSignUp                  Op = "sign_up"
	OpAssessPassword          Op = "assess_password"
	OpCheckPasswordCompromise Op = "check_password_compromise"
	OpSignIn                  Op = "sign_in"
	OpSession                 Op = "session"
	OpSignOut                 Op = "sign_out"
	OpStepUp                  Op = "step_up"
	OpImportPasswordHash      Op = "import_password_hash"
	OpCompleteSocial          Op = "complete_social"
	OpSAMLSignIn              Op = "saml_sign_in"
	OpCheckPermission         Op = "check_permission"
	OpDeleteUser              Op = "delete_user"
	OpCreatePasswordUser      Op = "create_password_user"
	OpSetUserDisabled         Op = "set_user_disabled"
	OpListUserSessions        Op = "list_user_sessions"
	OpRevokeUserSession       Op = "revoke_user_session"
	OpRevokeUserSessions      Op = "revoke_user_sessions"
	OpAuthorize               Op = "authorize"
	OpOAuthConsent            Op = "oauth_consent"
	OpOAuthToken              Op = "oauth_token"
	OpOAuthIntrospect         Op = "oauth_introspect"
	OpOAuthRevoke             Op = "oauth_revoke"
	OpUserInfo                Op = "userinfo"
	OpEndSession              Op = "end_session"
	// OpAuthorizeDevice starts a device authorization, and
	// OpVerifyUserCode is a user entering its code.
	OpAuthorizeDevice Op = "authorize_device"
	OpVerifyUserCode  Op = "verify_user_code"
	// OpRegisterClient is a Dynamic Client Registration.
	OpRegisterClient Op = "register_client"
	// OpBackchannelLogout is the delivery of a logout token to a
	// relying party. Its Event is an error when the delivery failed;
	// the sign-out that sent it still succeeds.
	OpBackchannelLogout Op = "backchannel_logout"
	// OpProviderToken reads, and if needed refreshes, a user's token at
	// a social login provider.
	OpProviderToken Op = "provider_token"
	OpContinue      Op = "continue"
	// OpRequestPasswordReset and OpRequestEmailVerification succeed for
	// unknown addresses too. Their Event is an error when the mail
	// could not be sent, although the caller sees success.
	OpRequestPasswordReset     Op = "request_password_reset"
	OpResetPassword            Op = "reset_password"
	OpRequestEmailVerification Op = "request_email_verification"
	OpStartEmail               Op = "start_email"
	OpRequestAccountUnlock     Op = "request_account_unlock"
	OpUnlockAccount            Op = "unlock_account"
	OpVerifyEmail              Op = "verify_email"
	OpBeginTOTP                Op = "begin_totp"
	OpCreateMFAEnrollmentToken Op = "create_mfa_enrollment_token"
	OpConfirmTOTP              Op = "confirm_totp"
	OpBeginPasskeyRegistration Op = "begin_passkey_registration"
	OpRegisterPasskey          Op = "register_passkey"

	// The self-service operations of a signed-in user.
	OpChangePassword       Op = "change_password"
	OpAddPassword          Op = "add_password"
	OpRequestEmailChange   Op = "request_email_change"
	OpConfirmEmailChange   Op = "confirm_email_change"
	OpListFactors          Op = "list_factors"
	OpRemovePasskey        Op = "remove_passkey"
	OpRenamePasskey        Op = "rename_passkey"
	OpRemoveTOTP           Op = "remove_totp"
	OpRegenerateRecovery   Op = "regenerate_recovery_codes"
	OpDeleteAccount        Op = "delete_account"
	OpListSessions         Op = "list_sessions"
	OpRevokeSession        Op = "revoke_session"
	OpRevokeOtherSessions  Op = "revoke_other_sessions"
	OpListGrants           Op = "list_grants"
	OpRevokeGrant          Op = "revoke_grant"
	OpGetUser              Op = "get_user"
	OpListUsers            Op = "list_users"
	OpListUserFactors      Op = "list_user_factors"
	OpRemoveUserFactors    Op = "remove_user_factors"
	OpRequirePasswordReset Op = "require_password_reset"
	// The operations on organizations.
	OpCreateOrganization Op = "create_organization"
	OpUpdateOrganization Op = "update_organization"
	OpDeleteOrganization Op = "delete_organization"
	OpSetMember          Op = "set_member"
	OpRemoveMember       Op = "remove_member"
	OpInvite             Op = "invite"
	OpResendInvitation   Op = "resend_invitation"
	OpRevokeInvitation   Op = "revoke_invitation"
	OpAcceptInvitation   Op = "accept_invitation"
	OpAddDomain          Op = "add_domain"
	OpVerifyDomain       Op = "verify_domain"
	OpRemoveDomain       Op = "remove_domain"
	OpCompleteSSO        Op = "complete_sso"
	// The operations of SCIM provisioning.
	OpCreateSCIMConnection Op = "create_scim_connection"
	OpUpdateSCIMConnection Op = "update_scim_connection"
	OpRotateSCIMToken      Op = "rotate_scim_token"
	OpDeleteSCIMConnection Op = "delete_scim_connection"
	OpProvisionUser        Op = "provision_user"
	OpDeprovisionUser      Op = "deprovision_user"
	OpProvisionGroup       Op = "provision_group"
	// The operations on API keys.
	OpCreateAPIKey       Op = "create_api_key"
	OpRevokeAPIKey       Op = "revoke_api_key"
	OpAuthenticateAPIKey Op = "authenticate_api_key"
	// OpAuthenticateAccessToken verifies an access token of the
	// tenant's OpenID Provider.
	OpAuthenticateAccessToken Op = "authenticate_access_token"
	// OpNotify is a security notification mail. Its Event is an error
	// when the Mailer fails; the operation that sent it still succeeds.
	OpNotify Op = "notify"
)

// Outcome is how a flow ended.
type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	// OutcomePending means the first step succeeded and the flow needs a
	// continuation or factor enrollment.
	OutcomePending Outcome = "pending"
	// OutcomeRejected means the request was refused; the error is an
	// *Error.
	OutcomeRejected Outcome = "rejected"
	// OutcomeError means no decision could be made, for example because
	// the store failed.
	OutcomeError Outcome = "error"
)

// SlogObserver returns an Observer that logs each Event to l: successes
// at Info, rejections at Warn and errors at Error. Empty fields are left
// out.
func SlogObserver(l *slog.Logger) Observer {
	return ObserverFunc(func(ctx context.Context, e Event) {
		level := slog.LevelInfo
		switch e.Outcome {
		case OutcomeRejected:
			level = slog.LevelWarn
		case OutcomeError:
			level = slog.LevelError
		}
		if !l.Enabled(ctx, level) {
			return
		}
		attrs := make([]slog.Attr, 0, 8)
		for _, a := range []struct{ key, value string }{
			{"tenant", e.Tenant},
			{"op", string(e.Op)},
			{"outcome", string(e.Outcome)},
			{"code", string(e.Code)},
			{"advisory", string(e.Advisory)},
			{"adaptive_mfa_mode", string(e.AdaptiveMFA.Mode)},
			{"adaptive_mfa_reason", e.AdaptiveMFA.Reason},
			{"subject", e.Subject},
			{"ip", e.IP},
			{"user_agent", e.UserAgent},
		} {
			if a.value != "" {
				attrs = append(attrs, slog.String(a.key, a.value))
			}
		}
		if e.AdaptiveMFA.Mode != "" {
			attrs = append(attrs, slog.Bool("adaptive_mfa_require_mfa", e.AdaptiveMFA.RequireMFA))
		}
		attrs = append(attrs, slog.Duration("duration", e.Duration))
		l.LogAttrs(ctx, level, "authent", attrs...)
	})
}

// observation is a flow in progress.
type observation struct {
	t     *Tenant
	op    Op
	start time.Time
	// code, if set, replaces the error's Code in the Event.
	code        Code
	advisory    Code
	adaptiveMFA AdaptiveMFAAssessment
	// pending reports success as OutcomePending.
	pending bool
}

func (t *Tenant) observe(op Op) *observation {
	o := &observation{t: t, op: op}
	if t.a.observer != nil {
		o.start = time.Now()
	}
	return o
}

// done emits the Event of the flow and returns err.
func (o *observation) done(ctx context.Context, subject string, err error) error {
	obs := o.t.a.observer
	if obs == nil {
		return err
	}
	c := session.ClientFrom(ctx)
	e := Event{
		Advisory: o.advisory, AdaptiveMFA: o.adaptiveMFA, Tenant: o.t.id, Op: o.op,
		Duration: time.Since(o.start), IP: c.IP, UserAgent: c.UserAgent,
	}
	var ae *Error
	switch {
	case err == nil && o.pending:
		e.Outcome, e.Subject = OutcomePending, subject
	case err == nil:
		e.Outcome, e.Subject = OutcomeSuccess, subject
	case errors.As(err, &ae):
		e.Outcome, e.Code = OutcomeRejected, ae.Code
	default:
		e.Outcome = OutcomeError
	}
	if o.code != "" && err != nil {
		e.Code = o.code
	}
	func() {
		defer func() { _ = recover() }()
		obs.Observe(ctx, e)
	}()
	return err
}

// result emits the Event of a flow that returned res and returns err.
func (o *observation) result(ctx context.Context, res *Result, subject string, err error) error {
	o.pending = err == nil && res != nil && (res.Next == StepSecondFactor || res.Next == StepEnrollFactor || res.Next == StepSignInChallenge)
	return o.done(ctx, subject, err)
}
