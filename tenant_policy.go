package authent

import (
	"cmp"
	"context"

	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/password"
)

// TenantPolicy overrides authentication and account policy. Nil booleans
// and zero numbers inherit the operator configuration or built-in default.
type TenantPolicy struct {
	PasswordSignUp       *bool `json:"password_sign_up,omitempty"`
	SocialSignUp         *bool `json:"social_sign_up,omitempty"`
	RequireVerifiedEmail *bool `json:"require_verified_email,omitempty"`
	PasswordEnabled      *bool `json:"password_enabled,omitempty"`
	PasskeyEnabled       *bool `json:"passkey_enabled,omitempty"`
	TOTPEnabled          *bool `json:"totp_enabled,omitempty"`
	RequireMFA           *bool `json:"require_mfa,omitempty"`
	OrganizationsEnabled *bool `json:"organizations_enabled,omitempty"`
	RefreshEnabled       *bool `json:"refresh_enabled,omitempty"`

	PasswordMinLength  int      `json:"password_min_length,omitempty"`
	PasswordMaxLength  int      `json:"password_max_length,omitempty"`
	PasswordBlocklist  []string `json:"password_blocklist,omitempty"`
	RequireBreachCheck *bool    `json:"require_breach_check,omitempty"`
	PasskeyAttestation string   `json:"passkey_attestation,omitempty"`

	ReauthenticationWindow           time.Duration                                      `json:"reauthentication_window,omitempty"`
	PasswordResetTTL                 time.Duration                                      `json:"password_reset_ttl,omitempty"`
	EmailVerificationTTL             time.Duration                                      `json:"email_verification_ttl,omitempty"`
	EmailChangeTTL                   time.Duration                                      `json:"email_change_ttl,omitempty"`
	MFATTL                           time.Duration                                      `json:"mfa_ttl,omitempty"`
	PasskeyTTL                       time.Duration                                      `json:"passkey_ttl,omitempty"`
	SocialTTL                        time.Duration                                      `json:"social_ttl,omitempty"`
	StepUpAttempts                   int                                                `json:"step_up_attempts,omitempty"`
	AccessTokenTTL                   time.Duration                                      `json:"access_token_ttl,omitempty"`
	IDTokenTTL                       time.Duration                                      `json:"id_token_ttl,omitempty"`
	RefreshGrantTTL                  time.Duration                                      `json:"refresh_grant_ttl,omitempty"`
	InvitationTTL                    time.Duration                                      `json:"invitation_ttl,omitempty"`
	PasswordLockout                  *bool                                              `json:"password_lockout,omitempty"`
	PasswordFailures                 int                                                `json:"password_failures,omitempty"`
	PasswordFailureWindow            time.Duration                                      `json:"password_failure_window,omitempty"`
	HTTPRateLimits                   map[string]HTTPRateLimit                           `json:"http_rate_limits,omitempty"`
	Reauthentication                 map[ReauthenticationOperation]ReauthenticationRule `json:"reauthentication,omitempty"`
	BreachFailure                    BreachFailurePolicy                                `json:"breach_failure,omitempty"`
	ResetCompromised                 *bool                                              `json:"reset_compromised,omitempty"`
	EmailProofTTL                    time.Duration                                      `json:"email_proof_ttl,omitempty"`
	EmailProofAttempts               int                                                `json:"email_proof_attempts,omitempty"`
	EmailAddressAttempts             int                                                `json:"email_address_attempts,omitempty"`
	EmailAddressWindow               time.Duration                                      `json:"email_address_window,omitempty"`
	RememberedDeviceTTL              time.Duration                                      `json:"remembered_device_ttl,omitempty"`
	AuthorizationCodeTTL             time.Duration                                      `json:"authorization_code_ttl,omitempty"`
	DeviceCodeTTL                    time.Duration                                      `json:"device_code_ttl,omitempty"`
	OAuthClientMaxLifetimes          OAuthLifetimes                                     `json:"oauth_client_max_lifetimes,omitzero"`
	Argon2id                         Argon2idPolicy                                     `json:"argon2id,omitzero"`
	PasswordWebAuthnUserVerification *bool                                              `json:"password_webauthn_user_verification,omitempty"`
	PasswordWebAuthnDiscoverable     *bool                                              `json:"password_webauthn_discoverable,omitempty"`
}

const maxOAuthTokenTTL = time.Hour

type tenantPolicy struct {
	TenantPolicy
	password                                                    *password.Policy
	hasher                                                      *password.Hasher
	dummyHash                                                   string
	breachChecker                                               BreachChecker
	breachBlocklist                                             password.Blocklist
	resetCompromised                                            bool
	requireMFA                                                  bool
	newPasswordBytes                                            int
	orgs                                                        *OrganizationPolicy
	passwordEnabled, passkeyEnabled, totpEnabled                bool
	passwordSignUp, socialSignUp, verifiedEmail, refreshEnabled bool
}

func (p *TenantPolicy) clone() *TenantPolicy {
	if p == nil {
		return nil
	}
	out := *p
	out.PasswordSignUp = copyBool(p.PasswordSignUp)
	out.SocialSignUp = copyBool(p.SocialSignUp)
	out.RequireVerifiedEmail = copyBool(p.RequireVerifiedEmail)
	out.PasswordEnabled = copyBool(p.PasswordEnabled)
	out.PasskeyEnabled = copyBool(p.PasskeyEnabled)
	out.TOTPEnabled = copyBool(p.TOTPEnabled)
	out.OrganizationsEnabled = copyBool(p.OrganizationsEnabled)
	out.RefreshEnabled = copyBool(p.RefreshEnabled)
	out.RequireMFA = copyBool(p.RequireMFA)
	out.RequireBreachCheck = copyBool(p.RequireBreachCheck)
	out.ResetCompromised = copyBool(p.ResetCompromised)
	out.PasswordLockout = copyBool(p.PasswordLockout)
	out.PasswordWebAuthnUserVerification = copyBool(p.PasswordWebAuthnUserVerification)
	out.PasswordWebAuthnDiscoverable = copyBool(p.PasswordWebAuthnDiscoverable)
	out.HTTPRateLimits = maps.Clone(p.HTTPRateLimits)
	out.Reauthentication = cloneReauthentication(p.Reauthentication)
	out.PasswordBlocklist = slices.Clone(p.PasswordBlocklist)
	return &out
}

func copyBool(v *bool) *bool {
	if v == nil {
		return nil
	}
	out := *v
	return &out
}

func boolOverride(v *bool, fallback bool) bool {
	if v != nil {
		return *v
	}
	return fallback
}

func (a *Auth) resolvePolicy(s TenantSettings) (tenantPolicy, error) {
	var p tenantPolicy
	if s.Policy != nil {
		p.TenantPolicy = *s.Policy
	}
	b := a.securityPolicy
	p.inheritSecurity(b.Defaults)
	for _, method := range []struct {
		name      string
		in        *bool
		available bool
		out       *bool
	}{
		{"password", p.PasswordEnabled, a.hasher != nil, &p.passwordEnabled},
		{"passkey", p.PasskeyEnabled, a.passkey != nil && len(s.Origins) > 0, &p.passkeyEnabled},
		{"TOTP", p.TOTPEnabled, a.totp != nil, &p.totpEnabled},
	} {
		*method.out = boolOverride(method.in, method.available)
		if *method.out && !method.available {
			return p, fmt.Errorf("authent: tenant %s method requires operator configuration", method.name)
		}
	}
	p.passwordSignUp = boolOverride(p.PasswordSignUp, p.passwordEnabled && a.mailer != nil)
	if p.passwordSignUp && (!p.passwordEnabled || a.mailer == nil) {
		return p, errors.New("authent: password sign-up requires passwords and a Mailer")
	}
	p.socialSignUp = boolOverride(p.SocialSignUp, true)
	p.verifiedEmail = boolOverride(p.RequireVerifiedEmail, a.mailer != nil)
	p.refreshEnabled = boolOverride(p.RefreshEnabled, true)
	p.requireMFA = boolOverride(p.RequireMFA, false)
	if err := validateSecurityRules(p, b); err != nil {
		return p, err
	}
	if err := a.resolvePasswordPolicy(&p); err != nil {
		return p, err
	}
	if p.PasskeyAttestation != "" {
		if _, ok := a.attestation[p.PasskeyAttestation]; !p.passkeyEnabled || !ok {
			return p, errors.New("authent: passkey attestation requires enabled passkeys and an operator-configured profile")
		}
	}
	if p.requireMFA && !p.passkeyEnabled && !p.totpEnabled {
		return p, errors.New("authent: MFA requires passkeys or TOTP")
	}
	if p.requireMFA && !p.passkeyEnabled && !p.passwordEnabled && !s.Passwordless && len(s.Providers) == 0 && !boolOverride(p.OrganizationsEnabled, a.orgs != nil) {
		return p, errors.New("authent: TOTP requires a primary sign-in method")
	}
	if p.verifiedEmail && a.mailer == nil && !p.passkeyEnabled && !p.passwordEnabled &&
		!slices.ContainsFunc(s.Providers, func(prov Provider) bool { return prov.TrustEmail }) &&
		!boolOverride(p.OrganizationsEnabled, a.orgs != nil) {
		return p, errors.New("authent: verified email requires a Mailer, a trusted provider or trusted provisioning")
	}
	if boolOverride(p.OrganizationsEnabled, a.orgs != nil) {
		if a.orgs == nil {
			return p, errors.New("authent: tenant organizations require Config.Organizations")
		}
		orgs := *a.orgs
		if p.InvitationTTL != 0 {
			orgs.InvitationTTL = p.InvitationTTL
		}
		p.orgs = &orgs
	}
	if p.InvitationTTL < 0 || p.InvitationTTL > maxInvitationTTL ||
		p.InvitationTTL != 0 && (a.orgs == nil || a.mailer == nil) {
		return p, errors.New("authent: invitation TTL requires organizations and a Mailer and must be at most 30 days")
	}
	for _, limit := range []struct {
		name     string
		value    *int
		def, max int
	}{
		{"password failures", &p.PasswordFailures, passwordFailureLimit, b.MaxPasswordFailures},
		{"step-up attempts", &p.StepUpAttempts, MaxStepUpFailures, b.MaxStepUpAttempts},
		{"email proof attempts", &p.EmailProofAttempts, emailProofAttempts, b.MaxEmailProofAttempts},
		{"email address attempts", &p.EmailAddressAttempts, emailAddressAttempts, b.MaxEmailAddressAttempts},
	} {
		*limit.value = cmp.Or(*limit.value, limit.def)
		maximum := cmp.Or(limit.max, limit.def)
		if *limit.value < 1 || *limit.value > maximum {
			return p, fmt.Errorf("authent: %s must be between 1 and %d", limit.name, maximum)
		}
	}
	for _, ttl := range []struct {
		name     string
		value    *time.Duration
		def, max time.Duration
	}{
		{"reauthentication window", &p.ReauthenticationWindow, reauthWindow, cmp.Or(b.MaxReauthenticationWindow, reauthWindow)},
		{"password reset TTL", &p.PasswordResetTTL, flowTokenTTL, time.Hour},
		{"email verification TTL", &p.EmailVerificationTTL, flowTokenTTL, time.Hour},
		{"email change TTL", &p.EmailChangeTTL, flowTokenTTL, time.Hour},
		{"MFA TTL", &p.MFATTL, pendingTTL, 10 * time.Minute},
		{"passkey TTL", &p.PasskeyTTL, pendingTTL, 10 * time.Minute},
		{"social TTL", &p.SocialTTL, socialTTL, socialTTL},
		{"access token TTL", &p.AccessTokenTTL, oauthTokenTTL, cmp.Or(b.MaxOAuthLifetimes.AccessTokenTTL, maxOAuthTokenTTL)},
		{"ID token TTL", &p.IDTokenTTL, oauthTokenTTL, cmp.Or(b.MaxOAuthLifetimes.IDTokenTTL, maxOAuthTokenTTL)},
		{"refresh grant TTL", &p.RefreshGrantTTL, refreshTTL, cmp.Or(b.MaxOAuthLifetimes.RefreshGrantTTL, refreshTTL)},
		{"password failure window", &p.PasswordFailureWindow, passwordFailureWindow, cmp.Or(b.MaxPasswordFailureWindow, passwordFailureWindow)},
		{"email proof TTL", &p.EmailProofTTL, pendingTTL, cmp.Or(b.MaxEmailProofTTL, pendingTTL)},
		{"email address window", &p.EmailAddressWindow, pendingTTL, cmp.Or(b.MaxEmailAddressWindow, pendingTTL)},
		{"remembered device TTL", &p.RememberedDeviceTTL, rememberedDeviceTTL, cmp.Or(b.MaxRememberedDeviceTTL, rememberedDeviceTTL)},
		{"authorization code TTL", &p.AuthorizationCodeTTL, oauthCodeTTL, cmp.Or(b.MaxAuthorizationCodeTTL, oauthCodeTTL)},
		{"device code TTL", &p.DeviceCodeTTL, deviceTTL, cmp.Or(b.MaxDeviceCodeTTL, deviceTTL)},
	} {
		if *ttl.value == 0 {
			*ttl.value = ttl.def
		}
		if !validPolicyDuration(*ttl.value, ttl.max) {
			return p, fmt.Errorf("authent: %s must be whole seconds between 1s and %v", ttl.name, ttl.max)
		}
	}
	defaults := p.oauthLifetimes()
	p.OAuthClientMaxLifetimes = p.OAuthClientMaxLifetimes.inherit(defaults)
	maximum := b.MaxOAuthLifetimes.inherit(OAuthLifetimes{maxOAuthTokenTTL, maxOAuthTokenTTL, refreshTTL})
	if !validOAuthLifetimes(defaults, maximum) || !validOAuthLifetimes(p.OAuthClientMaxLifetimes, maximum) {
		return p, errors.New("authent: invalid OAuth client lifetime bounds")
	}

	return p, nil
}

func (t *Tenant) methodAllowed(m authn.Method) bool {
	switch m {
	case authn.MethodPassword:
		return t.policy.passwordEnabled
	case authn.MethodWebAuthn:
		return t.policy.passkeyEnabled
	case authn.MethodTOTP, authn.MethodRecovery:
		return t.policy.totpEnabled
	case authn.MethodEmail:
		return t.settings.Passwordless
	default:
		return true
	}
}

func (a *Auth) resolvePasswordPolicy(p *tenantPolicy) error {
	base := a.passwordRules
	bounds := a.securityPolicy
	p.password = a.policy
	p.newPasswordBytes = 4 * base.MaxLength
	p.breachChecker = base.Breaches
	inheritedReset := boolOverride(bounds.Defaults.ResetCompromised, base.ResetCompromised)
	if a.hasher == nil {
		if p.PasswordMinLength != 0 || p.PasswordMaxLength != 0 || len(p.PasswordBlocklist) != 0 ||
			(p.RequireBreachCheck != nil && *p.RequireBreachCheck) || boolOverride(p.ResetCompromised, inheritedReset) || p.Argon2id != (Argon2idPolicy{}) {
			return errors.New("authent: tenant password rules require Config.Password")
		}
		return nil
	}
	minLen := cmp.Or(p.PasswordMinLength, base.MinLength)
	maxLen := cmp.Or(p.PasswordMaxLength, base.MaxLength)
	if minLen < a.passwordFloor || maxLen < 64 || maxLen < minLen || maxLen > base.MaxLength {
		return fmt.Errorf("authent: invalid tenant password lengths %d to %d", minLen, maxLen)
	}
	if p.passwordEnabled && !p.requireMFA && minLen < password.DefaultMinLength && !bounds.AllowShortPasswordOnly {
		return errors.New("authent: password-only minimum lengths below 15 require operator permission")
	}
	if p.RequireBreachCheck != nil {
		if *p.RequireBreachCheck {
			if p.breachChecker == nil {
				p.breachChecker = a.passwordBreachChecker
			}
			if p.breachChecker == nil {
				return errors.New("authent: breach checks require an operator-configured checker")
			}
		} else if base.Breaches != nil || boolOverride(bounds.Defaults.RequireBreachCheck, false) {
			if !bounds.AllowBreachCheckOptOut {
				return errors.New("authent: disabling the inherited breach checker requires operator permission")
			}
			p.breachChecker = nil
		}
	}
	if p.ResetCompromised != nil && !*p.ResetCompromised && inheritedReset && !bounds.AllowBreachCheckOptOut {
		return errors.New("authent: disabling inherited compromise checks requires operator permission")
	}
	checkerDisabled := !boolOverride(p.RequireBreachCheck, true)
	p.resetCompromised = boolOverride(p.ResetCompromised, inheritedReset && !checkerDisabled)
	if p.resetCompromised && (p.breachChecker == nil || a.mailer == nil) {
		return errors.New("authent: compromised password reset requires a breach checker and a Mailer")
	}

	blocklist := append(slices.Clone(base.Blocklist), p.PasswordBlocklist...)
	if (p.breachChecker == nil || p.BreachFailure == BreachFallbackBlocklist) && len(blocklist) == 0 {
		return errors.New("authent: a local blocklist is required without a breach checker or with breach fallback")
	}
	if p.BreachFailure == BreachFallbackBlocklist {
		var err error
		p.breachBlocklist, err = password.NewStaticBlocklist(blocklist...)
		if err != nil {
			return err
		}
	}
	p.newPasswordBytes = 4 * maxLen
	if minLen != base.MinLength || maxLen != base.MaxLength || len(p.PasswordBlocklist) > 0 ||
		p.RequireBreachCheck != nil || p.BreachFailure == BreachFallbackBlocklist {
		checker := p.breachChecker
		if checker != nil && p.breachBlocklist != nil {
			checker = fallbackBreachChecker{checker}
		}
		var err error
		p.password, err = newPasswordRules(minLen, maxLen, checker, blocklist)
		if err != nil {
			return err
		}
	}
	return nil
}

// Screening has already checked the local blocklist before calling this.
type fallbackBreachChecker struct{ checker BreachChecker }

func (f fallbackBreachChecker) Breached(ctx context.Context, candidate string) (bool, error) {
	breached, err := f.checker.Breached(ctx, candidate)
	if breached || err == nil {
		return breached, nil
	}
	return false, ctx.Err()
}
