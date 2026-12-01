package authent

import (
	"errors"
	"fmt"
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

	ReauthenticationWindow time.Duration `json:"reauthentication_window,omitempty"`
	PasswordResetTTL       time.Duration `json:"password_reset_ttl,omitempty"`
	EmailVerificationTTL   time.Duration `json:"email_verification_ttl,omitempty"`
	EmailChangeTTL         time.Duration `json:"email_change_ttl,omitempty"`
	MFATTL                 time.Duration `json:"mfa_ttl,omitempty"`
	PasskeyTTL             time.Duration `json:"passkey_ttl,omitempty"`
	SocialTTL              time.Duration `json:"social_ttl,omitempty"`
	StepUpAttempts         int           `json:"step_up_attempts,omitempty"`
	AccessTokenTTL         time.Duration `json:"access_token_ttl,omitempty"`
	IDTokenTTL             time.Duration `json:"id_token_ttl,omitempty"`
	RefreshGrantTTL        time.Duration `json:"refresh_grant_ttl,omitempty"`
	InvitationTTL          time.Duration `json:"invitation_ttl,omitempty"`
}

const maxOAuthTokenTTL = time.Hour

type tenantPolicy struct {
	TenantPolicy
	password                                                    *password.Policy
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
	for _, cap := range []struct {
		name      string
		in        *bool
		available bool
		out       *bool
	}{
		{"password", p.PasswordEnabled, a.hasher != nil, &p.passwordEnabled},
		{"passkey", p.PasskeyEnabled, a.passkey != nil && len(s.Origins) > 0, &p.passkeyEnabled},
		{"TOTP", p.TOTPEnabled, a.totp != nil, &p.totpEnabled},
	} {
		*cap.out = boolOverride(cap.in, cap.available)
		if *cap.out && !cap.available {
			return p, fmt.Errorf("authent: tenant %s method requires operator configuration", cap.name)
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
	if p.passwordEnabled && !p.requireMFA && a.passwordRules.MinLength < password.DefaultMinLength {
		return p, errors.New("authent: passwords shorter than 15 characters require mandatory MFA")
	}

	p.password = a.policy
	p.newPasswordBytes = 4 * a.passwordRules.MaxLength
	if p.PasswordMinLength != 0 || p.PasswordMaxLength != 0 || len(p.PasswordBlocklist) != 0 || boolOverride(p.RequireBreachCheck, false) {
		if a.hasher == nil {
			return p, errors.New("authent: tenant password rules require Config.Password")
		}
		base := a.passwordRules
		minLen, maxLen := p.PasswordMinLength, p.PasswordMaxLength
		if minLen == 0 {
			minLen = base.MinLength
		}
		if maxLen == 0 {
			maxLen = base.MaxLength
		}
		if minLen < a.passwordFloor || maxLen < 64 || maxLen < minLen || maxLen > base.MaxLength {
			return p, fmt.Errorf("authent: invalid tenant password lengths %d to %d", minLen, maxLen)
		}
		if p.passwordEnabled && !p.requireMFA && minLen < password.DefaultMinLength {
			return p, errors.New("authent: passwords shorter than 15 characters require mandatory MFA")
		}
		p.newPasswordBytes = 4 * maxLen
		checker := base.Breaches
		if boolOverride(p.RequireBreachCheck, false) && checker == nil {
			checker = a.passwordBreachChecker
			if checker == nil {
				return p, errors.New("authent: breach checks require an operator-configured checker")
			}
		}
		var err error
		p.password, err = newPasswordRules(minLen, maxLen, checker, append(slices.Clone(base.Blocklist), p.PasswordBlocklist...))
		if err != nil {
			return p, err
		}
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
	if p.StepUpAttempts < 0 || p.StepUpAttempts > MaxStepUpFailures {
		return p, fmt.Errorf("authent: step-up attempts must be between 1 and %d", MaxStepUpFailures)
	}
	if p.StepUpAttempts == 0 {
		p.StepUpAttempts = MaxStepUpFailures
	}
	for _, ttl := range []struct {
		name     string
		value    *time.Duration
		def, max time.Duration
	}{
		{"reauthentication window", &p.ReauthenticationWindow, reauthWindow, reauthWindow},
		{"password reset TTL", &p.PasswordResetTTL, flowTokenTTL, time.Hour},
		{"email verification TTL", &p.EmailVerificationTTL, flowTokenTTL, time.Hour},
		{"email change TTL", &p.EmailChangeTTL, flowTokenTTL, time.Hour},
		{"MFA TTL", &p.MFATTL, pendingTTL, 10 * time.Minute},
		{"passkey TTL", &p.PasskeyTTL, pendingTTL, 10 * time.Minute},
		{"social TTL", &p.SocialTTL, socialTTL, socialTTL},
		{"access token TTL", &p.AccessTokenTTL, oauthTokenTTL, maxOAuthTokenTTL},
		{"ID token TTL", &p.IDTokenTTL, oauthTokenTTL, maxOAuthTokenTTL},
		{"refresh grant TTL", &p.RefreshGrantTTL, refreshTTL, refreshTTL},
	} {
		if *ttl.value == 0 {
			*ttl.value = ttl.def
		}
		if *ttl.value < time.Second || *ttl.value > ttl.max || *ttl.value%time.Second != 0 {
			return p, fmt.Errorf("authent: %s must be whole seconds between 1s and %v", ttl.name, ttl.max)
		}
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
