package authent

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/httprate"
)

// SecurityPolicy configures deployment defaults and bounds for the
// authentication settings described in docs/tenant-security.md.
type SecurityPolicy struct {
	Defaults TenantPolicy

	MinPasswordLength            int
	AllowShortPasswordOnly       bool
	AllowDisablePasswordLockout  bool
	AllowBreachCheckOptOut       bool
	AllowBreachBlocklistFallback bool
	AllowReauthenticationFactors bool
	AllowRelaxedPasswordWebAuthn bool

	MaxPasswordFailures       int
	MaxPasswordFailureWindow  time.Duration
	MaxHTTPRateLimit          int64
	MaxReauthenticationWindow time.Duration
	MaxStepUpAttempts         int
	MaxEmailProofTTL          time.Duration
	MaxEmailProofAttempts     int
	MaxEmailAddressAttempts   int
	MaxEmailAddressWindow     time.Duration
	MaxRememberedDeviceTTL    time.Duration
	MaxAuthorizationCodeTTL   time.Duration
	MaxDeviceCodeTTL          time.Duration
	MaxOAuthLifetimes         OAuthLifetimes
	MinArgon2id               Argon2idPolicy
	MaxArgon2id               Argon2idPolicy
}

// HTTPRateLimit overrides the built-in limiter for a rule name. Values are
// requests per minute. The five-minute limit is three times this value.
type HTTPRateLimit struct {
	IP      int64 `json:"ip,omitempty"`
	Account int64 `json:"account,omitempty"`
}

// ReauthenticationOperation identifies an operation with a recent-session check.
type ReauthenticationOperation string

const (
	ReauthenticatePassword                ReauthenticationOperation = "password"
	ReauthenticateEmail                   ReauthenticationOperation = "email"
	ReauthenticateFactors                 ReauthenticationOperation = "factors"
	ReauthenticateDeleteAccount           ReauthenticationOperation = "delete_account"
	ReauthenticateLinkIdentity            ReauthenticationOperation = "link_identity"
	ReauthenticateRememberDevice          ReauthenticationOperation = "remember_device"
	ReauthenticateAddPassword             ReauthenticationOperation = "add_password"
	ReauthenticateEnrollPasskey           ReauthenticationOperation = "enroll_passkey"
	ReauthenticateEnrollTOTP              ReauthenticationOperation = "enroll_totp"
	ReauthenticateRemovePasskey           ReauthenticationOperation = "remove_passkey"
	ReauthenticateRemoveTOTP              ReauthenticationOperation = "remove_totp"
	ReauthenticateRegenerateRecoveryCodes ReauthenticationOperation = "regenerate_recovery_codes"
	ReauthenticateRenamePasskey           ReauthenticationOperation = "rename_passkey"
)

// ReauthenticationRule overrides the recency window and, if set, accepts
// any one of the listed methods. See docs/tenant-security.md for method names.
type ReauthenticationRule struct {
	Window  time.Duration `json:"window,omitempty"`
	Factors []string      `json:"factors"`
}

// BreachFailurePolicy controls what happens when a checker is unavailable.
type BreachFailurePolicy string

const (
	BreachFailClosed        BreachFailurePolicy = "reject"
	BreachFallbackBlocklist BreachFailurePolicy = "blocklist"
)

// Argon2idPolicy controls the cost of new hashes and concurrent password
// hashing. Memory is in KiB. Zero fields inherit.
type Argon2idPolicy struct {
	Memory      uint32 `json:"memory,omitempty"`
	Iterations  uint32 `json:"iterations,omitempty"`
	Parallelism uint8  `json:"parallelism,omitempty"`
	SaltLength  uint32 `json:"salt_length,omitempty"`
	KeyLength   uint32 `json:"key_length,omitempty"`
	Concurrency int    `json:"concurrency,omitempty"`
}

// OAuthLifetimes holds access token, ID token and refresh grant durations.
// Zero fields inherit.
type OAuthLifetimes struct {
	AccessTokenTTL  time.Duration `json:"access_token_ttl,omitempty"`
	IDTokenTTL      time.Duration `json:"id_token_ttl,omitempty"`
	RefreshGrantTTL time.Duration `json:"refresh_grant_ttl,omitempty"`
}

func (p *TenantPolicy) inheritSecurity(d TenantPolicy) {
	p.PasswordMinLength = cmp.Or(p.PasswordMinLength, d.PasswordMinLength)
	p.PasswordLockout = cmp.Or(p.PasswordLockout, d.PasswordLockout)
	p.PasswordFailures = cmp.Or(p.PasswordFailures, d.PasswordFailures)
	p.PasswordFailureWindow = cmp.Or(p.PasswordFailureWindow, d.PasswordFailureWindow)
	p.RequireBreachCheck = cmp.Or(p.RequireBreachCheck, d.RequireBreachCheck)
	p.ResetCompromised = cmp.Or(p.ResetCompromised, d.ResetCompromised)
	p.BreachFailure = cmp.Or(p.BreachFailure, d.BreachFailure)
	p.ReauthenticationWindow = cmp.Or(p.ReauthenticationWindow, d.ReauthenticationWindow)
	p.StepUpAttempts = cmp.Or(p.StepUpAttempts, d.StepUpAttempts)
	p.EmailProofTTL = cmp.Or(p.EmailProofTTL, d.EmailProofTTL)
	p.EmailProofAttempts = cmp.Or(p.EmailProofAttempts, d.EmailProofAttempts)
	p.EmailAddressAttempts = cmp.Or(p.EmailAddressAttempts, d.EmailAddressAttempts)
	p.EmailAddressWindow = cmp.Or(p.EmailAddressWindow, d.EmailAddressWindow)
	p.RememberedDeviceTTL = cmp.Or(p.RememberedDeviceTTL, d.RememberedDeviceTTL)
	p.AccessTokenTTL = cmp.Or(p.AccessTokenTTL, d.AccessTokenTTL)
	p.IDTokenTTL = cmp.Or(p.IDTokenTTL, d.IDTokenTTL)
	p.RefreshGrantTTL = cmp.Or(p.RefreshGrantTTL, d.RefreshGrantTTL)
	p.AuthorizationCodeTTL = cmp.Or(p.AuthorizationCodeTTL, d.AuthorizationCodeTTL)
	p.DeviceCodeTTL = cmp.Or(p.DeviceCodeTTL, d.DeviceCodeTTL)
	p.OAuthClientMaxLifetimes = p.OAuthClientMaxLifetimes.inherit(d.OAuthClientMaxLifetimes)
	p.Argon2id = p.Argon2id.inherit(d.Argon2id)
	p.PasswordWebAuthnUserVerification = cmp.Or(p.PasswordWebAuthnUserVerification, d.PasswordWebAuthnUserVerification)
	p.PasswordWebAuthnDiscoverable = cmp.Or(p.PasswordWebAuthnDiscoverable, d.PasswordWebAuthnDiscoverable)
	if len(d.HTTPRateLimits) != 0 || len(p.HTTPRateLimits) != 0 {
		out := make(map[string]HTTPRateLimit)
		maps.Copy(out, d.HTTPRateLimits)
		for name, rule := range p.HTTPRateLimits {
			old := out[name]
			out[name] = HTTPRateLimit{IP: cmp.Or(rule.IP, old.IP), Account: cmp.Or(rule.Account, old.Account)}
		}
		p.HTTPRateLimits = out
	}
	if len(d.Reauthentication) != 0 || len(p.Reauthentication) != 0 {
		out := make(map[ReauthenticationOperation]ReauthenticationRule)
		maps.Copy(out, d.Reauthentication)
		for op, rule := range p.Reauthentication {
			old := out[op]
			old.Window = cmp.Or(rule.Window, old.Window)
			if rule.Factors != nil {
				old.Factors = rule.Factors
			}
			out[op] = old
		}
		p.Reauthentication = out
	}
}

func (p OAuthLifetimes) inherit(d OAuthLifetimes) OAuthLifetimes {
	return OAuthLifetimes{
		AccessTokenTTL:  cmp.Or(p.AccessTokenTTL, d.AccessTokenTTL),
		IDTokenTTL:      cmp.Or(p.IDTokenTTL, d.IDTokenTTL),
		RefreshGrantTTL: cmp.Or(p.RefreshGrantTTL, d.RefreshGrantTTL),
	}
}

func (p Argon2idPolicy) inherit(d Argon2idPolicy) Argon2idPolicy {
	return Argon2idPolicy{
		Memory: cmp.Or(p.Memory, d.Memory), Iterations: cmp.Or(p.Iterations, d.Iterations),
		Parallelism: cmp.Or(p.Parallelism, d.Parallelism), SaltLength: cmp.Or(p.SaltLength, d.SaltLength),
		KeyLength: cmp.Or(p.KeyLength, d.KeyLength), Concurrency: cmp.Or(p.Concurrency, d.Concurrency),
	}
}

func validateSecurityRules(p tenantPolicy, b SecurityPolicy) error {
	if b.MaxOAuthLifetimes.AccessTokenTTL > maxOAuthTokenTTL || b.MaxOAuthLifetimes.IDTokenTTL > maxOAuthTokenTTL {
		return fmt.Errorf("authent: OAuth access and ID token lifetimes cannot exceed %v", maxOAuthTokenTTL)
	}
	if b.MaxHTTPRateLimit < 0 || b.MaxHTTPRateLimit > math.MaxInt64/3 {
		return fmt.Errorf("authent: invalid deployment HTTP rate limit bound")
	}
	if !boolOverride(p.PasswordLockout, true) && !b.AllowDisablePasswordLockout {
		return fmt.Errorf("authent: disabling password lockout requires operator permission")
	}
	if p.BreachFailure != "" && p.BreachFailure != BreachFailClosed && p.BreachFailure != BreachFallbackBlocklist {
		return fmt.Errorf("authent: invalid breach checker failure policy %q", p.BreachFailure)
	}
	if p.BreachFailure == BreachFallbackBlocklist && !b.AllowBreachBlocklistFallback {
		return fmt.Errorf("authent: breach fallback requires operator permission")
	}
	if (!boolOverride(p.PasswordWebAuthnUserVerification, true) || !boolOverride(p.PasswordWebAuthnDiscoverable, true)) &&
		!b.AllowRelaxedPasswordWebAuthn {
		return fmt.Errorf("authent: relaxed password WebAuthn requires operator permission")
	}
	for name, rule := range p.HTTPRateLimits {
		base, ok := httprate.NamedRule(name)
		if !ok || rule.IP < 0 || rule.IP > cmp.Or(b.MaxHTTPRateLimit, 10000) ||
			rule.Account < 0 || rule.Account > cmp.Or(b.MaxHTTPRateLimit, 10000) ||
			rule.Account != 0 && base.Account == 0 {
			return fmt.Errorf("authent: invalid HTTP rate limit for %q", name)
		}
	}
	for op, rule := range p.Reauthentication {
		switch op {
		case ReauthenticatePassword, ReauthenticateEmail, ReauthenticateFactors,
			ReauthenticateDeleteAccount, ReauthenticateLinkIdentity, ReauthenticateRememberDevice,
			ReauthenticateAddPassword, ReauthenticateEnrollPasskey, ReauthenticateEnrollTOTP,
			ReauthenticateRemovePasskey, ReauthenticateRemoveTOTP, ReauthenticateRegenerateRecoveryCodes,
			ReauthenticateRenamePasskey:
		default:
			return fmt.Errorf("authent: unknown reauthentication operation %q", op)
		}
		if rule.Window != 0 && !validPolicyDuration(rule.Window, cmp.Or(b.MaxReauthenticationWindow, reauthWindow)) {
			return fmt.Errorf("authent: invalid reauthentication window for %q", op)
		}
		if len(rule.Factors) != 0 && !b.AllowReauthenticationFactors {
			return fmt.Errorf("authent: overriding reauthentication factors requires operator permission")
		}
		for _, factor := range rule.Factors {
			switch authn.Method(factor) {
			case authn.MethodPassword, authn.MethodEmail, authn.MethodWebAuthn, authn.MethodTOTP,
				authn.MethodRecovery, authn.MethodSocial, authn.MethodOIDC, authn.MethodRememberedDevice:
			default:
				return fmt.Errorf("authent: unknown reauthentication factor %q", factor)
			}
		}
	}
	return nil
}

func validPolicyDuration(value, maximum time.Duration) bool {
	return value >= time.Second && value <= maximum && value <= (1<<31-1)*time.Second && value%time.Second == 0
}

func cloneReauthentication(in map[ReauthenticationOperation]ReauthenticationRule) map[ReauthenticationOperation]ReauthenticationRule {
	out := maps.Clone(in)
	for op, rule := range out {
		rule.Factors = slices.Clone(rule.Factors)
		out[op] = rule
	}
	return out
}

// HTTPRateLimits returns the effective overrides for a built-in HTTP rate rule.
func (t *Tenant) HTTPRateLimits(rule string) HTTPRateLimit { return t.policy.HTTPRateLimits[rule] }

func (p tenantPolicy) oauthLifetimes() OAuthLifetimes {
	return OAuthLifetimes{p.AccessTokenTTL, p.IDTokenTTL, p.RefreshGrantTTL}
}

func validOAuthLifetimes(p, max OAuthLifetimes) bool {
	valid := func(value, maximum time.Duration) bool {
		return value == 0 || validPolicyDuration(value, maximum)
	}
	return valid(p.AccessTokenTTL, max.AccessTokenTTL) &&
		valid(p.IDTokenTTL, max.IDTokenTTL) && valid(p.RefreshGrantTTL, max.RefreshGrantTTL)
}

func (t *Tenant) oauthClientLifetimes(c registeredClient) OAuthLifetimes {
	p := t.policy
	b := p.OAuthClientMaxLifetimes
	// Clamp explicit saved overrides if the tenant later tightens a bound.
	return OAuthLifetimes{
		AccessTokenTTL:  cmp.Or(min(c.Lifetimes.AccessTokenTTL, b.AccessTokenTTL), p.AccessTokenTTL),
		IDTokenTTL:      cmp.Or(min(c.Lifetimes.IDTokenTTL, b.IDTokenTTL), p.IDTokenTTL),
		RefreshGrantTTL: cmp.Or(min(c.Lifetimes.RefreshGrantTTL, b.RefreshGrantTTL), p.RefreshGrantTTL),
	}
}

func (p tenantPolicy) reauthenticationRule(operation ReauthenticationOperation) ReauthenticationRule {
	rule := p.Reauthentication[operation]
	var group ReauthenticationOperation
	switch operation {
	case ReauthenticateAddPassword:
		group = ReauthenticatePassword
	case ReauthenticateEnrollPasskey, ReauthenticateEnrollTOTP, ReauthenticateRemovePasskey,
		ReauthenticateRemoveTOTP, ReauthenticateRegenerateRecoveryCodes:
		group = ReauthenticateFactors
	default:
		return rule
	}
	parent := p.Reauthentication[group]
	rule.Window = cmp.Or(rule.Window, parent.Window)
	if rule.Factors == nil {
		rule.Factors = parent.Factors
	}
	return rule
}
