package authent

import (
	"context"
	"errors"
	"time"
)

// AdaptiveMFAMode controls per-attempt MFA for password sign-in.
type AdaptiveMFAMode string

const (
	// AdaptiveMFAReportOnly observes whether an attempt would require MFA.
	AdaptiveMFAReportOnly AdaptiveMFAMode = "report_only"
	// AdaptiveMFAEnforce requires MFA for an unrecognized browser.
	AdaptiveMFAEnforce AdaptiveMFAMode = "enforce"
)

// AdaptiveMFAAssessment describes the decision for a password sign-in attempt.
// In report-only mode, RequireMFA describes what enforcement would require.
type AdaptiveMFAAssessment struct {
	Mode AdaptiveMFAMode
	// Reason is recognized_browser, unrecognized_browser, or recognition_unavailable.
	Reason     string
	RequireMFA bool
}

func (a AdaptiveMFAAssessment) enforced() bool {
	return a.Mode == AdaptiveMFAEnforce && a.RequireMFA
}

const browserRecognitionPurpose = "recognize_browser"

func (a *Auth) validateAdaptiveMFA(mode AdaptiveMFAMode, policy tenantPolicy) error {
	switch mode {
	case "":
		return nil
	case AdaptiveMFAReportOnly, AdaptiveMFAEnforce:
	default:
		return errors.New("authent: invalid adaptive MFA mode")
	}
	if len(a.deviceKey) == 0 || !policy.passwordEnabled {
		return errors.New("authent: adaptive MFA requires passwords and Config.RememberDeviceKey")
	}
	if mode == AdaptiveMFAEnforce && !policy.passkeyEnabled && !policy.totpEnabled {
		return errors.New("authent: enforcing adaptive MFA requires passkeys or TOTP")
	}
	return nil
}

// RecognizeBrowser issues a browser recognition token after recent password
// and second-factor authentication. The token is scoped to the tenant and
// account, expires after the tenant's remembered-device lifetime, and follows
// device revocation. The tenant's usual second-factor policy still applies.
func (t *Tenant) RecognizeBrowser(ctx context.Context, sessionToken string) (token string, expiresAt time.Time, err error) {
	if t.settings.AdaptiveMFA == "" {
		return "", time.Time{}, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	return t.browserToken(ctx, sessionToken, browserRecognitionPurpose)
}

func (t *Tenant) assessAdaptiveMFA(ctx context.Context, subject, token string) AdaptiveMFAAssessment {
	mode := t.settings.AdaptiveMFA
	if mode == "" {
		return AdaptiveMFAAssessment{}
	}
	known, err := t.browserTokenValid(ctx, subject, token, browserRecognitionPurpose)
	if err != nil {
		return AdaptiveMFAAssessment{Mode: mode, Reason: "recognition_unavailable", RequireMFA: true}
	}
	if known {
		return AdaptiveMFAAssessment{Mode: mode, Reason: "recognized_browser"}
	}
	return AdaptiveMFAAssessment{Mode: mode, Reason: "unrecognized_browser", RequireMFA: true}
}
