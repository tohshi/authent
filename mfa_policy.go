package authent

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/session"
)

type assurance struct {
	primary, second, passkey bool
}

func (a *assurance) add(m authn.Method) {
	switch m {
	case authn.MethodWebAuthn:
		a.passkey = true
	case authn.MethodPassword, authn.MethodEmail, authn.MethodSocial:
		a.primary = true
	case authn.MethodTOTP, authn.MethodRecovery:
		a.second = true
	}
}

func (a assurance) signedIn() bool { return a.primary || a.passkey }
func (a assurance) mfa() bool      { return a.passkey || a.primary && a.second }

func (t *Tenant) addAssurance(a *assurance, method authn.Method, via string) {
	if t.methodAllowed(method) && (via == "" || t.policy.orgs != nil) {
		a.add(method)
	}
}

func (t *Tenant) requireVerifiedSession() bool {
	p := t.settings.Policy
	return p != nil && boolOverride(p.RequireVerifiedEmail, false)
}

// applySessionPolicy also updates the assurance of a saved OAuth session.
func (t *Tenant) applySessionPolicy(s *Session) bool {
	p := t.policy.TenantPolicy
	if len(s.SSO) != 0 && t.policy.orgs == nil && p.OrganizationsEnabled != nil {
		return false
	}
	if s.UnverifiedWebAuthn && (!t.methodAllowed(authn.MethodWebAuthn) ||
		!t.methodAllowed(authn.MethodPassword) || boolOverride(p.PasswordWebAuthnUserVerification, true)) {
		s.AMR = slices.DeleteFunc(slices.Clone(s.AMR), func(v string) bool { return v == amrValues[authn.MethodWebAuthn] })
		s.ACR = acrSingle
	}
	emailDisabled := !t.settings.Passwordless && slices.Contains(s.AMR, amrValues[authn.MethodEmail])
	if !s.UnverifiedWebAuthn && !emailDisabled && !t.policy.requireMFA && boolOverride(p.PasswordEnabled, true) &&
		boolOverride(p.PasskeyEnabled, true) && boolOverride(p.TOTPEnabled, true) {
		return true
	}
	var a assurance
	var methods int
	for m, amr := range amrValues {
		if m != authn.MethodRememberedDevice && t.methodAllowed(m) && slices.Contains(s.AMR, amr) {
			if m == authn.MethodWebAuthn && s.UnverifiedWebAuthn {
				a.second = true
			} else {
				a.add(m)
			}
			methods++
		}
	}
	if !a.signedIn() || t.policy.requireMFA && !a.mfa() {
		return false
	}
	s.ACR = acrSingle
	if t.policy.requireMFA || methods > 1 {
		s.ACR = acrMFA
	}
	return true
}

const mfaEnrollmentKind = "mfa_enrollment"

func (t *Tenant) allowsMFAEnrollmentProof() bool {
	return t.policy.requireMFA || t.settings.AdaptiveMFA == AdaptiveMFAEnforce
}

func (t *Tenant) enrollmentFactors() []FactorKind {
	var factors []FactorKind
	if t.rp != nil {
		factors = append(factors, FactorPasskey)
	}
	if t.policy.totpEnabled {
		factors = append(factors, FactorTOTP)
	}
	return factors
}

// requireEnrollment mails a short-lived, single-use proof after the user
// passes a primary sign-in method. It cannot issue a session.
func (t *Tenant) requireEnrollment(ctx context.Context, subject, returnTo string) (*Result, error) {
	id, err := t.a.core.Identity(ctx, t.id, subject)
	if err != nil {
		return nil, err
	}
	if t.a.mailer == nil || !id.EmailVerified || id.Disabled {
		return nil, reject(ErrForbidden, CodeMFARequired)
	}
	token, expires, err := t.newEnrollmentProof(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := t.sendMail(ctx, Mail{Tenant: t.id, To: id.Email, Kind: MailMFAEnrollment, Token: token, ExpiresAt: expires}); err != nil {
		return nil, err
	}
	return &Result{Next: StepEnrollFactor, Factors: t.enrollmentFactors(), ReturnTo: returnTo}, nil
}

func (t *Tenant) newEnrollmentProof(ctx context.Context, id core.Identity) (string, time.Time, error) {
	expires := t.a.now().Add(t.policy.MFATTL)
	// Bind the proof to the address that actually receives it, even
	// when that address changes concurrently with token issuance.
	token, err := t.putPending(ctx, mfaEnrollmentKind, id.ID, []byte(id.Email), expires)
	if err != nil {
		return "", time.Time{}, err
	}
	if err := t.a.core.IssueToken(ctx, t.id, id.ID, mfaEnrollmentKind, pendingHash(token), expires); err != nil {
		return "", time.Time{}, err
	}
	return token, expires, nil
}

func (t *Tenant) takeEnrollmentProof(ctx context.Context, token string) (core.Identity, error) {
	if err := t.usable(); err != nil {
		return core.Identity{}, err
	}
	if !t.allowsMFAEnrollmentProof() || len(token) != 43 {
		return core.Identity{}, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	p, err := t.takePending(ctx, token, mfaEnrollmentKind)
	if CodeOf(err) == CodeInvalidPending {
		return core.Identity{}, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	if err != nil {
		return core.Identity{}, err
	}
	id, err := t.a.core.ConsumeToken(ctx, t.id, pendingHash(token), mfaEnrollmentKind, t.a.now())
	if errors.Is(err, core.ErrNotFound) {
		return core.Identity{}, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	if err != nil {
		return core.Identity{}, err
	}
	if p.Subject != id.ID || string(p.Data) != id.Email {
		return core.Identity{}, reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	return id, t.enrollmentStillAllowed(ctx, id.ID, id.Email)
}

// enrollmentStillAllowed checks the proof's identity and that the account
// still needs a first enabled second factor.
func (t *Tenant) enrollmentStillAllowed(ctx context.Context, subject, email string) error {
	if !t.allowsMFAEnrollmentProof() || email == "" {
		return reject(ErrUnauthenticated, CodeInvalidPending)
	}
	id, err := t.a.core.Identity(ctx, t.id, subject)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrUnauthenticated, CodeInvalidPending)
	case err != nil:
		return err
	case id.Disabled || !id.EmailVerified || id.Email != email:
		return reject(ErrUnauthenticated, CodeInvalidPending)
	}
	enrolled, err := t.hasSecondFactor(ctx, subject)
	if err != nil {
		return err
	}
	if enrolled {
		return reject(ErrConflict, CodeFactorAlreadyEnrolled)
	}
	return nil
}

func (t *Tenant) recentMFA(factors []session.Factor, cutoff time.Time) bool {
	var a assurance
	for _, f := range factors {
		if !f.Time.Before(cutoff) && t.reauthenticationFactorAllowed(f) {
			t.addAssurance(&a, f.Method, f.Via)
		}
	}
	return a.mfa()
}

func (t *Tenant) enrollmentAuthorized(ctx context.Context, subject, handle, email string) error {
	if email != "" {
		return t.enrollmentStillAllowed(ctx, subject, email)
	}
	return t.enrollingSession(ctx, subject, handle)
}
