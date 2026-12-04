package authent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/session"
	"github.com/tohshi/authent/internal/webauthn"
	"github.com/tohshi/authent/store"
)

type passkeyAdapter struct{ t *Tenant }

func (a passkeyAdapter) LookupCredential(ctx context.Context, id []byte) (webauthn.Credential, error) {
	c, err := a.t.a.core.Passkey(ctx, a.t.id, id)
	if errors.Is(err, core.ErrNotFound) {
		return c, webauthn.ErrCredentialNotFound
	}
	return c, err
}
func (a passkeyAdapter) UpdateCredential(ctx context.Context, c webauthn.Credential) error {
	return a.t.a.core.UpdatePasskey(ctx, a.t.id, c)
}

// PasskeyRegistration gives the browser creation options and a pending ID.
type PasskeyRegistration struct {
	Pending string                   `json:"pending"`
	Options webauthn.CreationOptions `json:"options"`
}

// BeginPasskeyRegistration starts enrollment for a signed-in user. The
// session must meet the tenant recency and factor requirements; otherwise it fails with
// CodeReauthenticationRequired.
func (t *Tenant) BeginPasskeyRegistration(ctx context.Context, sessionToken string) (*PasskeyRegistration, error) {
	o := t.observe(OpBeginPasskeyRegistration)
	out, err := t.beginPasskeyRegistration(ctx, sessionToken)
	return out, o.done(ctx, "", err)
}

func (t *Tenant) beginPasskeyRegistration(ctx context.Context, sessionToken string) (*PasskeyRegistration, error) {
	if t.rp == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	s, st, err := t.recentSessionState(ctx, sessionToken, ReauthenticateEnrollPasskey)
	if err != nil {
		return nil, err
	}
	return t.startPasskeyRegistration(ctx, s.Subject, st.Handle(), "")
}

// BeginMFAPasskey starts passkey enrollment with the token from
// MailMFAEnrollment. After FinishPasskeyRegistration, sign in again.
func (t *Tenant) BeginMFAPasskey(ctx context.Context, token string) (*PasskeyRegistration, error) {
	o := t.observe(OpBeginPasskeyRegistration)
	if t.rp == nil {
		return nil, o.done(ctx, "", reject(ErrInvalidInput, CodeMethodDisabled))
	}
	id, err := t.takeEnrollmentProof(ctx, token)
	if err != nil {
		return nil, o.done(ctx, "", err)
	}
	out, err := t.startPasskeyRegistration(ctx, id.ID, "", id.Email)
	return out, o.done(ctx, id.ID, err)
}

func (t *Tenant) startPasskeyRegistration(ctx context.Context, subject, sessionHandle, proofEmail string) (*PasskeyRegistration, error) {
	user, err := t.a.core.Identity(ctx, t.id, subject)
	if err != nil {
		return nil, err
	}
	creds, err := t.a.core.ListPasskeys(ctx, t.id, subject)
	if err != nil {
		return nil, err
	}
	var handle []byte
	if len(creds) > 0 {
		handle = creds[0].UserHandle
	} else {
		handle, err = webauthn.NewUserHandle()
		if err != nil {
			return nil, err
		}
	}
	rp := t.rp
	if t.passwordRP != nil {
		_, err := t.a.core.Password(ctx, t.id, subject)
		switch {
		case err == nil:
			rp = t.passwordRP
		case !errors.Is(err, core.ErrNotFound):
			return nil, err
		}
	}
	opts, ch, err := rp.BeginRegistration(webauthn.User{Subject: subject, Handle: handle, Name: user.Email, DisplayName: user.Email}, creds)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(passkeyRegistrationState{
		Challenge: ch, Session: sessionHandle, Email: proofEmail,
		OptionalDiscovery:    !opts.AuthenticatorSelection.RequireResidentKey,
		OptionalVerification: opts.AuthenticatorSelection.UserVerification != webauthn.UserVerificationRequired,
	})
	if err != nil {
		return nil, err
	}
	pending, err := t.putPending(ctx, "passkey_register", subject, data, ch.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return &PasskeyRegistration{Pending: pending, Options: opts}, nil
}

// passkeyRegistrationState is the pending data of a passkey registration.
type passkeyRegistrationState struct {
	Challenge webauthn.Challenge `json:"challenge"`
	// Session is the handle of the session that began the registration.
	Session              string `json:"session"`
	Email                string `json:"email,omitempty"`
	OptionalDiscovery    bool   `json:"optional_discovery,omitempty"`
	OptionalVerification bool   `json:"optional_verification,omitempty"`
}

// FinishPasskeyRegistration verifies the browser response and stores the
// credential for future sign-ins, with name, which the user chooses to
// tell their passkeys apart and may leave empty (see RenamePasskey). The
// session that began the registration must still be valid; once it has
// ended, the registration fails with CodeInvalidPending. With a Mailer,
// the user gets a MailFactorAdded notice.
func (t *Tenant) FinishPasskeyRegistration(ctx context.Context, pending string, response []byte, name string) error {
	o := t.observe(OpRegisterPasskey)
	return o.done(ctx, "", t.finishPasskeyRegistration(ctx, pending, response, name))
}

func (t *Tenant) finishPasskeyRegistration(ctx context.Context, pending string, response []byte, name string) error {
	if err := t.usable(); err != nil {
		return err
	}
	if t.rp == nil {
		return reject(ErrInvalidInput, CodeMethodDisabled)
	}
	if err := checkPasskeyName(name); err != nil {
		return err
	}
	p, err := t.takePending(ctx, pending, "passkey_register")
	if err != nil {
		return err
	}
	var state passkeyRegistrationState
	if err = json.Unmarshal(p.Data, &state); err != nil {
		return err
	}
	ch := state.Challenge
	if ch.Subject != p.Subject {
		return reject(ErrUnauthenticated, CodeInvalidPending)
	}
	if err := t.enrollmentAuthorized(ctx, p.Subject, state.Session, state.Email); err != nil {
		return err
	}
	switch id, err := t.a.core.Identity(ctx, t.id, p.Subject); {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrUnauthenticated, CodeInvalidPending)
	case err != nil:
		return err
	case id.Disabled || t.requireVerifiedSession() && !id.EmailVerified:
		return reject(ErrUnauthenticated, CodeInvalidSession)
	}
	rp := t.rp
	if state.OptionalDiscovery && (t.passwordRP == nil || boolOverride(t.policy.PasswordWebAuthnDiscoverable, true)) {
		return reject(ErrUnauthenticated, CodeInvalidPending)
	}
	if state.OptionalVerification && t.passwordRP != nil {
		rp = t.passwordRP
	}
	reg, err := rp.FinishRegistration(ctx, ch, response)
	switch {
	case errors.Is(err, webauthn.ErrCredentialExists):
		return reject(ErrConflict, CodeFactorAlreadyEnrolled)
	case errors.Is(err, webauthn.ErrVerificationFailed):
		return reject(ErrUnauthenticated, CodeInvalidCredentials)
	case err != nil:
		return err
	}
	reg.Credential.DiscoverabilityOptional = state.OptionalDiscovery
	reg.Credential.Name, reg.Credential.CreatedAt = name, t.a.now()
	switch err := t.a.core.SavePasskey(ctx, t.id, reg.Credential); {
	case errors.Is(err, core.ErrExists):
		// The credential is registered, or another registration of
		// the user finished first with a different user handle.
		return reject(ErrConflict, CodeFactorAlreadyEnrolled)
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrUnauthenticated, CodeInvalidPending)
	case err != nil:
		return fmt.Errorf("authent: saving passkey: %w", err)
	}
	if err := t.revokeAll(ctx, p.Subject); err != nil {
		return fmt.Errorf("authent: revoking sessions after passkey enrollment: %w", err)
	}
	t.notify(ctx, p.Subject, "", MailFactorAdded, FactorPasskey)
	return nil
}

// PasskeyOptionsRequest starts a discoverable login when empty, a second
// factor with Pending, or step-up with SessionToken.
type PasskeyOptionsRequest struct {
	Pending      string
	SessionToken string
}

// PasskeyOptions carries request options and a single-use challenge ID.
type PasskeyOptions struct {
	Pending string                  `json:"pending"`
	Options webauthn.RequestOptions `json:"options"`
}
type passkeyLoginState struct {
	Challenge            webauthn.Challenge
	MFA                  string
	StepUp               bool
	PasswordSignIn       bool `json:",omitempty"`
	OptionalVerification bool `json:",omitempty"`
}

func (t *Tenant) PasskeyOptions(ctx context.Context, in PasskeyOptionsRequest) (*PasskeyOptions, error) {
	if err := t.usable(); err != nil {
		return nil, err
	}
	if t.rp == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	var opts webauthn.RequestOptions
	var passwordSignIn bool
	var ch webauthn.Challenge
	var err error
	switch {
	case in.SessionToken != "":
		if in.Pending != "" {
			return nil, reject(ErrInvalidInput, CodeInvalidRequest)
		}
		s, e := t.Session(ctx, in.SessionToken)
		if e != nil {
			return nil, e
		}
		creds, e := t.a.core.ListPasskeys(ctx, t.id, s.Subject)
		if e != nil {
			return nil, e
		}
		if len(creds) == 0 {
			return nil, reject(ErrInvalidInput, CodeMethodDisabled)
		}
		opts, ch, err = t.rp.BeginLogin(creds)
	case in.Pending != "":
		if len(in.Pending) != 43 {
			return nil, reject(ErrUnauthenticated, CodeInvalidPending)
		}
		p, e := t.a.pending.PeekPending(ctx, t.id, pendingHash(in.Pending))
		if errors.Is(e, store.ErrNotFound) {
			return nil, reject(ErrUnauthenticated, CodeInvalidPending)
		}
		if e != nil {
			return nil, e
		}
		if p.Kind != "mfa" || !p.ExpiresAt.After(t.a.now()) {
			return nil, reject(ErrUnauthenticated, CodeInvalidPending)
		}
		_, mfa, e := t.decodeMFA(p)
		if e != nil {
			return nil, e
		}
		passwordSignIn = mfa.PasswordSignIn
		creds, e := t.a.core.ListPasskeys(ctx, t.id, p.Subject)
		if e != nil {
			return nil, e
		}
		rp := t.rp
		if passwordSignIn {
			if boolOverride(t.policy.PasswordWebAuthnDiscoverable, true) {
				creds = slices.DeleteFunc(creds, func(c webauthn.Credential) bool { return c.DiscoverabilityOptional })
			}
			if t.passwordRP != nil {
				rp = t.passwordRP
			}
		}
		if len(creds) == 0 {
			return nil, reject(ErrInvalidInput, CodeMethodDisabled)
		}
		opts, ch, err = rp.BeginLogin(creds)
	default:
		opts, ch, err = t.rp.BeginDiscoverableLogin()
	}
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(passkeyLoginState{
		Challenge: ch, MFA: in.Pending, StepUp: in.SessionToken != "",
		PasswordSignIn:       passwordSignIn,
		OptionalVerification: opts.UserVerification != webauthn.UserVerificationRequired,
	})
	if err != nil {
		return nil, err
	}
	pending, err := t.putPending(ctx, "passkey_login", ch.Subject, raw, ch.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return &PasskeyOptions{Pending: pending, Options: opts}, nil
}

// PasskeyAssertion is the browser response to PasskeyOptions.
type PasskeyAssertion struct {
	Pending  string
	Response []byte
}

func (PasskeyAssertion) credential() {}
func (t *Tenant) signInPasskey(ctx context.Context, c PasskeyAssertion) (*Result, string, error) {
	return t.finishPasskey(ctx, c, "", "")
}
func (t *Tenant) finishPasskey(ctx context.Context, c PasskeyAssertion, expectedMFA, stepUpToken string) (*Result, string, error) {
	if t.rp == nil {
		return nil, "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	p, err := t.takePending(ctx, c.Pending, "passkey_login")
	if err != nil {
		return nil, "", err
	}
	var state passkeyLoginState
	if err = json.Unmarshal(p.Data, &state); err != nil {
		return nil, "", err
	}
	if state.MFA != expectedMFA || state.StepUp != (stepUpToken != "") {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidPending)
	}
	if stepUpToken != "" {
		s, err := t.Session(ctx, stepUpToken)
		if err != nil {
			return nil, "", err
		}
		if s.Subject != state.Challenge.Subject {
			return nil, "", reject(ErrUnauthenticated, CodeInvalidCredentials)
		}
	}
	rp := t.rp
	if state.PasswordSignIn && state.OptionalVerification && t.passwordRP != nil {
		rp = t.passwordRP
	}
	login, err := rp.FinishLogin(ctx, state.Challenge, c.Response)
	if errors.Is(err, webauthn.ErrVerificationFailed) {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	if err != nil {
		return nil, "", err
	}
	if state.PasswordSignIn && login.Credential.DiscoverabilityOptional && boolOverride(t.policy.PasswordWebAuthnDiscoverable, true) {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	id, err := t.a.core.Identity(ctx, t.id, login.Principal.Subject)
	if errors.Is(err, core.ErrNotFound) {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	if err != nil {
		return nil, "", err
	}
	if id.Disabled || t.policy.verifiedEmail && !id.EmailVerified {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	if stepUpToken != "" {
		newToken, s, err := t.sessions.StepUp(ctx, stepUpToken, login.Principal)
		switch {
		case errors.Is(err, session.ErrInvalidSession):
			return nil, "", reject(ErrUnauthenticated, CodeInvalidSession)
		case err != nil:
			return nil, "", fmt.Errorf("authent: stepping up session: %w", err)
		}
		return &Result{Next: StepDone, Session: &IssuedSession{Token: newToken, ExpiresAt: s.CreatedAt().Add(t.absolute)}}, id.ID, nil
	}
	if expectedMFA == "" {
		if err := t.beforeSignIn(ctx, id.ID, authn.MethodWebAuthn); err != nil {
			return nil, "", err
		}
	}
	principals := []authn.Principal{login.Principal}
	var returnTo string
	if expectedMFA != "" {
		subject, mfa, err := t.takeMFA(ctx, expectedMFA)
		if err != nil {
			return nil, "", err
		}
		if subject != id.ID || state.PasswordSignIn != mfa.PasswordSignIn {
			return nil, "", reject(ErrUnauthenticated, CodeInvalidCredentials)
		}
		if err := t.finishMFA(ctx, id.ID, mfa); err != nil {
			return nil, "", err
		}
		principals = append([]authn.Principal{{Subject: id.ID, Method: mfa.Method, AuthTime: t.a.now(), Via: mfa.Via}}, principals...)
		returnTo = mfa.ReturnTo
	}
	token, s, err := t.startSession(ctx, principals...)
	if err != nil {
		return nil, "", fmt.Errorf("authent: creating passkey session: %w", err)
	}
	return &Result{Next: StepDone, Session: &IssuedSession{Token: token, ExpiresAt: s.CreatedAt().Add(t.absolute)}, ReturnTo: returnTo}, id.ID, nil
}
