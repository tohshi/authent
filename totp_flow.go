package authent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/store"
)

const pendingTTL = 5 * time.Minute

func pendingHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
func (t *Tenant) newPending(ctx context.Context, kind, subject string, data []byte) (string, error) {
	return t.putPending(ctx, kind, subject, data, t.a.now().Add(pendingTTL))
}

func (t *Tenant) putPending(ctx context.Context, kind, subject string, data []byte, expires time.Time) (string, error) {
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	err = t.a.pending.PutPending(ctx, t.id, pendingHash(token), store.Pending{Kind: kind, Subject: subject, Data: data, ExpiresAt: expires})
	if err != nil {
		return "", fmt.Errorf("authent: storing pending flow: %w", err)
	}
	return token, nil
}
func (t *Tenant) takePending(ctx context.Context, token, kind string) (store.Pending, error) {
	if len(token) != 43 {
		return store.Pending{}, reject(ErrUnauthenticated, CodeInvalidPending)
	}
	p, err := t.a.pending.TakePending(ctx, t.id, pendingHash(token))
	if errors.Is(err, store.ErrNotFound) {
		return store.Pending{}, reject(ErrUnauthenticated, CodeInvalidPending)
	}
	if err != nil {
		return store.Pending{}, fmt.Errorf("authent: consuming pending flow: %w", err)
	}
	if p.Kind != kind || !p.ExpiresAt.After(t.a.now()) {
		return store.Pending{}, reject(ErrUnauthenticated, CodeInvalidPending)
	}
	return p, nil
}

type mfaState struct {
	Method         authn.Method `json:"method"`
	ReturnTo       string       `json:"return_to,omitempty"`
	PasswordSignIn bool         `json:"password_sign_in,omitempty"`
	// CredentialBinding identifies the credential accepted before a custom challenge.
	CredentialBinding *credentialBinding `json:"credential_binding,omitempty"`
	// Link is an account that a social login links to the subject
	// once the second factor succeeds.
	Link *mfaLink `json:"link,omitempty"`
	// Via is the organization whose provider passed the first factor.
	Via string `json:"via,omitempty"`
	// Tokens are the provider's tokens to store once the second factor
	// succeeds.
	Tokens *sealedTokens `json:"tokens,omitempty"`
}

type mfaLink struct {
	Issuer  string `json:"iss"`
	Subject string `json:"sub"`
	Created int64  `json:"created"`
}

func (t *Tenant) newMFAPending(ctx context.Context, subject string, state mfaState) (string, error) {
	// Keep the method-only format for requests without a return URL.
	data := []byte(state.Method)
	if state.PasswordSignIn || state.ReturnTo != "" || state.Link != nil || state.Via != "" || state.Tokens != nil {
		var err error
		data, err = json.Marshal(state)
		if err != nil {
			return "", fmt.Errorf("authent: encoding MFA state: %w", err)
		}
	}
	return t.putPending(ctx, "mfa", subject, data, t.a.now().Add(t.policy.MFATTL))
}

func (t *Tenant) takeMFA(ctx context.Context, pending string) (string, mfaState, error) {
	p, err := t.takePending(ctx, pending, "mfa")
	if err != nil {
		return "", mfaState{}, err
	}
	return t.decodeMFA(p)
}

func (t *Tenant) decodeMFA(p store.Pending) (string, mfaState, error) {
	method := authn.Method(p.Data)
	if method == authn.MethodPassword || method == authn.MethodSocial || method == authn.MethodEmail {
		if !t.methodAllowed(method) {
			return "", mfaState{}, reject(ErrUnauthenticated, CodeInvalidPending)
		}
		return p.Subject, mfaState{Method: method}, nil
	}
	var state mfaState
	if err := json.Unmarshal(p.Data, &state); err != nil {
		return "", mfaState{}, fmt.Errorf("authent: decoding MFA state: %w", err)
	}
	valid := state.Method == authn.MethodSocial && !state.PasswordSignIn && state.CredentialBinding == nil &&
		(state.Link == nil || state.Link.Issuer != "" && state.Link.Subject != "") ||
		state.Method == authn.MethodPassword && state.PasswordSignIn &&
			state.Link == nil && state.Tokens == nil && state.Via == ""
	if !valid {
		return "", mfaState{}, errors.New("authent: invalid MFA state")
	}
	if !t.methodAllowed(state.Method) || state.Via != "" && t.policy.orgs == nil {
		return "", mfaState{}, reject(ErrUnauthenticated, CodeInvalidPending)
	}
	if _, err := t.checkReturnTo(state.ReturnTo); err != nil {
		return "", mfaState{}, err
	}
	return p.Subject, state, nil
}

// TOTPEnrollment is the secret shown once to an authenticator app.
type TOTPEnrollment struct {
	Pending string `json:"pending"`
	URI     string `json:"uri"`
	Secret  string `json:"secret"`
}

// BeginTOTP starts enrollment for a signed-in user. ConfirmTOTP must be
// called with a fresh code before the key becomes active. The session must
// have authenticated within the last 10 minutes, with a passkey if the
// user has one; otherwise it fails with CodeReauthenticationRequired.
func (t *Tenant) BeginTOTP(ctx context.Context, sessionToken string) (*TOTPEnrollment, error) {
	o := t.observe(OpBeginTOTP)
	out, err := t.beginTOTP(ctx, sessionToken)
	return out, o.done(ctx, "", err)
}

func (t *Tenant) beginTOTP(ctx context.Context, sessionToken string) (*TOTPEnrollment, error) {
	if !t.policy.totpEnabled {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	s, st, err := t.recentSessionState(ctx, sessionToken, ReauthenticateEnrollTOTP)
	if err != nil {
		return nil, err
	}
	return t.startTOTPEnrollment(ctx, s.Subject, st.Handle(), "")
}

// BeginMFATOTP starts TOTP enrollment with the token from MailMFAEnrollment.
// After ConfirmTOTP succeeds, sign in again with the new factor.
func (t *Tenant) BeginMFATOTP(ctx context.Context, token string) (*TOTPEnrollment, error) {
	o := t.observe(OpBeginTOTP)
	if !t.policy.totpEnabled {
		return nil, o.done(ctx, "", reject(ErrInvalidInput, CodeMethodDisabled))
	}
	id, err := t.takeEnrollmentProof(ctx, token)
	if err != nil {
		return nil, o.done(ctx, "", err)
	}
	out, err := t.startTOTPEnrollment(ctx, id.ID, "", id.Email)
	return out, o.done(ctx, id.ID, err)
}

func (t *Tenant) startTOTPEnrollment(ctx context.Context, subject, sessionHandle, proofEmail string) (*TOTPEnrollment, error) {
	if _, err := t.a.core.TOTP(ctx, t.id, subject); err == nil {
		return nil, reject(ErrConflict, CodeFactorAlreadyEnrolled)
	} else if !errors.Is(err, core.ErrNotFound) {
		return nil, err
	}
	id, err := t.a.core.Identity(ctx, t.id, subject)
	if err != nil {
		return nil, err
	}
	key, err := totp.GenerateKey()
	if err != nil {
		return nil, err
	}
	uri, err := key.URI(t.totpIssuer, id.Email)
	if err != nil {
		return nil, err
	}
	sealed, err := t.sealTOTP(key, purposeTOTPEnrollment, subject)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(totpEnrollmentState{Key: sealed, Session: sessionHandle, Email: proofEmail})
	if err != nil {
		return nil, fmt.Errorf("authent: encoding TOTP enrollment: %w", err)
	}
	pending, err := t.putPending(ctx, "enroll_totp", subject, data, t.a.now().Add(t.policy.MFATTL))
	if err != nil {
		return nil, err
	}
	return &TOTPEnrollment{Pending: pending, URI: uri, Secret: key.EncodedSecret()}, nil
}

// totpEnrollmentState is the pending data of a TOTP enrollment.
type totpEnrollmentState struct {
	// Key is the sealed key that waits for its confirmation code.
	Key []byte `json:"key"`
	// Session is the handle of the session that began the enrollment.
	Session string `json:"session"`
	Email   string `json:"email,omitempty"`
}

// ConfirmTOTP activates a key and returns ten recovery codes, which must
// be shown once and stored by the user. The session that began the
// enrollment must still be valid; once it has ended, for example by
// signing out or RevokeSessions, the enrollment fails with
// CodeInvalidPending.
func (t *Tenant) ConfirmTOTP(ctx context.Context, pending, code string) ([]string, error) {
	o := t.observe(OpConfirmTOTP)
	out, err := t.confirmTOTP(ctx, pending, code)
	return out, o.done(ctx, "", err)
}

func (t *Tenant) confirmTOTP(ctx context.Context, pending, code string) ([]string, error) {
	if err := t.usable(); err != nil {
		return nil, err
	}
	if !t.policy.totpEnabled {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	p, err := t.takePending(ctx, pending, "enroll_totp")
	if err != nil {
		return nil, err
	}
	var state totpEnrollmentState
	if err := json.Unmarshal(p.Data, &state); err != nil {
		return nil, fmt.Errorf("authent: decoding TOTP enrollment: %w", err)
	}
	if err := t.enrollmentAuthorized(ctx, p.Subject, state.Session, state.Email); err != nil {
		return nil, err
	}
	key, err := t.openTOTP(state.Key, purposeTOTPEnrollment, p.Subject)
	if err != nil {
		return nil, fmt.Errorf("authent: pending TOTP key: %w", err)
	}
	counter, err := key.Verify(code, t.a.now(), totp.DefaultSkew)
	if errors.Is(err, totp.ErrInvalidCode) {
		return nil, reject(ErrUnauthenticated, CodeInvalidSecondFactor)
	}
	if err != nil {
		return nil, err
	}
	id, err := t.a.core.Identity(ctx, t.id, p.Subject)
	if err != nil {
		return nil, err
	}
	if id.Disabled || t.requireVerifiedSession() && !id.EmailVerified {
		return nil, reject(ErrUnauthenticated, CodeInvalidSession)
	}
	codes, hashes, err := totp.GenerateRecoveryCodes(10)
	if err != nil {
		return nil, err
	}
	sealed, err := t.sealTOTP(key, purposeTOTP, p.Subject)
	if err != nil {
		return nil, err
	}
	if err = t.a.core.EnrollTOTP(ctx, t.id, p.Subject, core.TOTP{Secret: sealed, LastCounter: counter}, hashes); err != nil {
		if errors.Is(err, core.ErrExists) {
			return nil, reject(ErrConflict, CodeFactorAlreadyEnrolled)
		}
		return nil, err
	}
	if err = t.revokeAll(ctx, p.Subject); err != nil {
		return nil, fmt.Errorf("authent: revoking sessions after TOTP enrollment: %w", err)
	}
	t.notify(ctx, p.Subject, "", MailFactorAdded, FactorTOTP)
	return codes, nil
}

// enrollingSession checks that the session with handle, which began an
// enrollment of subject, has not ended since, so that revoking a session
// also stops the enrollments it began.
func (t *Tenant) enrollingSession(ctx context.Context, subject, handle string) error {
	s, err := t.sessions.ByHandle(ctx, subject, handle)
	if err != nil {
		return fmt.Errorf("authent: checking enrolling session: %w", err)
	}
	if s != nil {
		current := t.describeSession(s)
		if t.applySessionPolicy(&current) {
			return nil
		}
	}
	return reject(ErrUnauthenticated, CodeInvalidPending)
}

type totpAdapter struct{ t *Tenant }

func (a totpAdapter) LookupCredential(ctx context.Context, subject string) (totp.Credential, error) {
	c, err := a.t.a.core.TOTP(ctx, a.t.id, subject)
	if errors.Is(err, core.ErrNotFound) {
		return totp.Credential{}, totp.ErrNotEnrolled
	}
	if err != nil {
		return totp.Credential{}, err
	}
	key, err := a.t.openTOTP(c.Secret, purposeTOTP, subject)
	if err != nil {
		return totp.Credential{}, fmt.Errorf("authent: TOTP key of user %q: %w", subject, err)
	}
	return totp.Credential{Subject: subject, Key: key, LastCounter: c.LastCounter}, nil
}

// The purposes of sealed TOTP keys: an enrolled key, and one that waits
// for its confirmation code in a pending flow.
const (
	purposeTOTP           = "totp"
	purposeTOTPEnrollment = "totp_enrollment"
)

// sealTOTP seals key for the user subject of the tenant.
func (t *Tenant) sealTOTP(key totp.Key, purpose, subject string) ([]byte, error) {
	raw, err := totp.EncodeKey(key)
	if err != nil {
		return nil, err
	}
	sealed, err := t.a.secrets.Seal(raw, secretAAD(purpose, t.id, subject))
	if err != nil {
		return nil, fmt.Errorf("authent: sealing TOTP key: %w", err)
	}
	return sealed, nil
}

func (t *Tenant) openTOTP(sealed []byte, purpose, subject string) (totp.Key, error) {
	raw, err := t.a.secrets.Open(sealed, secretAAD(purpose, t.id, subject))
	if err != nil {
		return totp.Key{}, err
	}
	return totp.DecodeKey(raw)
}
func (a totpAdapter) AdvanceCounter(ctx context.Context, subject string, counter uint64) error {
	return a.t.a.core.AdvanceTOTP(ctx, a.t.id, subject, counter)
}
func (a totpAdapter) ConsumeRecoveryCode(ctx context.Context, subject string, h totp.RecoveryCodeHash) error {
	return a.t.a.core.ConsumeRecovery(ctx, a.t.id, subject, h)
}

// Continue resumes a pending sign-in or password reset with a second
// factor or the response to an application sign-in challenge.
func (t *Tenant) Continue(ctx context.Context, pending string, c Credential) (*Result, error) {
	o := t.observe(OpContinue)
	if err := t.usable(); err != nil {
		return nil, o.signInResult(ctx, nil, "", err)
	}
	var res *Result
	var subject string
	var err error
	if response, ok := c.(SignInChallengeResponse); ok {
		res, subject, err = t.continueSignInChallenge(ctx, pending, response, o)
	} else {
		res, subject, err = t.continueMFA(ctx, pending, c)
	}
	if err != nil {
		subject = ""
	}
	return res, o.signInResult(ctx, res, subject, err)
}

func (t *Tenant) continueMFA(ctx context.Context, pending string, c Credential) (*Result, string, error) {
	if assertion, ok := c.(PasskeyAssertion); ok {
		if pending == "" {
			return nil, "", reject(ErrUnauthenticated, CodeInvalidPending)
		}
		return t.finishPasskey(ctx, assertion, pending, "")
	}
	if !t.policy.totpEnabled {
		return nil, "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	subject, state, err := t.takeMFA(ctx, pending)
	if err != nil {
		return nil, "", err
	}
	id, err := t.a.core.Identity(ctx, t.id, subject)
	if errors.Is(err, core.ErrNotFound) {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	if err != nil {
		return nil, "", err
	}
	if id.Disabled || t.policy.verifiedEmail && !id.EmailVerified {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	adapter := totpAdapter{t}
	var principal authn.Principal
	switch c := c.(type) {
	case TOTPCode:
		a, err := totp.NewAuthenticator(adapter, totp.WithClock(t.a.now))
		if err != nil {
			return nil, "", err
		}
		principal, err = a.Authenticate(ctx, subject, string(c))
		if errors.Is(err, totp.ErrInvalidCode) || errors.Is(err, totp.ErrNotEnrolled) {
			return nil, "", reject(ErrUnauthenticated, CodeInvalidSecondFactor)
		}
		if err != nil {
			return nil, "", err
		}
	case RecoveryCode:
		a, err := totp.NewRecoveryAuthenticator(adapter)
		if err != nil {
			return nil, "", err
		}
		principal, err = a.Authenticate(ctx, subject, string(c))
		if errors.Is(err, totp.ErrInvalidRecoveryCode) {
			return nil, "", reject(ErrUnauthenticated, CodeInvalidSecondFactor)
		}
		if err != nil {
			return nil, "", err
		}
	default:
		return nil, "", reject(ErrInvalidInput, CodeInvalidRequest)
	}
	if err := t.finishMFA(ctx, subject, state); err != nil {
		return nil, "", err
	}
	now := t.a.now()
	principal.AuthTime = now
	token, s, err := t.startSession(ctx, authn.Principal{Subject: subject, Method: state.Method, AuthTime: now, Via: state.Via}, principal)
	if err != nil {
		return nil, "", fmt.Errorf("authent: creating MFA session: %w", err)
	}
	return &Result{Next: StepDone, Session: &IssuedSession{Token: token, ExpiresAt: s.CreatedAt().Add(t.absolute)}, ReturnTo: state.ReturnTo}, subject, nil
}

// finishMFA checks the original password binding or saves the linked
// account and tokens that an external provider brought.
func (t *Tenant) finishMFA(ctx context.Context, subject string, state mfaState) error {
	if state.CredentialBinding != nil {
		return t.checkCredentialBinding(ctx, subject, *state.CredentialBinding)
	}
	if state.Link != nil {
		l := core.Link{Issuer: state.Link.Issuer, Subject: state.Link.Subject, CreatedAt: time.Unix(0, state.Link.Created)}
		if err := t.addSocialLink(ctx, subject, l); err != nil {
			return err
		}
	}
	return t.saveProviderTokens(ctx, subject, state.Tokens)
}
