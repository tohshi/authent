package authent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/session"
)

// Session is a signed-in user's session.
type Session struct {
	// ID identifies the session without revealing its token. It is
	// random, created with the session, and stays the same when the token
	// is rotated, as by StepUp. ID tokens carry it as the "sid" claim.
	ID      string
	Tenant  string
	Subject string
	// Organization is the explicit organization selected at sign-in, if any.
	Organization string `json:"organization,omitempty"`
	// AuthTime is when the user last authenticated in this session.
	AuthTime time.Time
	// AMR lists the authentication methods the user passed in this
	// session, as the values of RFC 8176, such as "pwd", and "fed" for
	// a social login provider.
	AMR []string
	// UnverifiedWebAuthn identifies WebAuthn used as a possession factor only.
	UnverifiedWebAuthn bool `json:"unverified_webauthn,omitempty"`
	// ACR is "urn:authent:acr:mfa" for MFA assurance and
	// "urn:authent:acr:single" otherwise. A user-verified passkey
	// satisfies MFA on tenants that require it.
	ACR string
	// SSO lists the organizations whose provider signed the user in, in
	// this session.
	SSO       []string
	CreatedAt time.Time
	// ExpiresAt is when the session ends at the latest.
	ExpiresAt time.Time
	// LastUsedAt is when the session was last used, to within a minute:
	// a use is recorded when the previous one is a minute old or more.
	LastUsedAt time.Time
	// IP and UserAgent are of the request that created the session or
	// last recorded its use, if the request had a ClientInfo.
	IP        string
	UserAgent string
	// Current reports, in the list of Tenant.Sessions, whether this is
	// the session of the token that asked for the list.
	Current bool
}

const (
	acrSingle = "urn:authent:acr:single"
	acrMFA    = "urn:authent:acr:mfa"
)

// amrValues maps methods to the values of RFC 8176.
var amrValues = map[authn.Method]string{
	authn.MethodPassword:         "pwd",
	authn.MethodRememberedDevice: "remembered_device",
	authn.MethodEmail:            "email",
	authn.MethodTOTP:             "otp",
	authn.MethodRecovery:         "rcc",
	authn.MethodWebAuthn:         "hwk",
	// Not in RFC 8176; Microsoft Entra ID uses it for federated sign-in.
	authn.MethodSocial: "fed",
}

// Session returns the session for token. A token that is malformed,
// unknown or expired, or whose user no longer exists or is disabled, fails
// with CodeInvalidSession. Using a session extends its idle timeout.
func (t *Tenant) Session(ctx context.Context, token string) (*Session, error) {
	o := t.observe(OpSession)
	s, err := t.session(ctx, token, o)
	subject := ""
	if s != nil {
		subject = s.Subject
	}
	return s, o.done(ctx, subject, err)
}

func (t *Tenant) session(ctx context.Context, token string, o *observation) (*Session, error) {
	out, _, err := t.sessionState(ctx, token, o)
	return out, err
}

// sessionState is session that also returns the stored session, for the
// factor times that Session does not expose.
func (t *Tenant) sessionState(ctx context.Context, token string, o *observation) (*Session, *session.Session, error) {
	if err := t.usable(); err != nil {
		return nil, nil, err
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidSession)
	s, err := t.sessions.Get(ctx, token)
	switch {
	case errors.Is(err, session.ErrInvalidSession):
		return nil, nil, invalid
	case err != nil:
		return nil, nil, fmt.Errorf("authent: loading session: %w", err)
	}
	id, err := t.a.core.Identity(ctx, t.id, s.Subject())
	switch {
	case errors.Is(err, core.ErrNotFound):
		// The user was deleted; the session can never become valid again.
		if err := t.sessions.Destroy(ctx, token); err != nil {
			return nil, nil, fmt.Errorf("authent: ending session of deleted user: %w", err)
		}
		o.code = CodeUnknownUser
		return nil, nil, invalid
	case err != nil:
		return nil, nil, fmt.Errorf("authent: loading user of session: %w", err)
	case id.Disabled:
		o.code = CodeAccountDisabled
		return nil, nil, invalid
	}
	out := t.describeSession(s)
	if !t.applySessionPolicy(&out) || t.requireVerifiedSession() && !id.EmailVerified {
		return nil, nil, invalid
	}
	return &out, s, nil
}

func (t *Tenant) describeSession(s *session.Session) Session {
	client := s.Client()
	out := Session{
		ID:           s.ID(),
		Tenant:       t.id,
		Subject:      s.Subject(),
		Organization: s.Organization(),
		AuthTime:     s.Principal().AuthTime,
		CreatedAt:    s.CreatedAt(),
		ExpiresAt:    s.CreatedAt().Add(t.absolute),
		LastUsedAt:   s.LastSeenAt(),
		IP:           client.IP,
		UserAgent:    client.UserAgent,
	}
	var methods int
	var a assurance
	for _, f := range s.Factors() {
		if f.UnverifiedWebAuthn {
			if t.methodAllowed(f.Method) && t.methodAllowed(authn.MethodPassword) &&
				!boolOverride(t.policy.PasswordWebAuthnUserVerification, true) {
				a.second = true
			}
			out.UnverifiedWebAuthn = true
		} else {
			t.addAssurance(&a, f.Method, f.Via)
		}
		if v, ok := amrValues[f.Method]; ok {
			out.AMR = append(out.AMR, v)
			if f.Method != authn.MethodRememberedDevice {
				methods++
			}
		}
		if f.Via != "" && !slices.Contains(out.SSO, f.Via) {
			out.SSO = append(out.SSO, f.Via)
		}
	}
	out.ACR = acrSingle
	if t.policy.requireMFA && a.mfa() || !t.policy.requireMFA && methods > 1 {
		out.ACR = acrMFA
	}
	return out
}

// reauthWindow is how recently a session must have authenticated to
// enroll a factor.
const reauthWindow = 10 * time.Minute

// secondFactors are the methods that count as a second factor.
var secondFactors = []authn.Method{authn.MethodTOTP, authn.MethodRecovery, authn.MethodWebAuthn}

// recentSession returns the session for token if its user authenticated
// within reauthWindow. A user who already has a TOTP key or a passkey must
// have used one of them, not only a password, so that a stolen session or
// a stolen password alone cannot add a factor. Otherwise it fails with
// CodeReauthenticationRequired, and StepUp makes the session recent.
func (t *Tenant) recentSession(ctx context.Context, token string, operation ReauthenticationOperation) (*Session, error) {
	out, _, err := t.recentSessionState(ctx, token, operation)
	return out, err
}

// recentSessionState is recentSession that also returns the stored
// session, whose handle an enrollment records.
func (t *Tenant) recentSessionState(ctx context.Context, token string, operation ReauthenticationOperation) (*Session, *session.Session, error) {
	out, s, err := t.observedSessionState(ctx, token)
	if err != nil {
		return nil, nil, err
	}
	if err := t.checkReauthentication(ctx, s, operation); err != nil {
		return nil, nil, err
	}
	return out, s, nil
}

func (t *Tenant) observedSessionState(ctx context.Context, token string) (*Session, *session.Session, error) {
	o := t.observe(OpSession)
	out, s, err := t.sessionState(ctx, token, o)
	subject := ""
	if out != nil {
		subject = out.Subject
	}
	return out, s, o.done(ctx, subject, err)
}

func (t *Tenant) checkReauthentication(ctx context.Context, s *session.Session, operation ReauthenticationOperation) error {
	rule := t.policy.reauthenticationRule(operation)
	cutoff := t.a.now().Add(-cmp.Or(rule.Window, t.policy.ReauthenticationWindow))
	if len(rule.Factors) != 0 {
		for _, factor := range s.Factors() {
			if t.reauthenticationFactorAllowed(factor) && !factor.Time.Before(cutoff) && slices.Contains(rule.Factors, string(factor.Method)) {
				return nil
			}
		}
		return reject(ErrForbidden, CodeReauthenticationRequired)
	}
	if t.policy.requireMFA {
		if t.recentMFA(s.Factors(), cutoff) {
			return nil
		}
		return reject(ErrForbidden, CodeReauthenticationRequired)
	}
	var methods []authn.Method
	enrolled, err := t.hasSecondFactor(ctx, s.Subject())
	if err != nil {
		return err
	}
	if enrolled {
		methods = secondFactors
	}
	for _, f := range s.Factors() {
		if t.reauthenticationFactorAllowed(f) && !f.Time.Before(cutoff) && (methods == nil || slices.Contains(methods, f.Method)) {
			return nil
		}
	}
	return reject(ErrForbidden, CodeReauthenticationRequired)
}

func (t *Tenant) reauthenticationFactorAllowed(f session.Factor) bool {
	return t.methodAllowed(f.Method) && !f.UnverifiedWebAuthn
}

// hasSecondFactor reports whether subject has a TOTP key or a passkey.
func (t *Tenant) hasSecondFactor(ctx context.Context, subject string) (bool, error) {
	if boolOverride(t.policy.TOTPEnabled, true) {
		_, err := t.a.core.TOTP(ctx, t.id, subject)
		switch {
		case err == nil:
			return true, nil
		case !errors.Is(err, core.ErrNotFound):
			return false, fmt.Errorf("authent: checking second factor: %w", err)
		}
	}
	if !boolOverride(t.policy.PasskeyEnabled, true) {
		return false, nil
	}
	creds, err := t.a.core.ListPasskeys(ctx, t.id, subject)
	if err != nil {
		return false, fmt.Errorf("authent: listing passkeys: %w", err)
	}
	return len(creds) > 0, nil
}

// SignOut ends the session for token. Signing out an invalid or unknown
// token is not an error.
func (t *Tenant) SignOut(ctx context.Context, token string) error {
	o := t.observe(OpSignOut)
	err := t.endSession(ctx, token)
	if err != nil {
		err = fmt.Errorf("authent: ending session: %w", err)
	}
	return o.done(ctx, "", err)
}

// Sessions returns the unexpired sessions of the owner of sessionToken,
// oldest first, with Current set on the session of sessionToken.
func (t *Tenant) Sessions(ctx context.Context, sessionToken string) ([]Session, error) {
	o := t.observe(OpListSessions)
	out, subject, err := t.ownSessions(ctx, sessionToken)
	return out, o.done(ctx, subject, err)
}

func (t *Tenant) ownSessions(ctx context.Context, token string) ([]Session, string, error) {
	s, err := t.session(ctx, token, t.observe(OpSession))
	if err != nil {
		return nil, "", err
	}
	sessions, err := t.sessions.List(ctx, s.Subject)
	if err != nil {
		return nil, "", fmt.Errorf("authent: listing sessions: %w", err)
	}
	out := make([]Session, 0, len(sessions))
	for _, listed := range sessions {
		d := t.describeSession(listed)
		// While a session rotates, it is stored twice.
		if slices.ContainsFunc(out, func(o Session) bool { return o.ID == d.ID }) {
			continue
		}
		d.Current = d.ID == s.ID
		out = append(out, d)
	}
	return out, s.Subject, nil
}

// RevokeSession ends the session with the supplied Session.ID of the
// owner of sessionToken, which may be the session of sessionToken. An
// unknown session ID, or one of another user, has no effect.
func (t *Tenant) RevokeSession(ctx context.Context, sessionToken, sessionID string) error {
	o := t.observe(OpRevokeSession)
	s, err := t.session(ctx, sessionToken, t.observe(OpSession))
	if err != nil {
		return o.done(ctx, "", err)
	}
	err = t.Users().revokeSession(ctx, s.Subject, sessionID)
	if err != nil {
		err = fmt.Errorf("authent: revoking session: %w", err)
	}
	return o.done(ctx, s.Subject, err)
}

// RevokeOtherSessions ends every session of the owner of sessionToken
// except that of sessionToken ("sign out everywhere else").
func (t *Tenant) RevokeOtherSessions(ctx context.Context, sessionToken string) error {
	o := t.observe(OpRevokeOtherSessions)
	s, err := t.session(ctx, sessionToken, t.observe(OpSession))
	if err != nil {
		return o.done(ctx, "", err)
	}
	return o.done(ctx, s.Subject, t.revokeOtherSessions(ctx, s))
}

// revokeOtherSessions ends the sessions of the subject of s other than
// s. A session that rotates meanwhile ends too: its rotation fails once
// its old record is gone.
func (t *Tenant) revokeOtherSessions(ctx context.Context, s *Session) error {
	ctx = core.WithSessionEvent(ctx, core.AccountSessionRevoked)
	sessions, err := t.sessions.List(ctx, s.Subject)
	if err != nil {
		return fmt.Errorf("authent: listing sessions: %w", err)
	}
	var ended []string
	for _, other := range sessions {
		if other.ID() == s.ID {
			continue
		}
		if err := t.sessions.Revoke(ctx, s.Subject, other.Handle()); err != nil {
			return fmt.Errorf("authent: revoking session: %w", err)
		}
		ended = append(ended, other.ID())
	}
	if err := t.sessions.RevokeOtherDevices(ctx, s.Subject, s.ID); err != nil {
		return err
	}
	if len(ended) != 0 {
		t.backchannelLogout(ctx, s.Subject, ended)
	}
	return nil
}
