package authent

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/text/unicode/norm"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/password"
)

// SignUp is a request to create an account.
type SignUp struct {
	Email    string
	Password string
}

// PasswordContext supplies whole-password matches for a particular email.
type PasswordContext struct {
	Blocklist []string
	Advisory  []string
}

// PasswordAssessment describes whether a prospective password passes the
// effective tenant policy. It contains no password, hash, or account data.
type PasswordAssessment struct {
	Accepted bool `json:"accepted"`
	Reason   Code `json:"reason,omitempty"`
	Advisory Code `json:"advisory,omitempty"`
}

// AssessPassword checks a prospective password without storing or hashing it.
func (t *Tenant) AssessPassword(ctx context.Context, candidate string) (PasswordAssessment, error) {
	return t.AssessPasswordForEmail(ctx, "", candidate)
}

// AssessPasswordForEmail also applies the configured context for email. An
// empty email uses only the tenant-wide rules. It does not look up an account.
func (t *Tenant) AssessPasswordForEmail(ctx context.Context, email, candidate string) (PasswordAssessment, error) {
	if err := t.usable(); err != nil {
		return PasswordAssessment{}, err
	}
	if !t.policy.passwordEnabled {
		return PasswordAssessment{}, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	if email != "" {
		var err error
		email, err = NormalizeEmail(email)
		if err != nil {
			return PasswordAssessment{}, err
		}
	}
	return t.screenPassword(ctx, email, candidate, true, func(ctx context.Context, candidate string) error {
		return t.policy.password.Check(ctx, candidate)
	})
}

// screenPassword shares policy and observation between assessment and writes.
func (t *Tenant) screenPassword(ctx context.Context, email, candidate string, observe bool, check func(context.Context, string) error) (PasswordAssessment, error) {
	result := PasswordAssessment{}
	var err error
	switch {
	case len(candidate) > t.policy.newPasswordBytes:
		result.Reason = CodePasswordTooLong
	default:
		err = check(ctx, candidate)
		if err != nil {
			err = policyError(err)
			if code := CodeOf(err); code != "" {
				result.Reason, err = code, nil
			}
		}
		if err == nil && result.Reason == "" && email != "" && t.a.passwordRules.Context != nil {
			result = assessPasswordContext(t.a.passwordRules.Context(email), candidate)
		}
	}
	result.Accepted = err == nil && result.Reason == ""
	if observe || result.Advisory != "" {
		o := t.observe(OpAssessPassword)
		o.advisory = result.Advisory
		if result.Reason != "" {
			_ = o.done(ctx, "", reject(ErrInvalidInput, result.Reason))
		} else {
			_ = o.done(ctx, "", err)
		}
	}
	return result, err
}

func assessPasswordContext(rules PasswordContext, candidate string) PasswordAssessment {
	normalized := norm.NFC.String(candidate)
	matches := func(entry string) bool { return norm.NFC.String(entry) == normalized }
	switch {
	case slices.ContainsFunc(rules.Blocklist, matches):
		return PasswordAssessment{Reason: CodePasswordBlocked}
	case slices.ContainsFunc(rules.Advisory, matches):
		return PasswordAssessment{Advisory: CodePasswordContextual}
	default:
		return PasswordAssessment{}
	}
}

func (t *Tenant) passwordHistory(ctx context.Context, check func(string, []string) error) context.Context {
	if keep := t.a.passwordRules.History; keep > 0 {
		ctx = core.WithPasswordHistory(ctx, core.PasswordHistory{Keep: keep, Check: check})
	}
	return ctx
}

func (t *Tenant) checkPasswordReuse(ctx context.Context, subject, candidate string) (context.Context, error) {
	keep := t.a.passwordRules.History
	if keep == 0 {
		return ctx, nil
	}
	current, previous, err := t.a.core.PasswordHistory(ctx, t.id, subject)
	if err != nil {
		return ctx, fmt.Errorf("authent: loading password history: %w", err)
	}
	previous = previous[:min(keep, len(previous))]
	for _, hash := range append([]string{current}, previous...) {
		if hash == "" {
			continue
		}
		err := t.policy.hasher.Verify(ctx, candidate, hash)
		switch {
		case err == nil:
			return ctx, reject(ErrInvalidInput, CodePasswordReused)
		case !errors.Is(err, password.ErrMismatch):
			return ctx, fmt.Errorf("authent: verifying a previously used password: %w", err)
		}
	}
	return t.passwordHistory(ctx, func(latest string, history []string) error {
		if latest != current || !slices.Equal(history, previous) {
			return reject(ErrConflict, CodePasswordChanged)
		}
		return nil
	}), nil
}

func (t *Tenant) hashPassword(ctx context.Context, email, candidate string) (string, error) {
	var hash string
	result, err := t.screenPassword(ctx, email, candidate, false, func(ctx context.Context, candidate string) error {
		var err error
		hash, err = t.policy.password.Hash(ctx, t.policy.hasher, candidate)
		return err
	})
	if err != nil {
		return "", err
	}
	if result.Reason != "" {
		return "", reject(ErrInvalidInput, result.Reason)
	}
	return hash, nil
}

// Credential is a closed set of authentication proofs.
type Credential interface {
	credential()
}

// Password is an email address and password.
type Password struct {
	Email    string
	Password string
}

// TOTPCode is a code from an authenticator app.
type TOTPCode string

func (TOTPCode) credential() {}

// RecoveryCode is a single-use fallback code.
type RecoveryCode string

func (RecoveryCode) credential() {}

func (Password) credential() {}

// SignUp starts self-service registration with an email address and password.
// It requires Config.Mailer and a password that satisfies the PasswordPolicy.
// New and existing addresses both return StepVerifyEmail without a session.
// To provision accounts from trusted application code, use Users.CreatePassword.
//
// The password is kept in the verification token that SignUp mails, and
// VerifyEmail sets it, so that nobody can choose the password of an
// address they do not receive mail for. Until then, the account has no
// password. For an address with an unverified account, SignUp mails a new
// token that sets the new password. For a verified account, it mails a
// MailAccountExists notice with a password reset token. Like
// RequestPasswordReset, it succeeds when the Mailer fails.
func (t *Tenant) SignUp(ctx context.Context, in SignUp) (*Result, error) {
	o := t.observe(OpSignUp)
	res, subject, err := t.signUp(ctx, in)
	if errors.Is(err, errSignUpDenied) {
		_ = o.done(ctx, "", reject(ErrForbidden, CodeForbidden))
		return &Result{Next: StepVerifyEmail}, nil
	}
	if err != nil {
		if hideMailError(ctx, o, subject, err) == nil {
			return &Result{Next: StepVerifyEmail}, nil
		}
		return nil, err
	}
	return res, o.done(ctx, subject, nil)
}

var errSignUpDenied = errors.New("authent: sign-up denied")

func (t *Tenant) signUp(ctx context.Context, in SignUp) (*Result, string, error) {
	if err := t.usable(); err != nil {
		return nil, "", err
	}
	a := t.a
	if !t.policy.passwordSignUp {
		return nil, "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	email, hash, err := t.hashNewPassword(ctx, in)
	if err != nil {
		return nil, "", err
	}
	if !t.allowSignUp(ctx, email, false) {
		return nil, "", errSignUpDenied
	}
	done := &Result{Next: StepVerifyEmail}
	id, err := a.core.CreateIdentity(ctx, t.id, core.NewIdentity{Email: email}, "", a.coreHooks())
	switch {
	case errors.Is(err, core.ErrExists):
		return done, "", t.signUpExisting(ctx, email, hash)
	case err != nil:
		return nil, "", fmt.Errorf("authent: creating user: %w", err)
	}
	// A reused ID must not inherit sessions of a deleted user.
	if err := a.ephemeral.DeleteSessions(ctx, t.id, id.ID); err != nil {
		return nil, "", fmt.Errorf("authent: clearing sessions of new user: %w", err)
	}
	return done, id.ID, t.sendFlowToken(ctx, id, "verify", MailVerifyEmail, hash)
}

// signUpExisting mails the owner of an address that has an account, so
// that a new and an existing address take the same steps.
func (t *Tenant) signUpExisting(ctx context.Context, email, hash string) error {
	id, err := t.a.core.IdentityByEmail(ctx, t.id, email)
	switch {
	case errors.Is(err, core.ErrNotFound):
		// Deleted since; the caller may sign up again.
		return nil
	case err != nil:
		return fmt.Errorf("authent: looking up user: %w", err)
	case id.Disabled:
		return nil
	case id.EmailVerified:
		return t.sendFlowToken(ctx, id, "reset", MailAccountExists, "")
	}
	return t.sendFlowToken(ctx, id, "verify", MailVerifyEmail, hash)
}

// hashNewPassword normalizes the email of in and hashes its password
// after checking it against the policy.
func (t *Tenant) hashNewPassword(ctx context.Context, in SignUp) (email, hash string, err error) {
	email, err = NormalizeEmail(in.Email)
	if err != nil {
		return "", "", err
	}
	hash, err = t.hashPassword(ctx, email, in.Password)
	if err != nil {
		return "", "", err
	}
	return email, hash, nil
}

func (t *Tenant) provisionUser(ctx context.Context, in ProvisionUser, requirePassword bool) (core.Identity, error) {
	a := t.a
	var email, hash string
	var err error
	if in.Password == "" && !requirePassword {
		email, err = NormalizeEmail(in.Email)
	} else {
		if !t.policy.passwordEnabled {
			return core.Identity{}, reject(ErrInvalidInput, CodeMethodDisabled)
		}
		email, hash, err = t.hashNewPassword(ctx, SignUp{Email: in.Email, Password: in.Password})
	}
	if err != nil {
		return core.Identity{}, err
	}
	id, err := a.core.CreateIdentity(ctx, t.id, core.NewIdentity{Email: email, EmailVerified: in.EmailVerified}, hash, a.coreHooks())
	switch {
	case errors.Is(err, core.ErrExists):
		return core.Identity{}, core.ErrExists
	case err != nil:
		return core.Identity{}, fmt.Errorf("authent: creating user: %w", err)
	}
	// A reused ID must not inherit sessions of a deleted user.
	if err := a.ephemeral.DeleteSessions(ctx, t.id, id.ID); err != nil {
		return core.Identity{}, fmt.Errorf("authent: clearing sessions of new user: %w", err)
	}
	return id, nil
}

// policyError turns a rejection by the password policy into an *Error.
// Failures of a breach check are returned as they are.
func policyError(err error) error {
	for sentinel, code := range map[error]Code{
		password.ErrTooShort:        CodePasswordTooShort,
		password.ErrTooLong:         CodePasswordTooLong,
		password.ErrBlocked:         CodePasswordBlocked,
		password.ErrBreached:        CodePasswordBreached,
		password.ErrInvalidEncoding: CodeInvalidPassword,
	} {
		if errors.Is(err, sentinel) {
			return reject(ErrInvalidInput, code)
		}
	}
	return fmt.Errorf("authent: checking password: %w", err)
}

func hookSQLConnection(tx any) SQLConnection {
	if db, ok := tx.(DBTX); ok {
		return core.SQLConnection{SQLDBTX: db}
	}
	db, _ := tx.(SQLConnection)
	return db
}

func (a *Auth) coreHooks() core.Hooks {
	var h core.Hooks
	if a.hooks.InsertUser != nil || a.hooks.InsertUserWithConnection != nil {
		h.Insert = func(ctx context.Context, tx any, tenant string, n core.NewIdentity) (string, error) {
			user := NewUser{Tenant: tenant, Email: n.Email, EmailVerified: n.EmailVerified}
			var id string
			var err error
			if insert := a.hooks.InsertUserWithConnection; insert != nil {
				id, err = insert(ctx, hookSQLConnection(tx), user)
			} else {
				db, ok := tx.(DBTX)
				if !ok && tx != nil {
					return "", errors.New("authent: native SQL requires Hooks.InsertUserWithConnection")
				}
				id, err = a.hooks.InsertUser(ctx, db, user)
			}
			if err == nil && id == "" {
				err = errors.New("authent: user creation hook returned an empty ID")
			}
			return id, err
		}
	}
	if a.hooks.UserCreated != nil || a.hooks.UserCreatedWithConnection != nil {
		h.Created = func(ctx context.Context, tx any, tenant string, id core.Identity) error {
			user := User{Tenant: tenant, ID: id.ID, Email: id.Email, EmailVerified: id.EmailVerified}
			if created := a.hooks.UserCreatedWithConnection; created != nil {
				return created(ctx, hookSQLConnection(tx), user)
			}
			db, ok := tx.(DBTX)
			if !ok && tx != nil {
				return errors.New("authent: native SQL requires Hooks.UserCreatedWithConnection")
			}
			return a.hooks.UserCreated(ctx, db, user)
		}
	}
	return h
}

// SignIn signs a user in with c. A wrong email or password fails with
// CodeInvalidCredentials, as does the password of a disabled user; the
// response takes as long whether or not the account exists.
//
// A password hash created with outdated parameters, a retired pepper or
// another algorithm (see Users.ImportPasswordHash) is replaced with a
// current one after a successful sign-in.
func (t *Tenant) SignIn(ctx context.Context, c Credential) (*Result, error) {
	o := t.observe(OpSignIn)
	if err := t.usable(); err != nil {
		return nil, o.signInResult(ctx, nil, "", err)
	}
	var (
		res     *Result
		subject string
		err     error
	)
	switch c := c.(type) {
	case Password:
		res, subject, err = t.signInPassword(ctx, c, PasswordSignInOptions{}, o)
	case PasskeyAssertion:
		res, subject, err = t.signInPasskey(ctx, c)
	default:
		err = reject(ErrInvalidInput, CodeInvalidRequest)
	}
	return res, o.signInResult(ctx, res, subject, err)
}

// PasswordSignInOptions carries the optional organization and browser proofs.
type PasswordSignInOptions struct {
	// Organization selects the organization whose membership and policy apply.
	Organization string
	// InvitationToken selects the invited organization and account. If
	// Organization is also set, it must match the invitation.
	InvitationToken string
	// RememberedDeviceToken is the token issued by RememberDevice.
	RememberedDeviceToken string
	// BrowserRecognitionToken is the token issued by RecognizeBrowser.
	BrowserRecognitionToken string
}

// SignInPassword signs in using a password and optional browser
// proofs. Each proof is checked against the account that passed the password.
func (t *Tenant) SignInPassword(ctx context.Context, c Password, opts PasswordSignInOptions) (*Result, error) {
	o := t.observe(OpSignIn)
	if err := t.usable(); err != nil {
		return nil, o.signInResult(ctx, nil, "", err)
	}
	res, subject, err := t.signInPassword(ctx, c, opts, o)
	return res, o.signInResult(ctx, res, subject, err)
}

func (t *Tenant) signInPassword(ctx context.Context, c Password, opts PasswordSignInOptions, o *observation) (*Result, string, error) {
	verified, code, err := t.passwordAttempt(ctx, c)
	o.code = code
	if err != nil {
		return nil, "", err
	}
	subject := verified.id.ID
	scope, err := t.resolveOrganizationSignIn(ctx, opts.Organization, opts.InvitationToken)
	if err != nil {
		return nil, "", err
	}
	if scope.ID != "" {
		if _, _, err := t.organizationSignInPolicy(ctx, scope, verified.id, ""); err != nil {
			return nil, "", err
		}
	}
	if err := t.beforeSignIn(ctx, subject, authn.MethodPassword); err != nil {
		return nil, "", err
	}
	o.adaptiveMFA = t.assessAdaptiveMFA(ctx, subject, opts.BrowserRecognitionToken)
	requireMFA := o.adaptiveMFA.enforced()
	if t.a.signInChallenge != nil {
		res, err := t.beginSignInChallenge(ctx, verified, opts, scope, requireMFA)
		if res != nil || err != nil {
			return res, subject, err
		}
	}
	return t.finishVerifiedSignIn(ctx, subject, opts.RememberedDeviceToken, requireMFA, nil, scope)
}

func (t *Tenant) finishVerifiedSignIn(ctx context.Context, subject, device string, requireMFA bool, binding *credentialBinding, scope organizationSignIn) (*Result, string, error) {
	state := mfaState{Method: authn.MethodPassword, PasswordSignIn: true, CredentialBinding: binding, Scope: scope}
	mfa, err := t.secondFactorResultWithDevice(ctx, subject, state, device, requireMFA)
	if err != nil {
		return nil, "", err
	}
	if mfa != nil {
		return mfa, subject, nil
	}
	res, err := t.completeSignIn(ctx, state, authn.Principal{Subject: subject, Method: state.Method, AuthTime: t.a.now()})
	return res, subject, err
}

// secondFactorResult returns StepSecondFactor if subject has a second
// factor, after passing first, or nil.
func (t *Tenant) secondFactorResult(ctx context.Context, subject string, state mfaState) (*Result, error) {
	return t.secondFactorResultWithDevice(ctx, subject, state, "", false)
}

func (t *Tenant) secondFactorResultWithDevice(ctx context.Context, subject string, state mfaState, deviceToken string, requireMFA bool) (*Result, error) {
	if !t.methodAllowed(state.Method) || state.Via != "" && t.policy.orgs == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	if state.Scope.ID != "" {
		id, err := t.signInIdentity(ctx, subject)
		if err != nil {
			return nil, err
		}
		settings, _, err := t.organizationSignInPolicy(ctx, state.Scope, id, state.Via)
		if err != nil {
			return nil, err
		}
		requireMFA = requireMFA || settings.RequireMFA
	}
	factors, err := t.enrolledFactors(ctx, subject)
	if err != nil {
		return nil, err
	}
	requireMFA = requireMFA || t.policy.requireMFA
	if len(factors) == 0 {
		if requireMFA {
			return t.requireEnrollment(ctx, subject, state)
		}
		return nil, nil
	}
	if !requireMFA {
		if trusted, err := t.deviceTrusted(ctx, subject, deviceToken); err != nil {
			return nil, err
		} else if trusted {
			now := t.a.now()
			return t.completeSignIn(ctx, state,
				authn.Principal{Subject: subject, Method: state.Method, AuthTime: now, Via: state.Via},
				authn.Principal{Subject: subject, Method: authn.MethodRememberedDevice, AuthTime: now})
		}
	}
	pending, err := t.newMFAPending(ctx, subject, state)
	if err != nil {
		return nil, err
	}
	return &Result{Next: StepSecondFactor, Pending: pending, Factors: factors, ReturnTo: state.ReturnTo, Organization: state.Scope.ID}, nil
}

func (t *Tenant) enrolledFactors(ctx context.Context, subject string) ([]FactorKind, error) {
	var factors []FactorKind
	if boolOverride(t.policy.TOTPEnabled, true) {
		_, err := t.a.core.TOTP(ctx, t.id, subject)
		switch {
		case err == nil:
			if !t.policy.totpEnabled {
				return nil, errors.New("authent: TOTP is enrolled but not configured")
			}
			factors = append(factors, FactorTOTP, FactorRecovery)
		case !errors.Is(err, core.ErrNotFound):
			return nil, fmt.Errorf("authent: checking second factor: %w", err)
		}
	}
	if boolOverride(t.policy.PasskeyEnabled, true) {
		creds, err := t.a.core.ListPasskeys(ctx, t.id, subject)
		if err != nil {
			return nil, err
		}
		if len(creds) > 0 {
			if t.rp == nil {
				return nil, errors.New("authent: passkey is enrolled but not configured")
			}
			factors = append(factors, FactorPasskey)
		}
	}
	return factors, nil
}

func (t *Tenant) checkPasswordCompromise(ctx context.Context, subject, hash, candidate string) error {
	if !t.policy.resetCompromised {
		return nil
	}
	o := t.observe(OpCheckPasswordCompromise)
	candidate = norm.NFC.String(candidate)
	breached, err := t.policy.breachChecker.Breached(ctx, candidate)
	if !breached && err != nil {
		_ = o.done(ctx, "", err)
		if t.policy.breachBlocklist != nil && ctx.Err() == nil {
			blocked, err := t.policy.breachBlocklist.Blocked(ctx, candidate)
			if err == nil && !blocked {
				return nil
			}
		}
		return reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	if !breached {
		return o.done(ctx, "", nil)
	}
	if hash != "" {
		removed, err := t.a.core.RemovePasswordIf(t.passwordHistory(ctx, nil), t.id, subject, hash)
		if err == nil && removed {
			err = t.revokeAll(ctx, subject)
		}
		if err != nil {
			_ = o.done(ctx, "", err)
			return reject(ErrUnauthenticated, CodeInvalidCredentials)
		}
	}
	_ = o.done(ctx, "", reject(ErrInvalidInput, CodePasswordBreached))
	return reject(ErrUnauthenticated, CodeInvalidCredentials)
}

type verifiedPassword struct {
	id   core.Identity
	hash string
}

func (t *Tenant) checkPassword(ctx context.Context, c Password, migrate bool) (verifiedPassword, Code, error) {
	a := t.a
	if !t.policy.passwordEnabled {
		return verifiedPassword{}, "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidCredentials)
	if len(c.Password) > a.verificationBytes {
		// Bound verification independently of the tenant's new-password policy.
		return verifiedPassword{}, "", invalid
	}
	unknown := func() (verifiedPassword, Code, error) {
		_ = t.policy.hasher.Verify(ctx, c.Password, t.policy.dummyHash)
		return verifiedPassword{}, CodeUnknownUser, invalid
	}
	email, err := NormalizeEmail(c.Email)
	if err != nil {
		return unknown()
	}
	id, hash, err := a.core.PasswordByEmail(ctx, t.id, email)
	switch {
	case errors.Is(err, core.ErrNotFound):
		_, code, rejected := unknown()
		if migrate && a.hooks.MigratePassword != nil {
			return t.migratePassword(ctx, Password{Email: email, Password: c.Password}, code, rejected)
		}
		return verifiedPassword{}, code, rejected
	case err != nil:
		return verifiedPassword{}, "", fmt.Errorf("authent: looking up password: %w", err)
	}
	return t.verifyStoredPassword(ctx, id, hash, c.Password, migrate)
}

func (t *Tenant) authenticateSubjectPassword(ctx context.Context, subject, candidate string) (string, Code, error) {
	if !t.policy.passwordEnabled {
		return "", "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidCredentials)
	if len(candidate) > t.a.verificationBytes {
		return "", "", invalid
	}
	id, err := t.a.core.Identity(ctx, t.id, subject)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return "", "", invalid
	case err != nil:
		return "", "", fmt.Errorf("authent: loading password owner: %w", err)
	}
	hash, err := t.a.core.Password(ctx, t.id, subject)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return "", "", invalid
	case err != nil:
		return "", "", fmt.Errorf("authent: loading password: %w", err)
	}
	verified, code, err := t.verifyStoredPassword(ctx, id, hash, candidate, false)
	return verified.id.ID, code, err
}

func (t *Tenant) verifyStoredPassword(ctx context.Context, id core.Identity, hash, candidate string, migrate bool) (verifiedPassword, Code, error) {
	a := t.a
	invalid := reject(ErrUnauthenticated, CodeInvalidCredentials)
	rehash, err := t.policy.hasher.Upgrade(ctx, candidate, hash)
	switch {
	case errors.Is(err, password.ErrMismatch):
		if migrate && a.hooks.MigratePassword != nil {
			// Give the legacy verifier the same opportunity to run on a
			// miss. Its answer cannot override a local password.
			t.verifyLegacyPassword(ctx, Password{Email: id.Email, Password: candidate})
		}
		return verifiedPassword{}, "", invalid
	case ctx.Err() != nil:
		return verifiedPassword{}, "", fmt.Errorf("authent: verifying password: %w", err)
	case err != nil:
		return verifiedPassword{}, "", fmt.Errorf("authent: stored password hash of user %q: %w", id.ID, err)
	}
	if id.Disabled {
		return verifiedPassword{}, CodeAccountDisabled, invalid
	}
	if t.policy.verifiedEmail && !id.EmailVerified {
		return verifiedPassword{}, "", reject(ErrUnauthenticated, CodeEmailNotVerified)
	}
	if err := t.checkPasswordCompromise(ctx, id.ID, hash, candidate); err != nil {
		return verifiedPassword{}, "", err
	}
	if rehash != "" {
		replaced, err := a.core.ReplacePassword(core.WithPasswordRehash(ctx), t.id, id.ID, hash, rehash)
		if err != nil {
			return verifiedPassword{}, "", fmt.Errorf("authent: upgrading password hash: %w", err)
		}
		if replaced {
			hash = rehash
		}
	}
	return verifiedPassword{id: id, hash: hash}, "", nil
}
