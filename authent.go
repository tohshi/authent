// Package authent adds authentication to an application: sign-up and
// sign-in with a password, and server-side sessions, kept in the
// application's own database.
//
// Create an Auth once with New, and run flows through a Tenant:
//
//	db, _ := sql.Open("pgx", dsn)
//	st, err := sqlstore.New(db, sqlstore.Config{Dialect: sqlstore.Postgres})
//	...
//	a, err := authent.New(authent.Config{
//		Store:    st,
//		Password: &authent.PasswordPolicy{},
//	})
//	...
//	res, err := a.Default().SignIn(ctx, authent.Password{Email: email, Password: pw})
//
// The flows do not depend on HTTP. The authhttp package serves them over
// net/http; other transports call the Tenant methods directly.
//
// Errors that reject a request are *Error values with a Code that is safe
// to return to clients. They wrap one of the error kinds, such as
// ErrUnauthenticated. Failures of the store wrap none of them.
//
// Each tenant has its own users and sessions; the same email address can
// belong to different people in different tenants. This version has only
// the default tenant.
package authent

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/password"
	"github.com/tohshi/authent/internal/session"
	"github.com/tohshi/authent/internal/webauthn"
	"github.com/tohshi/authent/store"
)

// Auth is a configured authent. It is safe for concurrent use.
type Auth struct {
	core      core.Store
	ephemeral store.Store
	observer  Observer
	hooks     Hooks
	now       func() time.Time

	// hasher and policy are nil when passwords are disabled.
	hasher    *password.Hasher
	policy    *password.Policy
	dummyHash string
	maxBytes  int
	pending   store.PendingStore
	totp      *TOTPPolicy
	mailer    Mailer
	passkey   *PasskeyPolicy

	def *Tenant
}

// New returns an Auth for c.
func New(c Config) (*Auth, error) {
	if c.Store == nil {
		return nil, errors.New("authent: Config.Store is nil")
	}
	a := &Auth{
		core:      c.Store,
		ephemeral: c.Ephemeral,
		observer:  c.Observer,
		hooks:     c.Hooks,
		mailer:    c.Mailer,
		passkey:   c.Passkey,
		now:       c.now,
	}
	if a.ephemeral == nil {
		a.ephemeral = c.Store.Ephemeral()
	}
	if c.TOTP != nil || c.Passkey != nil {
		var ok bool
		a.pending, ok = a.ephemeral.(store.PendingStore)
		if !ok {
			return nil, errors.New("authent: MFA requires a PendingStore")
		}
	}
	if c.TOTP != nil {
		if configured, ok := c.Store.(interface{ ValidateTOTPConfig() error }); ok {
			if err := configured.ValidateTOTPConfig(); err != nil {
				return nil, err
			}
		}
		policy := *c.TOTP
		if policy.Issuer == "" {
			policy.Issuer = "authent"
		}
		a.totp = &policy
	}
	if a.now == nil {
		a.now = time.Now
	}
	if c.Password != nil {
		if err := a.setPassword(c.Password, c.argon2); err != nil {
			return nil, err
		}
	}
	settings := TenantSettings{}
	if c.Tenant != nil {
		settings = *c.Tenant
	}
	t, err := a.newTenant(DefaultTenantID, settings)
	if err != nil {
		return nil, err
	}
	a.def = t
	return a, nil
}

func (a *Auth) setPassword(p *PasswordPolicy, params *password.Params) error {
	minLen, maxLen := p.MinLength, p.MaxLength
	if minLen == 0 {
		minLen = password.DefaultMinLength
	}
	if maxLen == 0 {
		maxLen = password.DefaultMaxLength
	}
	if minLen < 8 || maxLen < minLen {
		return fmt.Errorf("authent: invalid password lengths %d to %d", minLen, maxLen)
	}
	// Each Argon2id hash holds 64 MiB while it runs; more hashes than
	// processors would not finish sooner, only take more memory.
	opts := []password.HasherOption{password.WithConcurrency(runtime.GOMAXPROCS(0))}
	if p.Pepper != nil {
		opts = append(opts, password.WithPepper(p.Pepper.ID, p.Pepper.Key))
	}
	for _, r := range p.RetiredPeppers {
		opts = append(opts, password.WithRetiredPepper(r.ID, r.Key))
	}
	if params == nil {
		params = password.ForTests
	}
	if params == nil {
		params = &password.DefaultParams
	}
	h, err := password.NewHasher(*params, opts...)
	if err != nil {
		return fmt.Errorf("authent: %w", err)
	}
	var policyOpts []password.PolicyOption
	if len(p.Blocklist) > 0 {
		b, err := password.NewStaticBlocklist(p.Blocklist...)
		if err != nil {
			return fmt.Errorf("authent: %w", err)
		}
		policyOpts = append(policyOpts, password.WithBlocklist(b))
	}
	var breaches password.BreachChecker = noBreaches{}
	if p.Breaches != nil {
		breaches = p.Breaches
	}
	policy, err := password.NewPolicy(minLen, maxLen, breaches, policyOpts...)
	if err != nil {
		return fmt.Errorf("authent: %w", err)
	}
	// Unknown users are verified against this hash so that the response
	// time does not reveal whether an account exists.
	dummy, err := h.Hash("authent-dummy-password")
	if err != nil {
		return fmt.Errorf("authent: %w", err)
	}
	a.hasher, a.policy, a.dummyHash = h, policy, dummy
	// A code point is at most 4 bytes in UTF-8.
	a.maxBytes = 4 * maxLen
	return nil
}

type noBreaches struct{}

func (noBreaches) Breached(context.Context, string) (bool, error) { return false, nil }

// Default returns the default tenant, whose ID is DefaultTenantID.
func (a *Auth) Default() *Tenant { return a.def }

// Tenant runs flows for one tenant. Every flow is a method of Tenant, so
// that a request cannot act on the wrong tenant by passing the wrong ID.
type Tenant struct {
	a        *Auth
	id       string
	sessions *session.Manager
	absolute time.Duration
	rp       *webauthn.RelyingParty
}

func (a *Auth) newTenant(id string, s TenantSettings) (*Tenant, error) {
	idle, absolute := s.Session.IdleTimeout, s.Session.AbsoluteTimeout
	if idle == 0 {
		idle = defaultIdleTimeout
	}
	if absolute == 0 {
		absolute = defaultAbsoluteTimeout
	}
	if idle < 0 || absolute < 0 {
		return nil, errors.New("authent: negative session timeout")
	}
	m, err := session.NewManager(session.Scoped(a.ephemeral, id),
		session.WithIdleTimeout(idle),
		session.WithAbsoluteTimeout(absolute),
		session.WithClock(a.now),
	)
	if err != nil {
		return nil, fmt.Errorf("authent: %w", err)
	}
	t := &Tenant{a: a, id: id, sessions: m, absolute: absolute}
	if a.passkey != nil {
		rp, err := webauthn.New(webauthn.Config{RPID: a.passkey.RPID, RPName: a.passkey.RPName, Origins: a.passkey.Origins, UserVerification: webauthn.UserVerificationRequired, ResidentKey: webauthn.ResidentKeyRequired}, passkeyAdapter{t}, webauthn.WithClock(a.now))
		if err != nil {
			return nil, fmt.Errorf("authent: passkey: %w", err)
		}
		t.rp = rp
	}
	return t, nil
}

// ID returns the tenant's ID.
func (t *Tenant) ID() string { return t.id }

// Step is what a flow needs next.
type Step string

const (
	// StepDone means the flow is complete and Result.Session is set.
	StepDone         Step = "done"
	StepSecondFactor Step = "second_factor"
	StepVerifyEmail  Step = "verify_email"
)

// Result is the outcome of a flow that may sign a user in.
type Result struct {
	// Next is the next step of the flow.
	Next Step
	// Session is the new session when Next is StepDone.
	Session *IssuedSession
	Pending string
	Factors []FactorKind
}

// FactorKind names an available second factor.
type FactorKind string

const (
	FactorTOTP     FactorKind = "totp"
	FactorRecovery FactorKind = "recovery_code"
	FactorPasskey  FactorKind = "passkey"
)

// IssuedSession is a new session for the client.
type IssuedSession struct {
	// Token is the secret the client presents to use the session. Send it
	// only over a secure channel.
	Token string
	// ExpiresAt is when the session ends at the latest. It ends earlier
	// if it is idle for longer than the tenant's idle timeout, or is
	// signed out.
	ExpiresAt time.Time
}

// issue starts a session for a user who just passed method.
func (t *Tenant) issue(ctx context.Context, subject string, method authn.Method) (*Result, error) {
	token, s, err := t.sessions.Create(ctx, authn.Principal{Subject: subject, Method: method, AuthTime: t.a.now()})
	if err != nil {
		return nil, fmt.Errorf("authent: creating session: %w", err)
	}
	return &Result{
		Next:    StepDone,
		Session: &IssuedSession{Token: token, ExpiresAt: s.CreatedAt().Add(t.absolute)},
	}, nil
}
