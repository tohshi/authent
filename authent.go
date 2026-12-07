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
//		Password: &authent.PasswordPolicy{Breaches: authent.PwnedPasswords(nil)},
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
// Each tenant has its own users, sessions and settings; the same email
// address can belong to different people in different tenants. A
// single-tenant application uses the default tenant, configured with
// Config.Tenant. Others create tenants with Auth.CreateTenant and get one
// per request with Auth.Tenant or Auth.TenantByDomain.
package authent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"runtime"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/password"
	"github.com/tohshi/authent/rebac"
	"github.com/tohshi/authent/store"
)

// Auth is a configured authent. It is safe for concurrent use.
type Auth struct {
	core            core.Store
	ephemeral       store.Store
	sessionStore    store.Store
	audit           core.AccountEventStore
	observer        Observer
	hooks           Hooks
	signInChallenge *SignInChallengePolicy
	now             func() time.Time
	schema          *rebac.Schema

	// hasher and policy are nil when passwords are disabled.
	hasher                *password.Hasher
	policy                *password.Policy
	argon2Defaults        Argon2idPolicy
	argon2Max             Argon2idPolicy
	verificationBytes     int
	passwordRules         PasswordPolicy
	securityPolicy        SecurityPolicy
	passwordFloor         int
	passwordBreachChecker BreachChecker
	attestation           map[string]PasskeyAttestation
	pending               store.PendingStore
	totp                  *TOTPPolicy
	secrets               Secrets
	mailer                Mailer
	deviceKey             []byte
	counters              store.CounterStore
	passkey               *PasskeyPolicy
	orgs                  *OrganizationPolicy
	resolver              Resolver
	apiKeys               *APIKeyPolicy
	samlIDPs              map[string]samlIdentityProvider

	metadataClients      *metadataClients
	httpClient           *http.Client
	logoutClient         *http.Client
	conns                connectors
	githubWeb, githubAPI string

	def *Tenant
}

// New returns an Auth for c.
func New(c Config) (*Auth, error) {
	if c.Hooks.InsertUser != nil && c.Hooks.InsertUserWithConnection != nil ||
		c.Hooks.UserCreated != nil && c.Hooks.UserCreatedWithConnection != nil {
		return nil, errors.New("authent: only one hook for each user creation step may be configured")
	}
	if len(c.RememberDeviceKey) != 0 && len(c.RememberDeviceKey) < 32 {
		return nil, errors.New("authent: Config.RememberDeviceKey must be at least 32 bytes")
	}
	if c.Store == nil {
		return nil, errors.New("authent: Config.Store is nil")
	}
	a := &Auth{
		core:                  c.Store,
		ephemeral:             c.Ephemeral,
		observer:              c.Observer,
		hooks:                 c.Hooks,
		mailer:                c.Mailer,
		deviceKey:             slices.Clone(c.RememberDeviceKey),
		passkey:               c.Passkey,
		passwordBreachChecker: c.PasswordBreachChecker,
		securityPolicy:        c.SecurityPolicy,
		secrets:               c.Secrets,
		now:                   c.now,
		schema:                c.ReBAC,

		httpClient:      c.HTTPClient,
		metadataClients: newMetadataClients(c.ClientMetadataHTTPClient),
		conns:           connectors{m: map[string]cachedConnector{}},
		githubWeb:       c.githubWeb,
		githubAPI:       c.githubAPI,
	}
	a.securityPolicy.Defaults = *c.SecurityPolicy.Defaults.clone()
	if c.Passkey != nil {
		var err error
		if a.attestation, err = cloneAttestation(c.Passkey.Attestation); err != nil {
			return nil, err
		}
	}
	if c.Organizations != nil {
		if err := checkOrganizations(c.Organizations, c.ReBAC); err != nil {
			return nil, err
		}
		p := *c.Organizations
		p.Roles = slices.Clone(p.Roles)
		a.orgs = &p
	}
	if c.APIKeys != nil {
		var err error
		if a.apiKeys, err = checkAPIKeys(c.APIKeys); err != nil {
			return nil, err
		}
	}
	a.resolver = c.Resolver
	if a.resolver == nil {
		a.resolver = net.DefaultResolver
	}
	if a.ephemeral == nil {
		a.ephemeral = c.Store.Ephemeral()
	}
	a.counters, _ = a.ephemeral.(store.CounterStore)
	if a.counters == nil {
		a.counters = durableCounter{a}
	}
	a.audit, _ = c.Store.(core.AccountEventStore)
	a.sessionStore = a.ephemeral
	if a.audit != nil && a.ephemeral != c.Store.Ephemeral() {
		a.sessionStore = auditedSessions{Store: a.ephemeral, audit: a.audit}
	}
	// Social login needs it too, but its providers are data, which New
	// does not see: StartSocial fails without it.
	a.pending, _ = a.ephemeral.(store.PendingStore)
	if (c.TOTP != nil || c.Passkey != nil) && a.pending == nil {
		return nil, errors.New("authent: MFA requires a PendingStore")
	}
	if challenge := c.SignInChallenge; challenge != nil {
		if c.Password == nil || a.pending == nil {
			return nil, errors.New("authent: sign-in challenge requires Config.Password and a PendingStore")
		}
		if !validTenantID(challenge.Name) || challenge.Begin == nil || challenge.Verify == nil {
			return nil, errors.New("authent: sign-in challenge requires a valid name, Begin and Verify")
		}
		configured := *challenge
		a.signInChallenge = &configured
	}
	if len(c.SAMLIdentityProviders) != 0 {
		if a.pending == nil {
			return nil, errors.New("authent: SAML IdP requires a PendingStore")
		}
		idps, err := configureSAMLIdentityProviders(c.SAMLIdentityProviders)
		if err != nil {
			return nil, err
		}
		a.samlIDPs = idps
	}
	a.logoutClient = newLogoutClient()
	if a.httpClient == nil {
		a.httpClient = newProviderClient()
	}
	if a.githubWeb == "" {
		a.githubWeb, a.githubAPI = "https://github.com", "https://api.github.com"
	}
	if c.TOTP != nil {
		if c.Secrets == nil {
			return nil, errors.New("authent: TOTP requires Config.Secrets")
		}
		a.totp = c.TOTP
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
	settings, err := normalizeSettings(settings)
	if err != nil {
		return nil, fmt.Errorf("authent: Config.Tenant: %w", err)
	}
	t, err := a.newTenant(DefaultTenantID, settings)
	if err != nil {
		return nil, err
	}
	a.def = t
	return a, nil
}

func (a *Auth) setPassword(p *PasswordPolicy, params *password.Params) error {
	if len(p.Blocklist) == 0 && p.Breaches == nil {
		return errors.New("authent: password policy requires a blocklist or breach checker")
	}
	if p.ResetCompromised && (p.Breaches == nil || a.mailer == nil) {
		return errors.New("authent: compromised password reset requires a breach checker and a Mailer")
	}
	if p.History < 0 || p.History > 5 {
		return errors.New("authent: password history must be between 0 and 5")
	}
	minLen, maxLen := p.MinLength, p.MaxLength
	if minLen == 0 {
		minLen = password.DefaultMinLength
	}
	if maxLen == 0 {
		maxLen = password.DefaultMaxLength
	}
	if minLen < 8 || maxLen < 64 || maxLen < minLen || maxLen > math.MaxInt/4 {
		return fmt.Errorf("authent: invalid password lengths %d to %d", minLen, maxLen)
	}
	verifyBytes := p.VerificationMaxBytes
	if verifyBytes == 0 {
		verifyBytes = 4 * max(maxLen, password.DefaultMaxLength)
	}
	if verifyBytes < 4*maxLen {
		return errors.New("authent: password verification byte limit is below four times the maximum password length")
	}
	// Each Argon2id hash holds 64 MiB while it runs; more hashes than
	// processors would not finish sooner, only take more memory.
	concurrency := cmp.Or(a.securityPolicy.MaxArgon2id.Concurrency, runtime.GOMAXPROCS(0))
	if concurrency < 1 || concurrency > 65536 {
		return errors.New("authent: deployment hashing concurrency must be between 1 and 65536")
	}
	opts := []password.HasherOption{password.WithConcurrency(concurrency)}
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
	policy, err := newPasswordRules(minLen, maxLen, p.Breaches, p.Blocklist)
	if err != nil {
		return err
	}
	a.hasher, a.policy = h, policy
	a.argon2Defaults = Argon2idPolicy{
		Memory: params.Memory, Iterations: params.Iterations, Parallelism: params.Parallelism,
		SaltLength: params.SaltLength, KeyLength: params.KeyLength,
		Concurrency: min(runtime.GOMAXPROCS(0), concurrency),
	}
	a.argon2Max = a.securityPolicy.MaxArgon2id.inherit(a.argon2Defaults)

	a.passwordRules = PasswordPolicy{MinLength: minLen, MaxLength: maxLen, Breaches: p.Breaches, Blocklist: slices.Clone(p.Blocklist), Context: p.Context, ResetCompromised: p.ResetCompromised, History: p.History}
	a.passwordFloor = max(8, p.MinLength)
	if a.securityPolicy.MinPasswordLength != 0 {
		a.passwordFloor = a.securityPolicy.MinPasswordLength
		if a.passwordFloor < 8 || a.passwordFloor > maxLen {
			return errors.New("authent: invalid deployment minimum password length")
		}
	}
	a.verificationBytes = verifyBytes
	return nil
}

func newPasswordRules(minLen, maxLen int, breaches BreachChecker, blocklist []string) (*password.Policy, error) {
	var policyOpts []password.PolicyOption
	if len(blocklist) > 0 {
		b, err := password.NewStaticBlocklist(blocklist...)
		if err != nil {
			return nil, fmt.Errorf("authent: %w", err)
		}
		policyOpts = append(policyOpts, password.WithBlocklist(b))
	}
	if breaches == nil {
		breaches = noBreaches{}
	}
	return password.NewPolicy(minLen, maxLen, breaches, policyOpts...)
}

type noBreaches struct{}

func (noBreaches) Breached(context.Context, string) (bool, error) { return false, nil }

// Step is what a flow needs next.
type Step string

const (
	// StepDone means the flow is complete and Result.Session is set.
	StepDone         Step = "done"
	StepSecondFactor Step = "second_factor"
	// StepSignInChallenge means an application challenge must be completed.
	StepSignInChallenge Step = "sign_in_challenge"
	// StepEnrollFactor means an MFA enrollment link was sent to the verified email.
	StepEnrollFactor Step = "enroll_factor"
	StepVerifyEmail  Step = "verify_email"
	// StepLinked means CompleteSocial linked an account to the user who
	// started the flow. It issues no session.
	StepLinked Step = "linked"
)

// Result is the outcome of a flow that may sign a user in.
type Result struct {
	// Next is the next step of the flow.
	Next Step
	// Session is the new session when Next is StepDone.
	Session *IssuedSession
	Pending string
	Factors []FactorKind
	// Challenge describes the next step when Next is StepSignInChallenge.
	Challenge *SignInChallenge
	// ReturnTo is where to send the user when the flow ends, as the
	// application asked when it started the flow, such as with
	// SocialStart.ReturnTo. It is empty if it did not ask.
	ReturnTo string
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
	return t.issueVia(ctx, subject, method, "")
}

// issueVia starts a session for a user who just passed method, vouched
// for by organization via if it is not empty.
func (t *Tenant) issueVia(ctx context.Context, subject string, method authn.Method, via string) (*Result, error) {
	token, s, err := t.startSession(ctx, authn.Principal{Subject: subject, Method: method, AuthTime: t.a.now(), Via: via})
	if err != nil {
		return nil, fmt.Errorf("authent: creating session: %w", err)
	}
	return &Result{
		Next:    StepDone,
		Session: &IssuedSession{Token: token, ExpiresAt: s.CreatedAt().Add(t.absolute)},
	}, nil
}
