package authent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/password"
)

var ctx = context.Background()

// cheap makes hashing fast; the hash format does not depend on the cost.
var cheap = &password.Params{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}

const pw = "correct horse battery staple"

var testSecrets, _ = AESGCM(Key{ID: "test", Bytes: make([]byte, 32)})

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type recorder struct {
	mu     sync.Mutex
	events []Event
}

func (r *recorder) Observe(_ context.Context, e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e.Duration = 0
	r.events = append(r.events, e)
}

func (r *recorder) take() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.events
	r.events = nil
	return out
}

type fixture struct {
	a     *Auth
	t     *Tenant
	store *MemoryStore
	clock *clock
	obs   *recorder
}

func newFixture(t *testing.T, edit func(*Config)) *fixture {
	t.Helper()
	f := &fixture{store: NewMemoryStore(), clock: &clock{t: time.Unix(1_800_000_000, 0)}, obs: &recorder{}}
	c := Config{
		Store:    f.store,
		Password: &PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		Secrets:  testSecrets,
		Observer: f.obs,
		argon2:   cheap,
		now:      f.clock.now,
	}
	if edit != nil {
		edit(&c)
	}
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	f.a, f.t = a, a.Default()
	return f
}

func (f *fixture) createPasswordSession(t *testing.T, email string) (string, *IssuedSession) {
	t.Helper()
	return provisionPasswordSession(t, f.t, email)
}

func wantReject(t *testing.T, err error, kind error, code Code) {
	t.Helper()
	if !errors.Is(err, kind) || CodeOf(err) != code {
		t.Errorf("err = %v, want %v with code %s", err, kind, code)
	}
	if kind != ErrUnauthenticated && errors.Is(err, ErrUnauthenticated) {
		t.Errorf("err = %v wraps ErrUnauthenticated", err)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	for name, c := range map[string]Config{
		"no store":         {},
		"short minimum":    {Store: NewMemoryStore(), Password: &PasswordPolicy{Blocklist: []string{"test only blocked password"}, MinLength: 7}},
		"max below min":    {Store: NewMemoryStore(), Password: &PasswordPolicy{Blocklist: []string{"test only blocked password"}, MinLength: 20, MaxLength: 10}},
		"short pepper":     {Store: NewMemoryStore(), Password: &PasswordPolicy{Blocklist: []string{"test only blocked password"}, Pepper: &Pepper{ID: "p", Key: []byte("short")}}},
		"bad pepper ID":    {Store: NewMemoryStore(), Password: &PasswordPolicy{Blocklist: []string{"test only blocked password"}, Pepper: &Pepper{ID: "p-1", Key: make([]byte, 32)}}},
		"negative timeout": {Store: NewMemoryStore(), Tenant: &TenantSettings{Session: SessionPolicy{IdleTimeout: -time.Second}}},
		"bad provider":     {Store: NewMemoryStore(), Tenant: &TenantSettings{Providers: []Provider{Google("", "s", "https://example.com/cb")}}},
	} {
		c.argon2 = cheap
		if _, err := New(c); err == nil {
			t.Errorf("%s: New succeeded", name)
		}
	}
}

func TestCreatePasswordAndSignIn(t *testing.T) {
	f := newFixture(t, nil)
	sub, issued := f.createPasswordSession(t, "Alice@Example.COM")
	if want := f.clock.now().Add(defaultAbsoluteTimeout); !issued.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", issued.ExpiresAt, want)
	}
	s, err := f.t.Session(ctx, issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	want := Session{ID: s.ID, Tenant: DefaultTenantID, Subject: sub, AuthTime: f.clock.now(), AMR: []string{"pwd"}, CreatedAt: f.clock.now(), ExpiresAt: issued.ExpiresAt}
	if s.ID == "" || s.ID == issued.Token || !equalSession(*s, want) {
		t.Errorf("Session = %+v, want %+v", *s, want)
	}

	// The email was normalized, so any spelling of it signs in.
	for _, email := range []string{"alice@example.com", "ALICE@EXAMPLE.COM"} {
		res, err := f.t.SignIn(ctx, Password{Email: email, Password: pw})
		if err != nil {
			t.Fatalf("SignIn(%s): %v", email, err)
		}
		if res.Next != StepDone || res.Session.Token == issued.Token {
			t.Fatalf("SignIn = %+v", res)
		}
		if s, err := f.t.Session(ctx, res.Session.Token); err != nil || s.Subject != sub {
			t.Fatalf("Session after SignIn = %+v, %v", s, err)
		}
	}
}

func equalSession(a, b Session) bool {
	return a.ID == b.ID && a.Tenant == b.Tenant && a.Subject == b.Subject && a.AuthTime.Equal(b.AuthTime) &&
		slices.Equal(a.AMR, b.AMR) && a.CreatedAt.Equal(b.CreatedAt) && a.ExpiresAt.Equal(b.ExpiresAt)
}

func TestCreatePasswordRejections(t *testing.T) {
	breachErr := errors.New("breach API down")
	f := newFixture(t, func(c *Config) {
		c.Password.Blocklist = []string{"password password"}
		c.Password.Breaches = breaches{"pwned pwned pwned": true, "error error error": false}
	})
	f.createPasswordSession(t, "alice@example.com")
	for _, tc := range []struct {
		in   SignUp
		kind error
		code Code
	}{
		{SignUp{Email: "alice@example.com", Password: pw}, ErrConflict, CodeAccountExists},
		{SignUp{Email: "ALICE@example.com", Password: pw}, ErrConflict, CodeAccountExists},
		{SignUp{Email: "not an email", Password: pw}, ErrInvalidInput, CodeInvalidEmail},
		{SignUp{Email: "bob@example.com", Password: "short"}, ErrInvalidInput, CodePasswordTooShort},
		{SignUp{Email: "bob@example.com", Password: strings.Repeat("a", 1025)}, ErrInvalidInput, CodePasswordTooLong},
		{SignUp{Email: "bob@example.com", Password: "password password"}, ErrInvalidInput, CodePasswordBlocked},
		{SignUp{Email: "bob@example.com", Password: "pwned pwned pwned"}, ErrInvalidInput, CodePasswordBreached},
		{SignUp{Email: "bob@example.com", Password: "bad \xff utf-8 password"}, ErrInvalidInput, CodeInvalidPassword},
	} {
		id, err := f.t.Users().CreatePassword(ctx, tc.in)
		if id != "" {
			t.Errorf("CreatePassword returned ID %q on rejection", id)
		}
		wantReject(t, err, tc.kind, tc.code)
	}

	// A failed breach check is a server error, not a rejection.
	f = newFixture(t, func(c *Config) { c.Password.Breaches = failingBreaches{breachErr} })
	_, err := f.t.Users().CreatePassword(ctx, SignUp{Email: "bob@example.com", Password: pw})
	if !errors.Is(err, breachErr) || CodeOf(err) != "" || errors.Is(err, ErrInvalidInput) {
		t.Errorf("CreatePassword with failing breach check: err = %v", err)
	}
}

type breaches map[string]bool

func (b breaches) Breached(_ context.Context, pw string) (bool, error) { return b[pw], nil }

type failingBreaches struct{ err error }

func (f failingBreaches) Breached(context.Context, string) (bool, error) { return false, f.err }

func TestSignInRejections(t *testing.T) {
	f := newFixture(t, nil)
	sub, issued := f.createPasswordSession(t, "alice@example.com")
	f.obs.take()
	for _, tc := range []struct {
		c    Password
		code Code // in the Event
	}{
		{Password{Email: "alice@example.com", Password: "wrong password!!"}, CodeInvalidCredentials},
		{Password{Email: "alice@example.com", Password: ""}, CodeInvalidCredentials},
		{Password{Email: "bob@example.com", Password: pw}, CodeUnknownUser},
		{Password{Email: "not an email", Password: pw}, CodeUnknownUser},
		{Password{Email: "alice@example.com", Password: strings.Repeat("a", 4097)}, CodeInvalidCredentials},
	} {
		res, err := f.t.SignIn(ctx, tc.c)
		if res != nil {
			t.Errorf("SignIn(%+v) = %+v", tc.c, res)
		}
		wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
		ev := f.obs.take()
		if len(ev) != 1 || ev[0] != (Event{Tenant: DefaultTenantID, Op: OpSignIn, Outcome: OutcomeRejected, Code: tc.code}) {
			t.Errorf("SignIn(%q) events = %+v", tc.c.Email, ev)
		}
	}

	_, err := f.t.SignIn(ctx, nil)
	wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)

	// A disabled user can neither sign in nor use a session.
	if err := f.t.Users().SetDisabled(ctx, sub, true); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	_, err = f.t.Session(ctx, issued.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	if ev := f.obs.take(); len(ev) != 4 || ev[1].Op != OpSetUserDisabled || ev[2].Code != CodeAccountDisabled || ev[3].Code != CodeAccountDisabled {
		t.Errorf("events for a disabled user = %+v", ev)
	}
	// Disabling is not signing out: the session works again once the
	// user is enabled.
	if err := f.t.Users().SetDisabled(ctx, sub, false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.Session(ctx, issued.Token); err != nil {
		t.Errorf("Session after enabling the user: %v", err)
	}
}

func TestPasswordsDisabled(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Password = nil })
	_, err := f.t.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw})
	wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
	_, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
	err = f.t.Users().ImportPasswordHash(ctx, "x", "y")
	wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
}

func TestSessions(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Tenant = &TenantSettings{Session: SessionPolicy{IdleTimeout: time.Hour, AbsoluteTimeout: 3 * time.Hour}}
	})
	_, issued := f.createPasswordSession(t, "alice@example.com")
	if want := f.clock.now().Add(3 * time.Hour); !issued.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", issued.ExpiresAt, want)
	}
	for _, token := range []string{"", "garbage", issued.Token + "x"} {
		_, err := f.t.Session(ctx, token)
		wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	}

	// Activity keeps the session alive until its absolute timeout.
	for range 2 {
		f.clock.advance(50 * time.Minute)
		if _, err := f.t.Session(ctx, issued.Token); err != nil {
			t.Fatalf("Session after %v: %v", 50*time.Minute, err)
		}
	}
	f.clock.advance(61 * time.Minute)
	_, err := f.t.Session(ctx, issued.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)

	res, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	f.clock.advance(50 * time.Minute)
	if _, err := f.t.Session(ctx, res.Session.Token); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(50 * time.Minute)
	if _, err := f.t.Session(ctx, res.Session.Token); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(81 * time.Minute)
	_, err = f.t.Session(ctx, res.Session.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)

	// Signing out ends the session; signing out again is not an error.
	res, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := f.t.SignOut(ctx, res.Session.Token); err != nil {
			t.Fatalf("SignOut: %v", err)
		}
	}
	_, err = f.t.Session(ctx, res.Session.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	if err := f.t.SignOut(ctx, "garbage"); err != nil {
		t.Errorf("SignOut(garbage) = %v", err)
	}
}

func TestSessionsAreBoundToTheirTenant(t *testing.T) {
	f := newFixture(t, nil)
	_, issued := f.createPasswordSession(t, "alice@example.com")
	other, err := f.a.newTenant("other", TenantSettings{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.Session(ctx, issued.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	if err := other.SignOut(ctx, issued.Token); err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.Session(ctx, issued.Token); err != nil {
		t.Errorf("SignOut in another tenant ended the session: %v", err)
	}
	_, err = other.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
}

type missingIdentityStore struct {
	Store
	deleted string
}

func (s *missingIdentityStore) Identity(ctx context.Context, tenant, id string) (core.Identity, error) {
	if tenant == DefaultTenantID && id == s.deleted {
		return core.Identity{}, core.ErrNotFound
	}
	return s.Store.Identity(ctx, tenant, id)
}

func TestSessionOfDeletedUser(t *testing.T) {
	s := &missingIdentityStore{}
	f := newFixture(t, func(c *Config) {
		s.Store = c.Store
		c.Store = s
	})
	sub, issued := f.createPasswordSession(t, "alice@example.com")
	s.deleted = sub
	_, err := f.t.Session(ctx, issued.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	// The session itself is gone, not just rejected.
	sessions, err := f.store.Ephemeral().ListSessions(ctx, DefaultTenantID, sub)
	if err != nil || len(sessions) != 0 {
		t.Errorf("listing sessions after user deletion returned %d sessions, %v", len(sessions), err)
	}
}

func TestImportPasswordHash(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Password.Pepper = &Pepper{ID: "p1", Key: make([]byte, 32)} })
	sub, _ := f.createPasswordSession(t, "alice@example.com")
	users := f.t.Users()

	legacy, err := bcrypt.GenerateFromPassword([]byte("imported password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := users.ImportPasswordHash(ctx, sub, string(legacy)); err != nil {
		t.Fatalf("ImportPasswordHash(bcrypt): %v", err)
	}
	_, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if _, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: "imported password"}); err != nil {
		t.Fatalf("SignIn with the imported password: %v", err)
	}
	// The bcrypt hash was replaced with a current Argon2id hash.
	_, hash, _ := f.store.PasswordByEmail(ctx, DefaultTenantID, "alice@example.com")
	if !strings.HasPrefix(hash, "$argon2id$") || !strings.Contains(hash, "keyid=p1") {
		t.Errorf("hash after sign-in = %s", hash)
	}
	if _, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: "imported password"}); err != nil {
		t.Fatalf("SignIn with the rehashed password: %v", err)
	}

	for name, h := range map[string]string{
		"empty":          "",
		"unknown format": "md5$abc",
		"bcrypt too costly": func() string {
			b := slices.Clone(legacy)
			copy(b[4:6], "31")
			return string(b)
		}(),
		"unknown pepper": strings.Replace(hash, "keyid=p1", "keyid=p9", 1),
	} {
		t.Run(name, func(t *testing.T) {
			wantReject(t, users.ImportPasswordHash(ctx, sub, h), ErrInvalidInput, CodeInvalidPasswordHash)
		})
	}
	err = users.ImportPasswordHash(ctx, core.NewUUIDv7(), string(legacy))
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
}

func TestRetiredPepperIsReplaced(t *testing.T) {
	st := NewMemoryStore()
	newAuth := func(p *PasswordPolicy) *Tenant {
		a, err := New(Config{Store: st, Password: p, argon2: cheap})
		if err != nil {
			t.Fatal(err)
		}
		return a.Default()
	}
	k1, k2 := make([]byte, 32), make([]byte, 32)
	k2[0] = 1
	old := newAuth(&PasswordPolicy{Blocklist: []string{"test only blocked password"}, Pepper: &Pepper{ID: "k1", Key: k1}})
	if _, err := old.Users().CreatePassword(ctx, SignUp{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	cur := newAuth(&PasswordPolicy{Blocklist: []string{"test only blocked password"}, Pepper: &Pepper{ID: "k2", Key: k2}, RetiredPeppers: []Pepper{{ID: "k1", Key: k1}}})
	if _, err := cur.SignIn(ctx, Password{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	_, hash, _ := st.PasswordByEmail(ctx, DefaultTenantID, "alice@example.com")
	if !strings.Contains(hash, "keyid=k2") {
		t.Errorf("hash after sign-in = %s, want it keyed with k2", hash)
	}
	// Without the retired pepper the old hash could not have been checked.
	gone := newAuth(&PasswordPolicy{Blocklist: []string{"test only blocked password"}, Pepper: &Pepper{ID: "k3", Key: k2}})
	_, err := gone.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err == nil || errors.Is(err, ErrUnauthenticated) {
		t.Errorf("SignIn with an unknown pepper: err = %v, want a server error", err)
	}
}

func TestHooks(t *testing.T) {
	var calls []string
	f := newFixture(t, func(c *Config) {
		c.Hooks = Hooks{
			InsertUser: func(_ context.Context, tx DBTX, u NewUser) (string, error) {
				calls = append(calls, fmt.Sprintf("insert %s %s %v %v", u.Tenant, u.Email, u.EmailVerified, tx == nil))
				if u.Email == "fail-insert@example.com" {
					return "", errors.New("insert failed")
				}
				if u.Email == "empty@example.com" {
					return "", nil
				}
				return "user-" + u.Email, nil
			},
			UserCreated: func(_ context.Context, tx DBTX, u User) error {
				calls = append(calls, fmt.Sprintf("created %s %s %s %v", u.Tenant, u.ID, u.Email, tx == nil))
				if u.Email == "fail-created@example.com" {
					return errors.New("created failed")
				}
				return nil
			},
		}
	})
	sub, _ := f.createPasswordSession(t, "Alice@example.com")
	if sub != "user-alice@example.com" {
		t.Errorf("subject = %q, want the ID InsertUser returned", sub)
	}
	want := []string{"insert default alice@example.com false true", "created default user-alice@example.com alice@example.com true"}
	if !slices.Equal(calls, want) {
		t.Errorf("hook calls = %q, want %q", calls, want)
	}
	for _, email := range []string{"fail-insert@example.com", "fail-created@example.com", "empty@example.com"} {
		_, err := f.t.Users().CreatePassword(ctx, SignUp{Email: email, Password: pw})
		if err == nil || CodeOf(err) != "" {
			t.Errorf("CreatePassword(%s): err = %v, want a hook failure", email, err)
		}
		// Nothing was created, so the email is still free.
		if _, _, err := f.store.PasswordByEmail(ctx, DefaultTenantID, email); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("%s exists after a failed hook", email)
		}
	}
}

func TestObserver(t *testing.T) {
	f := newFixture(t, nil)
	sub, issued := f.createPasswordSession(t, "alice@example.com")
	_, _ = f.t.Users().CreatePassword(ctx, SignUp{Email: "alice@example.com", Password: pw})
	_ = f.t.SignOut(ctx, issued.Token)
	_, _ = f.t.Session(ctx, issued.Token)
	got := f.obs.take()
	want := []Event{
		{Tenant: DefaultTenantID, Op: OpCreatePasswordUser, Outcome: OutcomeSuccess, Subject: sub},
		{Tenant: DefaultTenantID, Op: OpSignIn, Outcome: OutcomeSuccess, Subject: sub},
		{Tenant: DefaultTenantID, Op: OpCreatePasswordUser, Outcome: OutcomeRejected, Code: CodeAccountExists},
		{Tenant: DefaultTenantID, Op: OpSignOut, Outcome: OutcomeSuccess},
		{Tenant: DefaultTenantID, Op: OpSession, Outcome: OutcomeRejected, Code: CodeInvalidSession},
	}
	if !slices.Equal(got, want) {
		t.Errorf("events:\n got %+v\nwant %+v", got, want)
	}
	for _, e := range got {
		text := fmt.Sprintf("%+v", e)
		for _, secret := range []string{pw, issued.Token, "alice@example.com"} {
			if strings.Contains(text, secret) {
				t.Errorf("event %s contains a secret", text)
			}
		}
	}

	// A panicking Observer does not break the flow.
	f = newFixture(t, func(c *Config) {
		c.Observer = ObserverFunc(func(context.Context, Event) { panic("observer bug") })
	})
	f.createPasswordSession(t, "alice@example.com")
}

// failingStore fails every operation, as a database outage would.
type failingStore struct{ *MemoryStore }

var errOutage = errors.New("database is down")

func (failingStore) CreateIdentity(context.Context, string, core.NewIdentity, string, core.Hooks) (core.Identity, error) {
	return core.Identity{}, errOutage
}

func (failingStore) Identity(context.Context, string, string) (core.Identity, error) {
	return core.Identity{}, errOutage
}

func (failingStore) PasswordByEmail(context.Context, string, string) (core.Identity, string, error) {
	return core.Identity{}, "", errOutage
}

func (failingStore) SetPassword(context.Context, string, string, string) error { return errOutage }

func TestStoreFailuresAreNotRejections(t *testing.T) {
	healthy := newFixture(t, nil)
	_, issued := healthy.createPasswordSession(t, "alice@example.com")
	f := newFixture(t, func(c *Config) {
		c.Store = failingStore{healthy.store}
		c.Mailer = &testMailer{}
	})
	_, errUp := f.t.SignUp(ctx, SignUp{Email: "bob@example.com", Password: pw})
	_, errIn := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	_, errSession := f.t.Session(ctx, issued.Token)
	errImport := f.t.Users().ImportPasswordHash(ctx, "id", "$2b$04$"+strings.Repeat("a", 53))
	for name, err := range map[string]error{"SignUp": errUp, "SignIn": errIn, "Session": errSession, "ImportPasswordHash": errImport} {
		if !errors.Is(err, errOutage) || CodeOf(err) != "" || errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: err = %v, want the store's error only", name, err)
		}
	}
	if ev := f.obs.take(); len(ev) != 4 || ev[0].Outcome != OutcomeError || ev[0].Code != "" {
		t.Errorf("events = %+v", ev)
	}
}

func TestError(t *testing.T) {
	cause := errors.New("cause")
	err := fmt.Errorf("wrapped: %w", &Error{Code: CodeInvalidEmail, Kind: ErrInvalidInput, Err: cause})
	if !errors.Is(err, ErrInvalidInput) || !errors.Is(err, cause) || CodeOf(err) != CodeInvalidEmail {
		t.Errorf("err = %v", err)
	}
	if got := err.Error(); got != "wrapped: authent: invalid_email: cause" {
		t.Errorf("Error() = %q", got)
	}
	if got := reject(ErrConflict, CodeAccountExists).Error(); got != "authent: account_exists" {
		t.Errorf("Error() = %q", got)
	}
	if CodeOf(nil) != "" || CodeOf(cause) != "" {
		t.Error("CodeOf of a non-authent error is not empty")
	}
}
