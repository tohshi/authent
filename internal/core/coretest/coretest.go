// Package coretest is the conformance suite for core.Store
// implementations. authent runs it against its memory store, and the
// integration module runs it against sqlstore on real databases.
package coretest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/tohshi/authent/internal/core"
)

// Config describes the store under test.
type Config struct {
	// NewStore returns a new, empty store on every call.
	NewStore func(t *testing.T) core.Store
	// InsertRow, if set, writes the identity row for an Insert hook of s
	// in tx, as an application would. Stores without rows leave it nil.
	InsertRow func(ctx context.Context, s core.Store, tx any, tenant, id string, n core.NewIdentity) error
	// NewID returns an ID that InsertRow accepts.
	NewID func() string
}

// Run runs the conformance suite as subtests of t.
func Run(t *testing.T, c Config) {
	if c.NewID == nil {
		c.NewID = core.NewUUIDv7
	}
	tests := []struct {
		name string
		fn   func(*testing.T, Config, core.Store)
	}{
		{"CreateAndFind", testCreateAndFind},
		{"DuplicateEmail", testDuplicateEmail},
		{"Tenants", testTenants},
		{"NoPassword", testNoPassword},
		{"SetPassword", testSetPassword},
		{"ReplacePassword", testReplacePassword},
		{"EmailExactMatch", testEmailExactMatch},
		{"InsertHook", testInsertHook},
		{"HookErrorsRollBack", testHookErrorsRollBack},
		{"ConcurrentCreate", testConcurrentCreate},
		{"ConcurrentCreateWithInsertHook", testConcurrentCreateWithInsertHook},
		{"TenantRecords", testTenantRecords},
		{"CredentialTenants", testCredentialTenants},
		{"Links", testLinks},
		{"LinkWithInsertHook", testLinkWithInsertHook},
		{"ResetRemovesLinks", testResetRemovesLinks},
		{"SignUpToken", testSignUpToken},
		{"DisableEndsFlowTokens", testDisableEndsFlowTokens},
		{"ConcurrentLink", testConcurrentLink},
		{"Relationships", testRelationships},
		{"ConcurrentUserDeletionAndGrant", testConcurrentUserDeletionAndGrant},
		{"ConcurrentTOTP", testConcurrentTOTP},
		{"PasskeySignCount", testPasskeySignCount},
		{"DeleteIdentityCascade", testDeleteIdentityCascade},
		{"PasswordOnce", testPasswordOnce},
		{"ChangeEmail", testChangeEmail},
		{"ListIdentities", testListIdentities},
		{"FactorRemoval", testFactorRemoval},
		{"RemovePasskey", testRemovePasskey},
		{"OAuthBySubject", testOAuthBySubject},
		{"Organizations", testOrganizations},
		{"Membership", testMembership},
		{"ConcurrentOrganizationDeletionAndMembership", testConcurrentOrganizationDeletionAndMembership},
		{"Invitations", testInvitations},
		{"AcceptInvitation", testAcceptInvitation},
		{"ConcurrentAcceptInvitation", testConcurrentAcceptInvitation},
		{"JoinAndRemoveMembership", testJoinAndRemoveMembership},
		{"ConcurrentRoleChanges", testConcurrentRoleChanges},
		{"Domains", testDomains},
		{"ConcurrentDomainVerification", testConcurrentDomainVerification},
		{"SCIMConnections", testSCIMConnections},
		{"SCIMResources", testSCIMResources},
		{"APIKeys", testAPIKeys},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.fn(t, c, c.NewStore(t))
		})
	}
}

var ctx = context.Background()

const tenantA, tenantB = "tenant-a", "tenant-b"

func create(t *testing.T, s core.Store, tenant, email, hash string) core.Identity {
	t.Helper()
	id, err := s.CreateIdentity(ctx, tenant, core.NewIdentity{Email: email}, hash, core.Hooks{})
	if err != nil {
		t.Fatalf("CreateIdentity(%s, %s): %v", tenant, email, err)
	}
	if id.ID == "" || id.Email != email || id.EmailVerified || id.Disabled {
		t.Fatalf("CreateIdentity(%s, %s) = %+v", tenant, email, id)
	}
	return id
}

func wantPassword(t *testing.T, s core.Store, tenant, email string, want core.Identity, wantHash string) {
	t.Helper()
	got, hash, err := s.PasswordByEmail(ctx, tenant, email)
	if err != nil || got != want || hash != wantHash {
		t.Errorf("PasswordByEmail(%s, %s) = %+v, %q, %v, want %+v, %q", tenant, email, got, hash, err, want, wantHash)
	}
}

func wantNoPassword(t *testing.T, s core.Store, tenant, email string) {
	t.Helper()
	if got, hash, err := s.PasswordByEmail(ctx, tenant, email); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("PasswordByEmail(%s, %s) = %+v, %q, %v, want ErrNotFound", tenant, email, got, hash, err)
	}
}

func testCreateAndFind(t *testing.T, _ Config, s core.Store) {
	id := create(t, s, tenantA, "alice@example.com", "h1")
	wantPassword(t, s, tenantA, "alice@example.com", id, "h1")
	if got, err := s.Identity(ctx, tenantA, id.ID); err != nil || got != id {
		t.Errorf("Identity = %+v, %v, want %+v", got, err, id)
	}
	if _, err := s.Identity(ctx, tenantA, core.NewUUIDv7()); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("Identity(unknown): err = %v, want ErrNotFound", err)
	}
	wantNoPassword(t, s, tenantA, "bob@example.com")

	verified, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "carol@example.com", EmailVerified: true}, "h2", core.Hooks{})
	if err != nil || !verified.EmailVerified {
		t.Fatalf("CreateIdentity(verified) = %+v, %v", verified, err)
	}
	if got, err := s.Identity(ctx, tenantA, verified.ID); err != nil || got != verified {
		t.Errorf("Identity(verified) = %+v, %v, want %+v", got, err, verified)
	}
	if verified.ID == id.ID {
		t.Error("two identities share an ID")
	}
	if s.Ephemeral() == nil {
		t.Error("Ephemeral() = nil")
	}
}

func testDuplicateEmail(t *testing.T, _ Config, s core.Store) {
	id := create(t, s, tenantA, "alice@example.com", "h1")
	if _, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "alice@example.com"}, "h2", core.Hooks{}); !errors.Is(err, core.ErrExists) {
		t.Errorf("second CreateIdentity: err = %v, want ErrExists", err)
	}
	wantPassword(t, s, tenantA, "alice@example.com", id, "h1")
}

func testTenants(t *testing.T, _ Config, s core.Store) {
	a := create(t, s, tenantA, "alice@example.com", "ha")
	if _, err := s.Identity(ctx, tenantB, a.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("Identity(b, a's ID): err = %v, want ErrNotFound", err)
	}
	wantNoPassword(t, s, tenantB, "alice@example.com")
	if err := s.SetPassword(ctx, tenantB, a.ID, "evil"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("SetPassword(b, a's ID): err = %v, want ErrNotFound", err)
	}
	if ok, err := s.ReplacePassword(ctx, tenantB, a.ID, "ha", "evil"); ok || err != nil {
		t.Errorf("ReplacePassword(b, a's ID) = %v, %v, want false", ok, err)
	}

	// The same email is a different person in another tenant.
	b := create(t, s, tenantB, "alice@example.com", "hb")
	if a.ID == b.ID {
		t.Error("identities in two tenants share an ID")
	}
	wantPassword(t, s, tenantA, "alice@example.com", a, "ha")
	wantPassword(t, s, tenantB, "alice@example.com", b, "hb")
	if _, err := s.Identity(ctx, tenantA, b.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("Identity(a, b's ID): err = %v, want ErrNotFound", err)
	}
}

func testNoPassword(t *testing.T, _ Config, s core.Store) {
	id := create(t, s, tenantA, "alice@example.com", "")
	wantNoPassword(t, s, tenantA, "alice@example.com")
	if got, err := s.Identity(ctx, tenantA, id.ID); err != nil || got != id {
		t.Errorf("Identity = %+v, %v", got, err)
	}
	if err := s.SetPassword(ctx, tenantA, id.ID, "h1"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	wantPassword(t, s, tenantA, "alice@example.com", id, "h1")
}

func testSetPassword(t *testing.T, _ Config, s core.Store) {
	id := create(t, s, tenantA, "alice@example.com", "h1")
	if err := s.SetPassword(ctx, tenantA, id.ID, "h2"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	wantPassword(t, s, tenantA, "alice@example.com", id, "h2")
	if err := s.SetPassword(ctx, tenantA, core.NewUUIDv7(), "h3"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("SetPassword(unknown): err = %v, want ErrNotFound", err)
	}
}

func testReplacePassword(t *testing.T, _ Config, s core.Store) {
	id := create(t, s, tenantA, "alice@example.com", "h1")
	if ok, err := s.ReplacePassword(ctx, tenantA, id.ID, "other", "h2"); ok || err != nil {
		t.Errorf("ReplacePassword(stale) = %v, %v, want false", ok, err)
	}
	wantPassword(t, s, tenantA, "alice@example.com", id, "h1")
	if ok, err := s.ReplacePassword(ctx, tenantA, id.ID, "h1", "h2"); !ok || err != nil {
		t.Errorf("ReplacePassword = %v, %v, want true", ok, err)
	}
	wantPassword(t, s, tenantA, "alice@example.com", id, "h2")
}

// testEmailExactMatch guards against case-insensitive collations on
// application tables: emails are compared byte by byte.
func testEmailExactMatch(t *testing.T, _ Config, s core.Store) {
	create(t, s, tenantA, "alice@example.com", "h1")
	for _, email := range []string{"ALICE@example.com", "alice@example.com ", "alice@example.co"} {
		wantNoPassword(t, s, tenantA, email)
	}
}

func insertHook(c Config, s core.Store, id string, calls *int) func(context.Context, any, string, core.NewIdentity) (string, error) {
	return func(ctx context.Context, tx any, tenant string, n core.NewIdentity) (string, error) {
		*calls++
		if c.InsertRow != nil {
			if err := c.InsertRow(ctx, s, tx, tenant, id, n); err != nil {
				return "", err
			}
		}
		return id, nil
	}
}

func testInsertHook(t *testing.T, c Config, s core.Store) {
	want := c.NewID()
	var inserts, created int
	var seen core.Identity
	id, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "alice@example.com", EmailVerified: true}, "h1", core.Hooks{
		Insert: insertHook(c, s, want, &inserts),
		Created: func(_ context.Context, _ any, tenant string, id core.Identity) error {
			created++
			if tenant != tenantA {
				return fmt.Errorf("the Created hook got tenant %q", tenant)
			}
			seen = id
			return nil
		},
	})
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	wantID := core.Identity{ID: want, Email: "alice@example.com", EmailVerified: true}
	if id != wantID || seen != wantID || inserts != 1 || created != 1 {
		t.Fatalf("CreateIdentity = %+v, Created saw %+v, hooks called %d and %d times", id, seen, inserts, created)
	}
	wantPassword(t, s, tenantA, "alice@example.com", wantID, "h1")
}

func testHookErrorsRollBack(t *testing.T, c Config, s core.Store) {
	boom := errors.New("boom")
	var calls int
	for name, h := range map[string]core.Hooks{
		"Insert fails":                     {Insert: func(context.Context, any, string, core.NewIdentity) (string, error) { return "", boom }},
		"Created fails after store insert": {Created: func(context.Context, any, string, core.Identity) error { return boom }},
		"Created fails after Insert": {
			Insert:  insertHook(c, s, c.NewID(), &calls),
			Created: func(context.Context, any, string, core.Identity) error { return boom },
		},
	} {
		if _, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "alice@example.com"}, "h1", h); !errors.Is(err, boom) {
			t.Errorf("%s: err = %v, want the hook's error", name, err)
		}
		wantNoPassword(t, s, tenantA, "alice@example.com")
	}
	// Nothing was left behind, so the email is still free.
	create(t, s, tenantA, "alice@example.com", "h1")
}

func testConcurrentCreate(t *testing.T, _ Config, s core.Store) {
	concurrentCreate(t, s, func() core.Hooks { return core.Hooks{} })
}

// testConcurrentCreateWithInsertHook races creations whose rows a hook
// writes, so that they can pass the store's own check for the email and
// fail on the unique index instead.
func testConcurrentCreateWithInsertHook(t *testing.T, c Config, s core.Store) {
	concurrentCreate(t, s, func() core.Hooks {
		var calls int
		return core.Hooks{Insert: insertHook(c, s, c.NewID(), &calls)}
	})
}

func concurrentCreate(t *testing.T, s core.Store, hooks func() core.Hooks) {
	const n = 8
	var (
		wg              sync.WaitGroup
		mu              sync.Mutex
		created, exists int
		others          []error
	)
	for range n {
		wg.Go(func() {
			_, err := s.CreateIdentity(ctx, tenantA, core.NewIdentity{Email: "alice@example.com"}, "h", hooks())
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				created++
			case errors.Is(err, core.ErrExists):
				exists++
			default:
				others = append(others, err)
			}
		})
	}
	wg.Wait()
	if created != 1 || exists != n-1 {
		t.Errorf("%d concurrent creations: %d succeeded, %d ErrExists, other errors %v", n, created, exists, others)
	}
}
