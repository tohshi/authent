package coretest

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/internal/webauthn"
)

func wantTenant(t *testing.T, s core.Store, want core.Tenant) {
	t.Helper()
	got, err := s.Tenant(ctx, want.ID)
	if err != nil || !equalTenant(got, want) {
		t.Errorf("Tenant(%s) = %+v, %v, want %+v", want.ID, got, err, want)
	}
	if want.Domain == "" {
		return
	}
	got, err = s.TenantByDomain(ctx, want.Domain)
	if err != nil || !equalTenant(got, want) {
		t.Errorf("TenantByDomain(%s) = %+v, %v, want %+v", want.Domain, got, err, want)
	}
}

func equalTenant(a, b core.Tenant) bool {
	return a.ID == b.ID && a.Domain == b.Domain && a.Disabled == b.Disabled && bytes.Equal(a.Settings, b.Settings)
}

func testTenantRecords(t *testing.T, _ Config, s core.Store) {
	a := core.Tenant{ID: tenantA, Domain: "a.example.com", Settings: []byte(`{"name":"A"}`)}
	if err := s.CreateTenant(ctx, a); err != nil {
		t.Fatalf("CreateTenant(a): %v", err)
	}
	wantTenant(t, s, a)
	for _, id := range []string{tenantB, "TENANT-A", tenantA + " "} {
		if got, err := s.Tenant(ctx, id); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("Tenant(%q) = %+v, %v, want ErrNotFound", id, got, err)
		}
	}
	for _, d := range []string{"", "b.example.com", "A.EXAMPLE.COM"} {
		if got, err := s.TenantByDomain(ctx, d); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("TenantByDomain(%q) = %+v, %v, want ErrNotFound", d, got, err)
		}
	}

	for name, dup := range map[string]core.Tenant{
		"same ID":     {ID: tenantA, Domain: "other.example.com", Settings: []byte(`{}`)},
		"same domain": {ID: tenantB, Domain: a.Domain, Settings: []byte(`{}`)},
	} {
		if err := s.CreateTenant(ctx, dup); !errors.Is(err, core.ErrExists) {
			t.Errorf("CreateTenant(%s): err = %v, want ErrExists", name, err)
		}
	}
	wantTenant(t, s, a)

	// Tenants without a domain do not conflict with each other.
	b := core.Tenant{ID: tenantB, Settings: []byte(`{}`)}
	c := core.Tenant{ID: "tenant-c", Settings: []byte(`{}`)}
	for _, tn := range []core.Tenant{b, c} {
		if err := s.CreateTenant(ctx, tn); err != nil {
			t.Fatalf("CreateTenant(%s): %v", tn.ID, err)
		}
		wantTenant(t, s, tn)
	}

	// Moving a's domain to b frees it for others.
	if err := s.UpdateTenant(ctx, core.Tenant{ID: tenantB, Domain: a.Domain, Settings: []byte(`{}`)}); !errors.Is(err, core.ErrExists) {
		t.Errorf("UpdateTenant(b) to a's domain: err = %v, want ErrExists", err)
	}
	a2 := core.Tenant{ID: tenantA, Domain: "new.example.com", Disabled: true, Settings: []byte(`{"name":"A2"}`)}
	if err := s.UpdateTenant(ctx, a2); err != nil {
		t.Fatalf("UpdateTenant(a): %v", err)
	}
	wantTenant(t, s, a2)
	if _, err := s.TenantByDomain(ctx, a.Domain); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("TenantByDomain(old domain): err = %v, want ErrNotFound", err)
	}
	b.Domain = a.Domain
	if err := s.UpdateTenant(ctx, b); err != nil {
		t.Fatalf("UpdateTenant(b) to a's old domain: %v", err)
	}
	wantTenant(t, s, b)
	// An update that changes nothing succeeds too.
	if err := s.UpdateTenant(ctx, b); err != nil {
		t.Errorf("UpdateTenant(b) unchanged: %v", err)
	}
	if err := s.UpdateTenant(ctx, core.Tenant{ID: "unknown", Settings: []byte(`{}`)}); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("UpdateTenant(unknown): err = %v, want ErrNotFound", err)
	}
	if _, err := s.Tenant(ctx, "unknown"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("Tenant(unknown) after UpdateTenant: err = %v, want ErrNotFound", err)
	}
}

// testCredentialTenants checks that the credentials and tokens of a user
// in one tenant can be neither read nor used nor changed through
// another tenant, even with the user's ID.
func testCredentialTenants(t *testing.T, _ Config, s core.Store) {
	alice := create(t, s, tenantA, "alice@example.com", "ha")
	var code totp.RecoveryCodeHash
	code[0] = 1
	key := core.TOTP{Secret: []byte("sealed key"), LastCounter: 5}
	if err := s.EnrollTOTP(ctx, tenantA, alice.ID, key, []totp.RecoveryCodeHash{code}); err != nil {
		t.Fatalf("EnrollTOTP(a): %v", err)
	}
	if got, err := s.TOTP(ctx, tenantB, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("TOTP(b, alice) = %+v, %v, want ErrNotFound", got, err)
	}
	if err := s.EnrollTOTP(ctx, tenantB, alice.ID, key, nil); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("EnrollTOTP(b, alice): err = %v, want ErrNotFound", err)
	}
	if err := s.AdvanceTOTP(ctx, tenantB, alice.ID, 9); err == nil {
		t.Error("AdvanceTOTP(b, alice) succeeded")
	}
	if err := s.ConsumeRecovery(ctx, tenantB, alice.ID, code); err == nil {
		t.Error("ConsumeRecovery(b, alice) succeeded")
	}
	if err := s.ReplaceRecovery(ctx, tenantB, alice.ID, nil); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("ReplaceRecovery(b, alice): err = %v, want ErrNotFound", err)
	}
	if got, err := s.TOTP(ctx, tenantA, alice.ID); err != nil || !bytes.Equal(got.Secret, key.Secret) || got.LastCounter != 5 {
		t.Errorf("TOTP(a, alice) = %+v, %v, want %+v", got, err, key)
	}
	if err := s.AdvanceTOTP(ctx, tenantA, alice.ID, 6); err != nil {
		t.Errorf("AdvanceTOTP(a, alice): %v", err)
	}
	if err := s.ConsumeRecovery(ctx, tenantA, alice.ID, code); err != nil {
		t.Errorf("ConsumeRecovery(a, alice): %v", err)
	}

	now := time.Now()
	for _, kind := range []string{"reset", "verify"} {
		if err := s.IssueToken(ctx, tenantA, alice.ID, kind, kind+"-hash", now.Add(time.Minute)); err != nil {
			t.Fatalf("IssueToken(a, %s): %v", kind, err)
		}
		if err := s.IssueToken(ctx, tenantB, alice.ID, kind, kind+"-b", now.Add(time.Minute)); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("IssueToken(b, alice, %s): err = %v, want ErrNotFound", kind, err)
		}
		if _, err := s.FlowToken(ctx, tenantB, kind+"-hash", kind, now); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("FlowToken(b, %s): err = %v, want ErrNotFound", kind, err)
		}
	}
	if _, err := s.ResetWithToken(ctx, tenantB, "reset-hash", "evil", now); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("ResetWithToken(b): err = %v, want ErrNotFound", err)
	}
	if err := s.VerifyWithToken(ctx, tenantB, "verify-hash", now); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("VerifyWithToken(b): err = %v, want ErrNotFound", err)
	}
	if _, err := s.IdentityByEmail(ctx, tenantB, alice.Email); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("IdentityByEmail(b, alice): err = %v, want ErrNotFound", err)
	}
	wantPassword(t, s, tenantA, alice.Email, alice, "ha")
	for _, kind := range []string{"reset", "verify"} {
		if id, err := s.FlowToken(ctx, tenantA, kind+"-hash", kind, now); err != nil || id != alice.ID {
			t.Errorf("FlowToken(a, %s) = %q, %v, want alice", kind, id, err)
		}
	}

	cred := webauthn.Credential{ID: []byte("credential"), Subject: alice.ID, UserHandle: []byte("handle"), PublicKey: []byte("key"), SignCount: 1}
	if err := s.SavePasskey(ctx, tenantA, cred); err != nil {
		t.Fatalf("SavePasskey(a): %v", err)
	}
	if err := s.SavePasskey(ctx, tenantB, cred); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("SavePasskey(b, alice): err = %v, want ErrNotFound", err)
	}
	if got, err := s.Passkey(ctx, tenantB, cred.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("Passkey(b) = %+v, %v, want ErrNotFound", got, err)
	}
	if got, err := s.ListPasskeys(ctx, tenantB, alice.ID); err != nil && !errors.Is(err, core.ErrNotFound) || len(got) != 0 {
		t.Errorf("ListPasskeys(b, alice) = %+v, %v, want none", got, err)
	}
	updated := cred
	updated.SignCount = 7
	if err := s.UpdatePasskey(ctx, tenantB, updated); err == nil {
		t.Error("UpdatePasskey(b) succeeded")
	}
	if got, err := s.Passkey(ctx, tenantA, cred.ID); err != nil || got.SignCount != 1 {
		t.Errorf("Passkey(a) = %+v, %v, want sign count 1", got, err)
	}

	// The same credential ID may belong to a user of another tenant.
	bob := create(t, s, tenantB, "bob@example.com", "hb")
	other := cred
	other.Subject, other.UserHandle = bob.ID, []byte("bob")
	if err := s.SavePasskey(ctx, tenantB, other); err != nil {
		t.Fatalf("SavePasskey(b, bob) with a's credential ID: %v", err)
	}
	if got, err := s.ListPasskeys(ctx, tenantA, alice.ID); err != nil || len(got) != 1 || got[0].Subject != alice.ID || !slices.Equal(got[0].UserHandle, cred.UserHandle) {
		t.Errorf("ListPasskeys(a, alice) = %+v, %v", got, err)
	}

	// The same token hash may belong to a user of another tenant, and
	// each tenant's token stays its own.
	if err := s.IssueToken(ctx, tenantB, bob.ID, "reset", "reset-hash", now.Add(time.Minute)); err != nil {
		t.Fatalf("IssueToken(b, bob) with a's token hash: %v", err)
	}
	if id, err := s.FlowToken(ctx, tenantA, "reset-hash", "reset", now); err != nil || id != alice.ID {
		t.Errorf("FlowToken(a) after b issued the same hash = %q, %v, want alice", id, err)
	}
	if id, err := s.ResetWithToken(ctx, tenantB, "reset-hash", "hb2", now); err != nil || id != bob.ID {
		t.Errorf("ResetWithToken(b) = %q, %v, want bob", id, err)
	}
	if id, err := s.FlowToken(ctx, tenantA, "reset-hash", "reset", now); err != nil || id != alice.ID {
		t.Errorf("FlowToken(a) after b's reset = %q, %v, want alice", id, err)
	}
}
