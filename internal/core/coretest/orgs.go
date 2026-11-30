package coretest

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/rebac"
)

func newOrg(t *testing.T, s core.Store, tenant, name string) core.Organization {
	t.Helper()
	o := core.Organization{ID: core.NewUUIDv7(), Name: name, Settings: []byte(`{"a":1}`), CreatedAt: time.Unix(1700000000, 5)}
	if err := s.CreateOrganization(ctx, tenant, o); err != nil {
		t.Fatalf("CreateOrganization(%s): %v", name, err)
	}
	return o
}

func sameOrg(a, b core.Organization) bool {
	return a.ID == b.ID && a.Name == b.Name && string(a.Settings) == string(b.Settings) && a.CreatedAt.Equal(b.CreatedAt)
}

func testOrganizations(t *testing.T, _ Config, s core.Store) {
	a1 := newOrg(t, s, tenantA, "Acme")
	a2 := newOrg(t, s, tenantA, "Globex")
	b1 := newOrg(t, s, tenantB, "Initech")
	if a2.ID < a1.ID {
		// UUIDv7s of the same millisecond are in random order.
		a1, a2 = a2, a1
	}
	if err := s.CreateOrganization(ctx, tenantA, a1); !errors.Is(err, core.ErrExists) {
		t.Errorf("CreateOrganization(duplicate ID) = %v, want ErrExists", err)
	}
	if got, err := s.Organization(ctx, tenantA, a1.ID); err != nil || !sameOrg(got, a1) {
		t.Errorf("Organization = %+v, %v, want %+v", got, err, a1)
	}
	if _, err := s.Organization(ctx, tenantB, a1.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("Organization(other tenant) = %v, want ErrNotFound", err)
	}
	list, err := s.ListOrganizations(ctx, tenantA, "", 10)
	if err != nil || len(list) != 2 || !sameOrg(list[0], a1) || !sameOrg(list[1], a2) {
		t.Errorf("ListOrganizations = %+v, %v", list, err)
	}
	if list, err := s.ListOrganizations(ctx, tenantA, a1.ID, 1); err != nil || len(list) != 1 || list[0].ID != a2.ID {
		t.Errorf("ListOrganizations(after first) = %+v, %v", list, err)
	}
	if list, err := s.ListOrganizations(ctx, tenantA, "", 1); err != nil || len(list) != 1 || list[0].ID != a1.ID {
		t.Errorf("ListOrganizations(limit 1) = %+v, %v", list, err)
	}
	a1.Name, a1.Settings = "Acme Inc.", []byte(`{"b":2}`)
	if err := s.UpdateOrganization(ctx, tenantA, a1); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Organization(ctx, tenantA, a1.ID); err != nil || !sameOrg(got, a1) {
		t.Errorf("Organization after update = %+v, %v, want %+v", got, err, a1)
	}
	if err := s.UpdateOrganization(ctx, tenantB, a1); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("UpdateOrganization(other tenant) = %v, want ErrNotFound", err)
	}
	if err := s.DeleteOrganization(ctx, tenantB, a1.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("DeleteOrganization(other tenant) = %v, want ErrNotFound", err)
	}
	if err := s.DeleteOrganization(ctx, tenantA, a1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Organization(ctx, tenantA, a1.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("Organization after delete = %v, want ErrNotFound", err)
	}
	if got, err := s.Organization(ctx, tenantB, b1.ID); err != nil || !sameOrg(got, b1) {
		t.Errorf("other tenant's organization after delete = %+v, %v", got, err)
	}
}

var roles = []string{"owner", "admin", "member"}

func orgTuple(org, rel, user string) rebac.Tuple {
	return rebac.Tuple{Object: rebac.Obj(core.OrganizationType, org), Relation: rel, Subject: rebac.Sub(core.UserType, user)}
}

func testMembership(t *testing.T, _ Config, s core.Store) {
	alice := create(t, s, tenantA, "alice@example.com", "")
	org := newOrg(t, s, tenantA, "Acme")
	member := orgTuple(org.ID, "member", alice.ID)
	if _, err := s.WriteMembership(ctx, tenantA, core.NewUUIDv7(), []rebac.Tuple{member}, nil); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("WriteMembership(unknown organization) = %v, want ErrNotFound", err)
	}
	if _, err := s.WriteMembership(ctx, tenantB, org.ID, []rebac.Tuple{member}, nil); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("WriteMembership(other tenant) = %v, want ErrNotFound", err)
	}
	ghost := orgTuple(org.ID, "member", create(t, s, tenantB, "ghost@example.com", "").ID)
	if _, err := s.WriteMembership(ctx, tenantA, org.ID, []rebac.Tuple{ghost}, nil); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("WriteMembership(user of another tenant) = %v, want ErrNotFound", err)
	}
	r := s.Relationships(tenantA)
	rev, err := s.WriteMembership(ctx, tenantA, org.ID, []rebac.Tuple{member}, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkTuples(t, r, rev, member)
	admin := orgTuple(org.ID, "admin", alice.ID)
	rev, err = s.WriteMembership(ctx, tenantA, org.ID, []rebac.Tuple{admin}, []rebac.Tuple{member})
	if err != nil {
		t.Fatal(err)
	}
	checkTuples(t, r, rev, admin)

	// Deleting the organization ends tuples that refer to it either way,
	// and its invitations.
	bob := create(t, s, tenantA, "bob@example.com", "")
	viaOrg := rebac.MustParseTuple("doc:readme#viewer@" + core.OrganizationType + ":" + org.ID + "#member")
	other := orgTuple(newOrg(t, s, tenantA, "Other").ID, "member", bob.ID)
	if _, err := r.Write(ctx, []rebac.Tuple{viaOrg, other}, nil); err != nil {
		t.Fatal(err)
	}
	inv := core.Invitation{ID: core.NewUUIDv7(), Organization: org.ID, Email: "carol@example.com", Role: "member", TokenHash: "inv-hash",
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.CreateInvitation(ctx, tenantA, inv, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOrganization(ctx, tenantA, org.ID); err != nil {
		t.Fatal(err)
	}
	head, err := r.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkTuples(t, r, head, other)
	if _, err := s.Invitation(ctx, tenantA, inv.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("invitation after organization deletion = %v, want ErrNotFound", err)
	}
	// Deleting a user ends their memberships.
	if err := s.DeleteIdentity(ctx, tenantA, bob.ID); err != nil {
		t.Fatal(err)
	}
	head, err = r.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkTuples(t, r, head)
}

func testConcurrentOrganizationDeletionAndMembership(t *testing.T, _ Config, s core.Store) {
	alice := create(t, s, tenantA, "alice@example.com", "")
	for range 5 {
		org := newOrg(t, s, tenantA, "Acme")
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			if err := s.DeleteOrganization(ctx, tenantA, org.ID); err != nil {
				t.Errorf("DeleteOrganization: %v", err)
			}
		})
		wg.Go(func() {
			<-start
			_, err := s.WriteMembership(ctx, tenantA, org.ID, []rebac.Tuple{orgTuple(org.ID, "member", alice.ID)}, nil)
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				t.Errorf("WriteMembership racing deletion: %v", err)
			}
		})
		close(start)
		wg.Wait()
	}
	r := s.Relationships(tenantA)
	rev, err := r.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkTuples(t, r, rev)
}

func sameInvitation(a, b core.Invitation) bool {
	return a.ID == b.ID && a.Organization == b.Organization && a.Email == b.Email && a.Role == b.Role &&
		a.Inviter == b.Inviter && a.TokenHash == b.TokenHash && a.CreatedAt.Equal(b.CreatedAt) && a.ExpiresAt.Equal(b.ExpiresAt)
}

func testInvitations(t *testing.T, _ Config, s core.Store) {
	now := time.Unix(1700000000, 0)
	org := newOrg(t, s, tenantA, "Acme")
	inv := func(email, hash string, created time.Time) core.Invitation {
		return core.Invitation{ID: core.NewUUIDv7(), Organization: org.ID, Email: email, Role: "member", Inviter: "inviter-1",
			TokenHash: hash, CreatedAt: created, ExpiresAt: created.Add(time.Hour)}
	}
	first := inv("alice@example.com", "hash-1", now)
	if err := s.CreateInvitation(ctx, tenantA, first, now); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateInvitation(ctx, tenantA, inv("alice@example.com", "hash-2", now), now); !errors.Is(err, core.ErrExists) {
		t.Errorf("CreateInvitation(same address) = %v, want ErrExists", err)
	}
	missing := inv("bob@example.com", "hash-3", now)
	missing.Organization = core.NewUUIDv7()
	if err := s.CreateInvitation(ctx, tenantA, missing, now); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("CreateInvitation(unknown organization) = %v, want ErrNotFound", err)
	}
	if err := s.CreateInvitation(ctx, tenantB, inv("bob@example.com", "hash-3", now), now); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("CreateInvitation(organization of another tenant) = %v, want ErrNotFound", err)
	}
	second := inv("bob@example.com", "hash-4", now.Add(time.Second))
	if err := s.CreateInvitation(ctx, tenantA, second, now); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Invitation(ctx, tenantA, first.ID); err != nil || !sameInvitation(got, first) {
		t.Errorf("Invitation = %+v, %v, want %+v", got, err, first)
	}
	if _, err := s.Invitation(ctx, tenantB, first.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("Invitation(other tenant) = %v, want ErrNotFound", err)
	}
	if list, err := s.Invitations(ctx, tenantA, org.ID); err != nil || len(list) != 2 || !sameInvitation(list[0], first) || !sameInvitation(list[1], second) {
		t.Errorf("Invitations = %+v, %v", list, err)
	}
	if got, err := s.InvitationByToken(ctx, tenantA, "hash-1", now); err != nil || got.ID != first.ID {
		t.Errorf("InvitationByToken = %+v, %v", got, err)
	}
	for _, tc := range []struct {
		tenant, hash string
		at           time.Time
	}{
		{tenantA, "hash-1", now.Add(time.Hour)},
		{tenantA, "HASH-1", now},
		{tenantB, "hash-1", now},
	} {
		if _, err := s.InvitationByToken(ctx, tc.tenant, tc.hash, tc.at); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("InvitationByToken(%s, %s, %v) = %v, want ErrNotFound", tc.tenant, tc.hash, tc.at, err)
		}
	}
	// An expired invitation for the address is replaced.
	later := now.Add(2 * time.Hour)
	replacement := inv("alice@example.com", "hash-5", later)
	if err := s.CreateInvitation(ctx, tenantA, replacement, later); err != nil {
		t.Fatalf("CreateInvitation(replacing an expired one) = %v", err)
	}
	if _, err := s.Invitation(ctx, tenantA, first.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("replaced invitation = %v, want ErrNotFound", err)
	}
	expires := later.Add(time.Hour)
	if err := s.RenewInvitation(ctx, tenantA, second.ID, "hash-6", expires); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InvitationByToken(ctx, tenantA, "hash-4", now); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("old token after renewal = %v, want ErrNotFound", err)
	}
	if got, err := s.InvitationByToken(ctx, tenantA, "hash-6", later); err != nil || got.ID != second.ID || !got.ExpiresAt.Equal(expires) {
		t.Errorf("renewed invitation = %+v, %v", got, err)
	}
	if err := s.RenewInvitation(ctx, tenantB, second.ID, "hash-7", expires); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RenewInvitation(other tenant) = %v, want ErrNotFound", err)
	}
	if err := s.DeleteInvitation(ctx, tenantB, second.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("DeleteInvitation(other tenant) = %v, want ErrNotFound", err)
	}
	if err := s.DeleteInvitation(ctx, tenantA, second.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteInvitation(ctx, tenantA, second.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("DeleteInvitation(twice) = %v, want ErrNotFound", err)
	}
}

func testAcceptInvitation(t *testing.T, _ Config, s core.Store) {
	now := time.Now()
	org := newOrg(t, s, tenantA, "Acme")
	alice := create(t, s, tenantA, "alice@example.com", "")
	bob := create(t, s, tenantA, "bob@example.com", "")
	if err := s.IssueToken(ctx, tenantA, alice.ID, "verify", "verify-alice", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.AddLink(ctx, tenantA, alice.ID, core.Link{Issuer: "https://idp.example", Subject: "alice", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	inv := core.Invitation{ID: core.NewUUIDv7(), Organization: org.ID, Email: alice.Email, Role: "member",
		TokenHash: "inv-alice", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := s.CreateInvitation(ctx, tenantA, inv, now); err != nil {
		t.Fatal(err)
	}
	r := s.Relationships(tenantA)
	member := orgTuple(org.ID, "member", alice.ID)
	for name, tc := range map[string]struct {
		inv  core.Invitation
		user string
		at   time.Time
	}{
		"wrong hash":     {core.Invitation{ID: inv.ID, Organization: inv.Organization, Email: inv.Email, TokenHash: "other"}, alice.ID, now},
		"expired":        {inv, alice.ID, now.Add(time.Hour)},
		"other user":     {inv, bob.ID, now},
		"unknown user":   {inv, core.NewUUIDv7(), now},
		"other tenant":   {inv, alice.ID, now},
		"wrong address":  {core.Invitation{ID: inv.ID, Organization: inv.Organization, Email: bob.Email, TokenHash: inv.TokenHash}, bob.ID, now},
		"unknown org id": {core.Invitation{ID: inv.ID, Organization: core.NewUUIDv7(), Email: inv.Email, TokenHash: inv.TokenHash}, alice.ID, now},
	} {
		tenant := tenantA
		if name == "other tenant" {
			tenant = tenantB
		}
		if _, _, err := s.AcceptInvitation(ctx, tenant, tc.inv, tc.user, tc.at, roles); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("AcceptInvitation(%s) = %v, want ErrNotFound", name, err)
		}
	}
	rev, err := r.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkTuples(t, r, rev)
	if got, err := s.Identity(ctx, tenantA, alice.ID); err != nil || got.EmailVerified {
		t.Fatalf("user after failed acceptances = %+v, %v", got, err)
	}
	role, rev, err := s.AcceptInvitation(ctx, tenantA, inv, alice.ID, now, roles)
	if err != nil || role != "member" {
		t.Fatalf("AcceptInvitation = %q, %v", role, err)
	}
	checkTuples(t, r, rev, member)
	if got, err := s.Identity(ctx, tenantA, alice.ID); err != nil || !got.EmailVerified {
		t.Errorf("user after acceptance = %+v, %v, want verified", got, err)
	}
	if _, err := s.FlowToken(ctx, tenantA, "verify-alice", "verify", now); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("verification token after acceptance = %v, want ErrNotFound", err)
	}
	if links, err := s.Links(ctx, tenantA, alice.ID); err != nil || len(links) != 0 {
		t.Errorf("links after acceptance = %v, %v, want none", links, err)
	}
	if _, err := s.Invitation(ctx, tenantA, inv.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("invitation after acceptance = %v, want ErrNotFound", err)
	}
	if _, _, err := s.AcceptInvitation(ctx, tenantA, inv, alice.ID, now, roles); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("AcceptInvitation(twice) = %v, want ErrNotFound", err)
	}

	// Accepting as a verified member keeps their links and their role.
	if err := s.AddLink(ctx, tenantA, alice.ID, core.Link{Issuer: "https://idp.example", Subject: "alice-2", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	again := inv
	again.ID, again.TokenHash, again.Role = core.NewUUIDv7(), "inv-alice-2", "owner"
	if err := s.CreateInvitation(ctx, tenantA, again, now); err != nil {
		t.Fatal(err)
	}
	if role, rev, err := s.AcceptInvitation(ctx, tenantA, again, alice.ID, now, roles); err != nil || role != "member" {
		t.Fatalf("AcceptInvitation by a member = %q, %v", role, err)
	} else {
		checkTuples(t, r, rev, member)
	}
	if links, err := s.Links(ctx, tenantA, alice.ID); err != nil || len(links) != 1 {
		t.Errorf("links of a verified user after acceptance = %v, %v, want one", links, err)
	}

	// A disabled user cannot accept.
	if err := s.SetIdentityDisabled(ctx, tenantA, bob.ID, true); err != nil && !errors.Is(err, core.ErrNoDisabledFlag) {
		t.Fatal(err)
	} else if err == nil {
		forBob := core.Invitation{ID: core.NewUUIDv7(), Organization: org.ID, Email: bob.Email, Role: "member",
			TokenHash: "inv-bob", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := s.CreateInvitation(ctx, tenantA, forBob, now); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.AcceptInvitation(ctx, tenantA, forBob, bob.ID, now, roles); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("AcceptInvitation(disabled user) = %v, want ErrNotFound", err)
		}
	}
}

func testConcurrentAcceptInvitation(t *testing.T, _ Config, s core.Store) {
	now := time.Now()
	org := newOrg(t, s, tenantA, "Acme")
	alice := create(t, s, tenantA, "alice@example.com", "")
	inv := core.Invitation{ID: core.NewUUIDv7(), Organization: org.ID, Email: alice.Email, Role: "member",
		TokenHash: "inv-alice", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := s.CreateInvitation(ctx, tenantA, inv, now); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	start := make(chan struct{})
	for range 4 {
		wg.Go(func() {
			<-start
			_, _, err := s.AcceptInvitation(ctx, tenantA, inv, alice.ID, now, roles)
			switch {
			case err == nil:
				mu.Lock()
				accepted++
				mu.Unlock()
			case !errors.Is(err, core.ErrNotFound):
				t.Errorf("AcceptInvitation: %v", err)
			}
		})
	}
	wg.Go(func() {
		<-start
		if err := s.DeleteOrganization(ctx, tenantA, org.ID); err != nil {
			t.Errorf("DeleteOrganization: %v", err)
		}
	})
	close(start)
	wg.Wait()
	if accepted > 1 {
		t.Errorf("%d acceptances of one invitation", accepted)
	}
	r := s.Relationships(tenantA)
	rev, err := r.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkTuples(t, r, rev)
}

func testJoinAndRemoveMembership(t *testing.T, _ Config, s core.Store) {
	now := time.Now()
	org := newOrg(t, s, tenantA, "Acme")
	alice := create(t, s, tenantA, "alice@example.com", "")
	r := s.Relationships(tenantA)
	if _, _, err := s.JoinOrganization(ctx, tenantA, core.NewUUIDv7(), alice.ID, "member", roles); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("JoinOrganization(unknown organization) = %v, want ErrNotFound", err)
	}
	if _, _, err := s.JoinOrganization(ctx, tenantA, org.ID, core.NewUUIDv7(), "member", roles); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("JoinOrganization(unknown user) = %v, want ErrNotFound", err)
	}
	if _, _, err := s.JoinOrganization(ctx, tenantB, org.ID, alice.ID, "member", roles); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("JoinOrganization(other tenant) = %v, want ErrNotFound", err)
	}
	role, rev, err := s.JoinOrganization(ctx, tenantA, org.ID, alice.ID, "member", roles)
	if err != nil || role != "member" {
		t.Fatalf("JoinOrganization = %q, %v", role, err)
	}
	checkTuples(t, r, rev, orgTuple(org.ID, "member", alice.ID))
	// A member keeps the best role they have.
	extra := orgTuple(org.ID, "admin", alice.ID)
	if _, err := s.WriteMembership(ctx, tenantA, org.ID, []rebac.Tuple{extra}, nil); err != nil {
		t.Fatal(err)
	}
	if role, _, err := s.JoinOrganization(ctx, tenantA, org.ID, alice.ID, "owner", roles); err != nil || role != "admin" {
		t.Errorf("JoinOrganization(member) = %q, %v, want admin", role, err)
	}
	// A tuple with another relation does not make a member, but removal
	// deletes it too.
	other := orgTuple(org.ID, "billing", alice.ID)
	if _, err := s.WriteMembership(ctx, tenantA, org.ID, []rebac.Tuple{other}, nil); err != nil {
		t.Fatal(err)
	}
	inv := core.Invitation{ID: core.NewUUIDv7(), Organization: org.ID, Email: alice.Email, Role: "member",
		TokenHash: "inv-alice", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := s.CreateInvitation(ctx, tenantA, inv, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RemoveMembership(ctx, tenantA, core.NewUUIDv7(), alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemoveMembership(unknown organization) = %v, want ErrNotFound", err)
	}
	n, rev, err := s.RemoveMembership(ctx, tenantA, org.ID, alice.ID)
	if err != nil || n != 3 {
		t.Fatalf("RemoveMembership = %d, %v, want 3", n, err)
	}
	checkTuples(t, r, rev)
	if _, err := s.Invitation(ctx, tenantA, inv.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("invitation of a removed member = %v, want ErrNotFound", err)
	}
	if n, _, err := s.RemoveMembership(ctx, tenantA, org.ID, alice.ID); err != nil || n != 0 {
		t.Errorf("RemoveMembership(again) = %d, %v", n, err)
	}
	if n, _, err := s.RemoveMembership(ctx, tenantA, org.ID, core.NewUUIDv7()); err != nil || n != 0 {
		t.Errorf("RemoveMembership(unknown user) = %d, %v", n, err)
	}
}

// testConcurrentRoleChanges races a role change with a join and a
// removal: the join must not undo the change, and the removal must not
// leave a role behind.
func testConcurrentRoleChanges(t *testing.T, _ Config, s core.Store) {
	alice := create(t, s, tenantA, "alice@example.com", "")
	r := s.Relationships(tenantA)
	for range 5 {
		org := newOrg(t, s, tenantA, "Acme")
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			if _, err := s.WriteMembership(ctx, tenantA, org.ID, []rebac.Tuple{orgTuple(org.ID, "owner", alice.ID)},
				[]rebac.Tuple{orgTuple(org.ID, "admin", alice.ID), orgTuple(org.ID, "member", alice.ID)}); err != nil {
				t.Errorf("WriteMembership: %v", err)
			}
		})
		wg.Go(func() {
			<-start
			if _, _, err := s.JoinOrganization(ctx, tenantA, org.ID, alice.ID, "member", roles); err != nil {
				t.Errorf("JoinOrganization: %v", err)
			}
		})
		close(start)
		wg.Wait()
		rev, err := r.Revision(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Either the join came first and the change replaced it, or the
		// join saw the owner.
		checkTuples(t, r, rev, orgTuple(org.ID, "owner", alice.ID))
		if _, _, err := s.RemoveMembership(ctx, tenantA, org.ID, alice.ID); err != nil {
			t.Fatal(err)
		}

		start = make(chan struct{})
		wg.Go(func() {
			<-start
			if _, err := s.WriteMembership(ctx, tenantA, org.ID, []rebac.Tuple{orgTuple(org.ID, "admin", alice.ID)}, nil); err != nil {
				t.Errorf("WriteMembership: %v", err)
			}
		})
		wg.Go(func() {
			<-start
			if _, _, err := s.RemoveMembership(ctx, tenantA, org.ID, alice.ID); err != nil {
				t.Errorf("RemoveMembership: %v", err)
			}
		})
		close(start)
		wg.Wait()
		// Whichever came last decides: a removal that ran last leaves
		// nothing, and one that ran first left the change alone.
		if rev, err = r.Revision(ctx); err != nil {
			t.Fatal(err)
		}
		var left []rebac.Tuple
		for tuple, err := range r.Read(ctx, rev, rebac.Filter{}) {
			if err != nil {
				t.Fatal(err)
			}
			left = append(left, tuple)
		}
		if len(left) > 1 || len(left) == 1 && left[0] != orgTuple(org.ID, "admin", alice.ID) {
			t.Errorf("tuples after a role change raced a removal = %v", left)
		}
		if _, _, err := s.RemoveMembership(ctx, tenantA, org.ID, alice.ID); err != nil {
			t.Fatal(err)
		}
	}
}
