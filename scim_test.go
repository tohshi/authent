package authent

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

func scimFixture(t *testing.T, s SCIMSettings) (*ssoFixture, *Directory, *SCIMConnection, string) {
	t.Helper()
	f := newSSOFixture(t, nil, OrganizationSettings{})
	c, token, err := f.orgs.CreateSCIMConnection(ctx, f.org.ID, s)
	if err != nil {
		t.Fatal(err)
	}
	d, err := f.t.Directory(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	return f, d, c, token
}

func role(t *testing.T, f *ssoFixture, user string) string {
	t.Helper()
	ms, err := f.orgs.Memberships(ctx, user)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.Organization == f.org.ID {
			return m.Role
		}
	}
	return ""
}

func TestSCIMConnections(t *testing.T) {
	f, d, c, token := scimFixture(t, SCIMSettings{DefaultRole: "member"})
	if !strings.HasPrefix(token, "authent_scim_") || c.Organization != f.org.ID || d.Organization() != f.org.ID {
		t.Errorf("connection = %+v, token %q", c, token)
	}
	for _, s := range []SCIMSettings{{DefaultRole: "guest"}, {GroupRoles: map[string]string{"Admins": "guest"}}} {
		_, _, err := f.orgs.CreateSCIMConnection(ctx, f.org.ID, s)
		wantReject(t, err, ErrInvalidInput, CodeInvalidRole)
	}
	_, _, err := f.orgs.CreateSCIMConnection(ctx, "unknown", SCIMSettings{})
	wantReject(t, err, ErrNotFound, CodeOrganizationNotFound)
	for _, bad := range []string{"", "nope", token + "x", strings.TrimPrefix(token, "authent_scim_")} {
		_, err := f.t.Directory(ctx, bad)
		wantReject(t, err, ErrUnauthenticated, CodeInvalidSCIMToken)
	}
	other, err := f.a.CreateTenant(ctx, "other", TenantSettings{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.Directory(ctx, token)
	if CodeOf(err) != CodeInvalidSCIMToken && CodeOf(err) != CodeMethodDisabled {
		t.Errorf("Directory of another tenant = %v", err)
	}
	list, err := f.orgs.SCIMConnections(ctx, f.org.ID)
	if err != nil || len(list) != 1 || list[0].ID != c.ID || list[0].Settings.DefaultRole != "member" {
		t.Errorf("SCIMConnections = %+v, %v", list, err)
	}
	rotated, err := f.orgs.RotateSCIMToken(ctx, f.org.ID, c.ID)
	if err != nil || rotated == token {
		t.Fatalf("RotateSCIMToken = %q, %v", rotated, err)
	}
	_, err = f.t.Directory(ctx, token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSCIMToken)
	if _, err := f.t.Directory(ctx, rotated); err != nil {
		t.Errorf("Directory with the new token = %v", err)
	}
	globex, err := f.orgs.Create(ctx, "Globex")
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.orgs.RotateSCIMToken(ctx, globex.ID, c.ID)
	wantReject(t, err, ErrNotFound, CodeSCIMConnectionNotFound)
	wantReject(t, f.orgs.DeleteSCIMConnection(ctx, globex.ID, c.ID), ErrNotFound, CodeSCIMConnectionNotFound)
	if err := f.orgs.DeleteSCIMConnection(ctx, f.org.ID, c.ID); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.Directory(ctx, rotated)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSCIMToken)
}

func TestSCIMUsers(t *testing.T) {
	f, d, _, _ := scimFixture(t, SCIMSettings{DefaultRole: "member"})
	alice, err := d.CreateUser(ctx, DirectoryUser{UserName: "Alice@Example.com", ExternalID: "okta-1", Active: true, GivenName: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	if alice.Email != "alice@example.com" || alice.UserName != "Alice@Example.com" || !alice.Active || alice.Version != 1 {
		t.Errorf("CreateUser = %+v", alice)
	}
	u, err := f.t.Users().Get(ctx, alice.ID)
	if err != nil || !u.EmailVerified {
		t.Errorf("provisioned user in a verified domain = %+v, %v", u, err)
	}
	if r := role(t, f, alice.ID); r != "member" {
		t.Errorf("role = %q, want member", r)
	}
	_, err = d.CreateUser(ctx, DirectoryUser{UserName: "alice@example.com", Active: true})
	wantReject(t, err, ErrConflict, CodeSCIMUserExists)
	_, err = d.CreateUser(ctx, DirectoryUser{UserName: "not an address", Active: true})
	wantReject(t, err, ErrInvalidInput, CodeInvalidEmail)
	_, err = d.CreateUser(ctx, DirectoryUser{Active: true})
	wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)

	// An address outside the verified domains is not verified; an
	// existing user is linked, not changed.
	bob, err := d.CreateUser(ctx, DirectoryUser{UserName: "bob", Email: "bob@elsewhere.example", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if u, err := f.t.Users().Get(ctx, bob.ID); err != nil || u.EmailVerified {
		t.Errorf("provisioned user outside the domains = %+v, %v", u, err)
	}
	carolID, _ := f.createPasswordSession(t, "carol@other.example")
	carol, err := d.CreateUser(ctx, DirectoryUser{UserName: "carol@other.example", Active: false})
	if err != nil || carol.ID != carolID {
		t.Fatalf("CreateUser(existing user) = %+v, %v, want %s", carol, err, carolID)
	}
	if r := role(t, f, carolID); r != "" {
		t.Errorf("role of an inactive user = %q", r)
	}

	// Filters and pages.
	if list, total, err := d.Users(ctx, DirectoryQuery{Name: "ALICE@example.com"}); err != nil || total != 1 || list[0].ID != alice.ID {
		t.Errorf("Users(name) = %+v, %d, %v", list, total, err)
	}
	if list, total, err := d.Users(ctx, DirectoryQuery{ExternalID: "okta-1"}); err != nil || total != 1 || list[0].ID != alice.ID {
		t.Errorf("Users(externalId) = %+v, %d, %v", list, total, err)
	}
	if list, total, err := d.Users(ctx, DirectoryQuery{Offset: 1, Limit: 1}); err != nil || total != 3 || len(list) != 1 {
		t.Errorf("Users(page) = %+v, %d, %v", list, total, err)
	}
	_, _, err = d.Users(ctx, DirectoryQuery{Limit: 1001})
	wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)

	// Deactivating ends the membership; activating restores it.
	alice.Active = false
	if alice, err = d.UpdateUser(ctx, *alice); err != nil {
		t.Fatal(err)
	}
	if r := role(t, f, alice.ID); r != "" || alice.Version != 2 {
		t.Errorf("after deactivation: role %q, version %d", r, alice.Version)
	}
	stale := *alice
	stale.Version = 1
	_, err = d.UpdateUser(ctx, stale)
	wantReject(t, err, ErrConflict, CodeSCIMChanged)
	alice.Active = true
	if _, err = d.UpdateUser(ctx, *alice); err != nil {
		t.Fatal(err)
	}
	if r := role(t, f, alice.ID); r != "member" {
		t.Errorf("role after activation = %q", r)
	}

	// Addresses change only within the organization's verified domains.
	d2, err := f.orgs.AddDomain(ctx, f.org.ID, "example.org")
	if err != nil {
		t.Fatal(err)
	}
	f.dns[d2.RecordName] = []string{d2.RecordValue}
	if _, err := f.orgs.VerifyDomain(ctx, f.org.ID, "example.org"); err != nil {
		t.Fatal(err)
	}
	alice, err = d.User(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	alice.Email = "alice@example.org"
	if alice, err = d.UpdateUser(ctx, *alice); err != nil || alice.Email != "alice@example.org" {
		t.Errorf("UpdateUser(new address in a verified domain) = %+v, %v", alice, err)
	}
	carol.Email = "carol@example.com"
	if carol, err = d.UpdateUser(ctx, *carol); err != nil || carol.Email != "carol@other.example" {
		t.Errorf("UpdateUser(address of a user outside the domains) = %+v, %v", carol, err)
	}

	// Deleting stops provisioning and ends the membership, but keeps the
	// user.
	if err := d.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if r := role(t, f, alice.ID); r != "" {
		t.Errorf("role after deletion = %q", r)
	}
	if _, err := f.t.Users().Get(ctx, alice.ID); err != nil {
		t.Errorf("user after deprovisioning = %v", err)
	}
	_, err = d.User(ctx, alice.ID)
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
	wantReject(t, d.DeleteUser(ctx, alice.ID), ErrNotFound, CodeUserNotFound)
	// Deleting the user in authent removes it from the directory.
	if err := f.t.Users().Delete(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	_, err = d.User(ctx, bob.ID)
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
}

func TestSCIMGroups(t *testing.T) {
	f, d, c, _ := scimFixture(t, SCIMSettings{GroupRoles: map[string]string{"Admins": "admin", "Owners": "owner"}})
	var users []string
	for _, name := range []string{"alice", "bob", "carol"} {
		u, err := d.CreateUser(ctx, DirectoryUser{UserName: name + "@example.com", Active: true})
		if err != nil {
			t.Fatal(err)
		}
		users = append(users, u.ID)
		if r := role(t, f, u.ID); r != "" {
			t.Errorf("role without a group or default = %q", r)
		}
	}
	alice, bob, carol := users[0], users[1], users[2]
	_, err := d.CreateGroup(ctx, DirectoryGroup{DisplayName: "Admins", Members: []string{"unknown"}})
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
	_, err = d.CreateGroup(ctx, DirectoryGroup{})
	wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)
	admins, err := d.CreateGroup(ctx, DirectoryGroup{DisplayName: "Admins", ExternalID: "g-1", Members: []string{alice, bob, alice}})
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Sorted(slices.Values([]string{alice, bob}))
	if !slices.Equal(admins.Members, want) {
		t.Errorf("members = %v, want %v", admins.Members, want)
	}
	owners, err := d.CreateGroup(ctx, DirectoryGroup{DisplayName: "Owners", Members: []string{bob}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateGroup(ctx, DirectoryGroup{DisplayName: "Unmapped", Members: []string{carol}}); err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]string{alice: "admin", bob: "owner", carol: ""} {
		if r := role(t, f, user); r != want {
			t.Errorf("role of %s = %q, want %q", user, r, want)
		}
	}
	if list, total, err := d.Groups(ctx, DirectoryQuery{Name: "Admins"}); err != nil || total != 1 || list[0].ID != admins.ID {
		t.Errorf("Groups(name) = %+v, %d, %v", list, total, err)
	}

	// Removing a member gives the role of the remaining groups.
	if _, err := d.UpdateGroupMembers(ctx, owners.ID, nil, []string{bob}); err != nil {
		t.Fatal(err)
	}
	if r := role(t, f, bob); r != "admin" {
		t.Errorf("role after leaving Owners = %q", r)
	}
	// A new mapping applies to everyone.
	if err := f.orgs.UpdateSCIMConnection(ctx, f.org.ID, c.ID, SCIMSettings{DefaultRole: "member", GroupRoles: map[string]string{"Admins": "owner"}}); err != nil {
		t.Fatal(err)
	}
	d, err = f.t.Directory(ctx, mustToken(t, f, c))
	if err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]string{alice: "owner", bob: "owner", carol: "member"} {
		if r := role(t, f, user); r != want {
			t.Errorf("role of %s after the new mapping = %q, want %q", user, r, want)
		}
	}
	// Renaming a group changes what it maps to.
	admins, err = d.Group(ctx, admins.ID)
	if err != nil {
		t.Fatal(err)
	}
	admins.DisplayName = "Former admins"
	if _, err := d.UpdateGroup(ctx, *admins); err != nil {
		t.Fatal(err)
	}
	if r := role(t, f, alice); r != "member" {
		t.Errorf("role after renaming the group = %q", r)
	}
	admins.Version = 1
	_, err = d.UpdateGroup(ctx, *admins)
	wantReject(t, err, ErrConflict, CodeSCIMChanged)
	if err := d.DeleteGroup(ctx, admins.ID); err != nil {
		t.Fatal(err)
	}
	wantReject(t, d.DeleteGroup(ctx, admins.ID), ErrNotFound, CodeGroupNotFound)
}

func mustToken(t *testing.T, f *ssoFixture, c *SCIMConnection) string {
	t.Helper()
	token, err := f.orgs.RotateSCIMToken(ctx, f.org.ID, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestSCIMConcurrentMembers(t *testing.T) {
	f, d, _, _ := scimFixture(t, SCIMSettings{GroupRoles: map[string]string{"Team": "member"}})
	g, err := d.CreateGroup(ctx, DirectoryGroup{DisplayName: "Team"})
	if err != nil {
		t.Fatal(err)
	}
	var users []string
	for i := range 8 {
		u, err := d.CreateUser(ctx, DirectoryUser{UserName: fmt.Sprintf("user%d@example.com", i), Active: true})
		if err != nil {
			t.Fatal(err)
		}
		users = append(users, u.ID)
	}
	var wg sync.WaitGroup
	for _, u := range users {
		wg.Go(func() {
			if _, err := d.UpdateGroupMembers(ctx, g.ID, []string{u}, nil); err != nil {
				t.Errorf("UpdateGroupMembers: %v", err)
			}
		})
	}
	wg.Wait()
	g, err = d.Group(ctx, g.ID)
	if err != nil || len(g.Members) != len(users) {
		t.Fatalf("members after concurrent adds = %v, %v", g.Members, err)
	}
	for _, u := range users {
		if r := role(t, f, u); r != "member" {
			t.Errorf("role of %s = %q", u, r)
		}
	}
}
