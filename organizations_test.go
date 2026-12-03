package authent

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/rebac"
)

const orgSchema = `
type user
type organization {
	relation owner: [user]
	relation admin: [user]
	relation member: [user]
	relation manage: owner or admin
	relation view: manage or member
}
type doc {
	relation org: [organization]
	relation viewer: [user] or view from org
}`

var orgRoles = []string{"owner", "admin", "member"}

func orgFixture(t *testing.T, m Mailer) *fixture {
	t.Helper()
	schema, err := rebac.ParseSchema(orgSchema, nil)
	if err != nil {
		t.Fatal(err)
	}
	return newFixture(t, func(c *Config) {
		c.ReBAC = schema
		c.Organizations = &OrganizationPolicy{Roles: orgRoles}
		c.Mailer = m
	})
}

func TestOrganizationPolicyIsChecked(t *testing.T) {
	schema, err := rebac.ParseSchema(orgSchema+`
type team { relation member: [user] }
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	noOrg, err := rebac.ParseSchema("type user\ntype team { relation member: [user] }", nil)
	if err != nil {
		t.Fatal(err)
	}
	indirect, err := rebac.ParseSchema("type user\ntype team { relation member: [user] }\ntype organization { relation member: [user, team#member] }", nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Config{
		"no ReBAC":               {Organizations: &OrganizationPolicy{Roles: orgRoles}},
		"no roles":               {ReBAC: schema, Organizations: &OrganizationPolicy{}},
		"duplicate role":         {ReBAC: schema, Organizations: &OrganizationPolicy{Roles: []string{"member", "member"}}},
		"computed role":          {ReBAC: schema, Organizations: &OrganizationPolicy{Roles: []string{"manage"}}},
		"unknown role":           {ReBAC: schema, Organizations: &OrganizationPolicy{Roles: []string{"guest"}}},
		"no type":                {ReBAC: noOrg, Organizations: &OrganizationPolicy{Roles: []string{"member"}}},
		"mixed user and userset": {ReBAC: indirect, Organizations: &OrganizationPolicy{Roles: []string{"member"}}},
		"long TTL":               {ReBAC: schema, Organizations: &OrganizationPolicy{Roles: orgRoles, InvitationTTL: 31 * 24 * time.Hour}},
	} {
		c.Store = NewMemoryStore()
		if _, err := New(c); err == nil {
			t.Errorf("New(%s) succeeded", name)
		}
	}
	f := newFixture(t, nil)
	_, err = f.t.Organizations().Create(ctx, "Acme")
	wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
	_, err = f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: "x"})
	wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
}

func TestOrganizationRecords(t *testing.T) {
	f := orgFixture(t, nil)
	orgs := f.t.Organizations()
	for _, name := range []string{"", strings.Repeat("x", 201), "a\nb", "\xff"} {
		_, err := orgs.Create(ctx, name)
		wantReject(t, err, ErrInvalidInput, CodeInvalidOrganizationName)
	}
	acme, err := orgs.Create(ctx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if acme.ID == "" || acme.Name != "Acme" || !acme.CreatedAt.Equal(f.clock.now()) {
		t.Errorf("Create = %+v", acme)
	}
	globex, err := orgs.Create(ctx, "Globex")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := orgs.Get(ctx, acme.ID); err != nil || *got != *acme {
		t.Errorf("Get = %+v, %v", got, err)
	}
	other, err := f.a.CreateTenant(ctx, "other", TenantSettings{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.Organizations().Get(ctx, acme.ID)
	wantReject(t, err, ErrNotFound, CodeOrganizationNotFound)

	first, second := acme, globex
	if second.ID < first.ID {
		first, second = second, first
	}
	page, err := orgs.List(ctx, OrganizationQuery{Limit: 1})
	if err != nil || len(page.Organizations) != 1 || page.Organizations[0].ID != first.ID || page.Next != first.ID {
		t.Fatalf("List(first page) = %+v, %v", page, err)
	}
	page, err = orgs.List(ctx, OrganizationQuery{After: page.Next, Limit: 1})
	if err != nil || len(page.Organizations) != 1 || page.Organizations[0].ID != second.ID || page.Next != "" {
		t.Errorf("List(second page) = %+v, %v", page, err)
	}
	_, err = orgs.List(ctx, OrganizationQuery{Limit: 1001})
	wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)

	if err := orgs.Rename(ctx, acme.ID, "Acme Inc."); err != nil {
		t.Fatal(err)
	}
	if got, err := orgs.Get(ctx, acme.ID); err != nil || got.Name != "Acme Inc." {
		t.Errorf("Get after Rename = %+v, %v", got, err)
	}
	wantReject(t, orgs.Rename(ctx, acme.ID, ""), ErrInvalidInput, CodeInvalidOrganizationName)
	wantReject(t, orgs.Rename(ctx, "unknown", "x"), ErrNotFound, CodeOrganizationNotFound)
	if err := orgs.Delete(ctx, acme.ID); err != nil {
		t.Fatal(err)
	}
	wantReject(t, orgs.Delete(ctx, acme.ID), ErrNotFound, CodeOrganizationNotFound)
	events := f.obs.take()
	if e := events[len(events)-1]; e.Op != OpDeleteOrganization || e.Outcome != OutcomeRejected || e.Code != CodeOrganizationNotFound {
		t.Errorf("last event = %+v", e)
	}
}

func TestMembers(t *testing.T) {
	f := orgFixture(t, nil)
	orgs := f.t.Organizations()
	acme, err := orgs.Create(ctx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	globex, err := orgs.Create(ctx, "Globex")
	if err != nil {
		t.Fatal(err)
	}
	alice, aliceSession := f.createPasswordSession(t, "alice@example.com")
	bob, _ := f.createPasswordSession(t, "bob@example.com")
	s, err := f.t.Session(ctx, aliceSession.Token)
	if err != nil {
		t.Fatal(err)
	}
	doc := rebac.Obj("doc", "plan")
	if _, err := f.t.Relationships().Write(ctx, []rebac.Tuple{{Object: doc, Relation: "org", Subject: rebac.Sub(OrganizationType, acme.ID)}}, nil); err != nil {
		t.Fatal(err)
	}
	check := func(permission string, object rebac.Object, rev rebac.Revision) bool {
		t.Helper()
		ok, err := f.t.Check(ctx, s, permission, object, rebac.AtLeast(rev))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	_, err = orgs.SetMember(ctx, acme.ID, alice, "guest")
	wantReject(t, err, ErrInvalidInput, CodeInvalidRole)
	_, err = orgs.SetMember(ctx, acme.ID, "unknown", "member")
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
	_, err = orgs.SetMember(ctx, "unknown", alice, "member")
	wantReject(t, err, ErrNotFound, CodeOrganizationNotFound)

	rev, err := orgs.SetMember(ctx, acme.ID, alice, "member")
	if err != nil {
		t.Fatal(err)
	}
	if !check("viewer", doc, rev) || check("manage", rebac.Obj(OrganizationType, acme.ID), rev) {
		t.Error("member: want viewer of the document but not manager")
	}
	if rev, err = orgs.SetMember(ctx, acme.ID, alice, "admin"); err != nil {
		t.Fatal(err)
	}
	if !check("manage", rebac.Obj(OrganizationType, acme.ID), rev) {
		t.Error("admin cannot manage")
	}
	if _, err := orgs.SetMember(ctx, acme.ID, bob, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := orgs.SetMember(ctx, globex.ID, alice, "owner"); err != nil {
		t.Fatal(err)
	}
	members, err := orgs.Members(ctx, acme.ID)
	want := []Membership{{acme.ID, alice, "admin"}, {acme.ID, bob, "owner"}}
	slices.SortFunc(want, func(a, b Membership) int { return strings.Compare(a.User, b.User) })
	if err != nil || !slices.Equal(members, want) {
		t.Errorf("Members = %+v, %v, want %+v", members, err, want)
	}
	ms, err := orgs.Memberships(ctx, alice)
	want = []Membership{{acme.ID, alice, "admin"}, {globex.ID, alice, "owner"}}
	slices.SortFunc(want, func(a, b Membership) int { return strings.Compare(a.Organization, b.Organization) })
	if err != nil || !slices.Equal(ms, want) {
		t.Errorf("Memberships = %+v, %v, want %+v", ms, err, want)
	}
	_, err = orgs.Memberships(ctx, "unknown")
	wantReject(t, err, ErrNotFound, CodeUserNotFound)

	// A tuple written directly counts too, with the best role.
	if _, err := f.t.Relationships().Write(ctx, []rebac.Tuple{{Object: rebac.Obj(OrganizationType, acme.ID), Relation: "member", Subject: rebac.Sub("user", alice)}}, nil); err != nil {
		t.Fatal(err)
	}
	if ms, err := orgs.Memberships(ctx, alice); err != nil || ms[slices.IndexFunc(ms, func(m Membership) bool { return m.Organization == acme.ID })].Role != "admin" {
		t.Errorf("Memberships with two roles = %+v, %v", ms, err)
	}

	rev, err = orgs.RemoveMember(ctx, acme.ID, alice)
	if err != nil {
		t.Fatal(err)
	}
	if check("viewer", doc, rev) {
		t.Error("removed member still views the organization's document")
	}
	if _, err := f.t.Users().Get(ctx, alice); err != nil {
		t.Errorf("removed member was deleted: %v", err)
	}
	if _, err := f.t.Session(ctx, aliceSession.Token); err != nil {
		t.Errorf("removed member was signed out: %v", err)
	}
	_, err = orgs.RemoveMember(ctx, acme.ID, alice)
	wantReject(t, err, ErrNotFound, CodeNotMember)

	// Deleting a user or an organization cleans up.
	if err := f.t.Users().Delete(ctx, bob); err != nil {
		t.Fatal(err)
	}
	if members, err := orgs.Members(ctx, acme.ID); err != nil || len(members) != 0 {
		t.Errorf("Members after deleting the user = %+v, %v", members, err)
	}
	if err := orgs.Delete(ctx, globex.ID); err != nil {
		t.Fatal(err)
	}
	if ms, err := orgs.Memberships(ctx, alice); err != nil || len(ms) != 0 {
		t.Errorf("Memberships after deleting the organization = %+v, %v", ms, err)
	}
	_, err = orgs.Members(ctx, globex.ID)
	wantReject(t, err, ErrNotFound, CodeOrganizationNotFound)
}

func lastMail(t *testing.T, m *testMailer, kind MailKind) Mail {
	t.Helper()
	if len(m.sent) == 0 || m.sent[len(m.sent)-1].Kind != kind {
		t.Fatalf("mails = %+v, want %s last", m.sent, kind)
	}
	return m.sent[len(m.sent)-1]
}

func TestInvitations(t *testing.T) {
	m := &testMailer{}
	f := orgFixture(t, m)
	orgs := f.t.Organizations()
	acme, err := orgs.Create(ctx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := verifiedSession(t, f, m, "owner@example.com")
	if _, err := orgs.SetMember(ctx, acme.ID, owner, "owner"); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		org  string
		in   Invite
		kind error
		code Code
	}{
		{acme.ID, Invite{Email: "not an address", Role: "member"}, ErrInvalidInput, CodeInvalidEmail},
		{acme.ID, Invite{Email: "a@example.com", Role: "guest"}, ErrInvalidInput, CodeInvalidRole},
		{"unknown", Invite{Email: "a@example.com", Role: "member"}, ErrNotFound, CodeOrganizationNotFound},
		{acme.ID, Invite{Email: "Owner@Example.com", Role: "member"}, ErrConflict, CodeAlreadyMember},
		{acme.ID, Invite{Email: "a@example.com", Role: "member", InvitedBy: strings.Repeat("x", 256)}, ErrInvalidInput, CodeInvalidRequest},
	} {
		_, err := orgs.Invite(ctx, tc.org, tc.in)
		wantReject(t, err, tc.kind, tc.code)
	}

	inv, err := orgs.Invite(ctx, acme.ID, Invite{Email: "Alice@Example.com", Role: "admin", InvitedBy: owner})
	if err != nil {
		t.Fatal(err)
	}
	mail := lastMail(t, m, MailInvitation)
	if inv.Email != "alice@example.com" || inv.Role != "admin" || inv.InvitedBy != owner || inv.Organization != acme.ID ||
		!inv.ExpiresAt.Equal(f.clock.now().Add(7*24*time.Hour)) {
		t.Errorf("Invite = %+v", inv)
	}
	if mail.To != inv.Email || mail.Token == "" || mail.Organization != acme.ID || mail.Role != "admin" || !mail.ExpiresAt.Equal(inv.ExpiresAt) {
		t.Errorf("invitation mail = %+v", mail)
	}
	_, err = orgs.Invite(ctx, acme.ID, Invite{Email: "alice@example.com", Role: "member"})
	wantReject(t, err, ErrConflict, CodeInvitationExists)
	if list, err := orgs.Invitations(ctx, acme.ID); err != nil || len(list) != 1 || list[0] != *inv {
		t.Errorf("Invitations = %+v, %v", list, err)
	}

	// Resending replaces the token.
	f.clock.advance(time.Hour)
	resent, err := orgs.ResendInvitation(ctx, acme.ID, inv.ID)
	if err != nil {
		t.Fatal(err)
	}
	newMail := lastMail(t, m, MailInvitation)
	if newMail.Token == mail.Token || !resent.ExpiresAt.Equal(f.clock.now().Add(7*24*time.Hour)) {
		t.Errorf("resent invitation = %+v, mail %+v", resent, newMail)
	}
	_, err = f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: mail.Token})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	_, err = orgs.ResendInvitation(ctx, acme.ID, "unknown")
	wantReject(t, err, ErrNotFound, CodeInvitationNotFound)
	globex, err := orgs.Create(ctx, "Globex")
	if err != nil {
		t.Fatal(err)
	}
	_, err = orgs.ResendInvitation(ctx, globex.ID, inv.ID)
	wantReject(t, err, ErrNotFound, CodeInvitationNotFound)
	wantReject(t, orgs.RevokeInvitation(ctx, globex.ID, inv.ID), ErrNotFound, CodeInvitationNotFound)

	// Without an account, the invitation waits for one.
	_, err = f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: newMail.Token})
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
	if _, err := f.t.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	alice, err := f.store.IdentityByEmail(ctx, DefaultTenantID, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	// Signed up but unverified: accepting verifies the address and ends
	// the pending sign-up, whose password was kept in its verification
	// token, so the user resets the password to sign in with one.
	signUpToken := m.sent[len(m.sent)-1].Token
	membership, err := f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: newMail.Token})
	if err != nil {
		t.Fatal(err)
	}
	if *membership != (Membership{acme.ID, alice.ID, "admin"}) {
		t.Errorf("AcceptInvitation = %+v", membership)
	}
	if u, err := f.t.Users().Get(ctx, alice.ID); err != nil || !u.EmailVerified {
		t.Errorf("user after acceptance = %+v, %v", u, err)
	}
	_, err = f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: newMail.Token})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	wantReject(t, f.t.VerifyEmail(ctx, signUpToken), ErrUnauthenticated, CodeInvalidFlowToken)
	_, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if list, err := orgs.Invitations(ctx, acme.ID); err != nil || len(list) != 0 {
		t.Errorf("Invitations after acceptance = %+v, %v", list, err)
	}

	// With a session, the address must match.
	bob, bobSession := verifiedSession(t, f, m, "bob@example.com")
	if _, err := orgs.Invite(ctx, acme.ID, Invite{Email: "carol@example.com", Role: "member"}); err != nil {
		t.Fatal(err)
	}
	carolMail := lastMail(t, m, MailInvitation)
	_, err = f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: carolMail.Token, SessionToken: bobSession.Token})
	wantReject(t, err, ErrForbidden, CodeInvitationMismatch)
	if _, err := orgs.Invite(ctx, acme.ID, Invite{Email: "bob@example.com", Role: "member"}); err != nil {
		t.Fatal(err)
	}
	_, err = orgs.RemoveMember(ctx, acme.ID, bob)
	wantReject(t, err, ErrNotFound, CodeNotMember)
	bobMail := lastMail(t, m, MailInvitation)
	_, err = f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: bobMail.Token, SessionToken: "bad"})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	// A member already keeps their role.
	if _, err := orgs.SetMember(ctx, acme.ID, bob, "owner"); err != nil {
		t.Fatal(err)
	}
	if membership, err := f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: bobMail.Token, SessionToken: bobSession.Token}); err != nil || membership.Role != "owner" {
		t.Errorf("AcceptInvitation by a member = %+v, %v", membership, err)
	}

	// Removing a member ends their pending invitations.
	erin, _ := verifiedSession(t, f, m, "erin@example.com")
	if _, err := orgs.Invite(ctx, acme.ID, Invite{Email: "erin@example.com", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	erinMail := lastMail(t, m, MailInvitation)
	if _, err := orgs.SetMember(ctx, acme.ID, erin, "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := orgs.RemoveMember(ctx, acme.ID, erin); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: erinMail.Token})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)

	// Revoked and expired invitations do not work.
	if err := orgs.RevokeInvitation(ctx, acme.ID, mustInvitation(t, orgs, acme.ID, "carol@example.com").ID); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: carolMail.Token})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	wantReject(t, orgs.RevokeInvitation(ctx, acme.ID, "unknown"), ErrNotFound, CodeInvitationNotFound)
	if _, err := orgs.Invite(ctx, acme.ID, Invite{Email: "dave@example.com", Role: "member"}); err != nil {
		t.Fatal(err)
	}
	daveMail := lastMail(t, m, MailInvitation)
	verifiedSession(t, f, m, "dave@example.com")
	f.clock.advance(7*24*time.Hour + time.Second)
	_, err = f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: daveMail.Token})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	// An expired invitation can be replaced.
	if _, err := orgs.Invite(ctx, acme.ID, Invite{Email: "dave@example.com", Role: "member"}); err != nil {
		t.Errorf("Invite after expiry = %v", err)
	}
}

func mustInvitation(t *testing.T, orgs *Organizations, org, email string) Invitation {
	t.Helper()
	list, err := orgs.Invitations(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	for _, inv := range list {
		if inv.Email == email {
			return inv
		}
	}
	t.Fatalf("no invitation for %s", email)
	return Invitation{}
}

func TestInvitationEdgeCases(t *testing.T) {
	f := orgFixture(t, failingMailer{})
	orgs := f.t.Organizations()
	acme, err := orgs.Create(ctx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := orgs.Invite(ctx, acme.ID, Invite{Email: "a@example.com", Role: "member"}); err == nil || CodeOf(err) != "" {
		t.Errorf("Invite with a failing Mailer = %v", err)
	}
	if list, err := orgs.Invitations(ctx, acme.ID); err != nil || len(list) != 0 {
		t.Errorf("Invitations after a failed mail = %+v, %v", list, err)
	}

	m := &testMailer{}
	f = orgFixture(t, m)
	orgs = f.t.Organizations()
	if acme, err = orgs.Create(ctx, "Acme"); err != nil {
		t.Fatal(err)
	}
	alice, err := f.t.Users().CreatePassword(ctx, SignUp{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := orgs.Invite(ctx, acme.ID, Invite{Email: "alice@example.com", Role: "member"}); err != nil {
		t.Fatal(err)
	}
	token := lastMail(t, m, MailInvitation).Token
	if err := f.t.Users().SetDisabled(ctx, alice, true); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: token})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	if err := f.t.Users().SetDisabled(ctx, alice, false); err != nil {
		t.Fatal(err)
	}
	// An invitation whose organization is gone does not work.
	if err := orgs.Delete(ctx, acme.ID); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.AcceptInvitation(ctx, InvitationAcceptance{Token: token})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	if ms, err := orgs.Memberships(ctx, alice); err != nil || len(ms) != 0 {
		t.Errorf("Memberships = %+v, %v", ms, err)
	}
}
