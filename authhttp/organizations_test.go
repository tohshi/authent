package authhttp_test

import (
	"net/http"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/rebac"
)

func TestAcceptInvitationEndpoint(t *testing.T) {
	ctx := t.Context()
	schema, err := rebac.ParseSchema("type user\ntype organization { relation admin: [user]\nrelation member: [user] }", nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &mailbox{}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, Mailer: m, ReBAC: schema,
		Organizations: &authent.OrganizationPolicy{Roles: []string{"admin", "member"}},
		Tenant:        &authent.TenantSettings{Domain: "app.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	orgs := a.Default().Organizations()
	org, err := orgs.Create(ctx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	c.do("POST", "/sign-up", signUpBody("alice@example.com")).want(t, http.StatusOK, "")
	c.do("POST", "/email-verification/complete", `{"token":"`+m.last().Token+`"}`).want(t, http.StatusNoContent, "")
	c.do("POST", "/sign-in", signUpBody("alice@example.com")).want(t, http.StatusOK, "")

	c.do("POST", "/invitations/accept", `{"token":"nope"}`).want(t, http.StatusUnauthorized, authent.CodeInvalidFlowToken)
	if _, err := orgs.Invite(ctx, org.ID, authent.Invite{Email: "bob@example.com", Role: "member"}); err != nil {
		t.Fatal(err)
	}
	c.do("POST", "/invitations/accept", `{"token":"`+m.last().Token+`"}`).want(t, http.StatusForbidden, authent.CodeInvitationMismatch)
	if _, err := orgs.Invite(ctx, org.ID, authent.Invite{Email: "alice@example.com", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	res := c.do("POST", "/invitations/accept", `{"token":"`+m.last().Token+`"}`)
	res.want(t, http.StatusOK, "")
	if res.body["organization"] != org.ID || res.body["role"] != "admin" || res.body["user"] == "" {
		t.Errorf("body = %v", res.body)
	}
	if got := res.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}

	// Without a session, the user with the invited address accepts.
	anonymous := &client{t: t, h: c.h}
	if _, err := a.Default().Users().CreatePassword(ctx, authent.SignUp{Email: "carol@example.com", Password: "correct horse battery staple"}); err != nil {
		t.Fatal(err)
	}
	if _, err := orgs.Invite(ctx, org.ID, authent.Invite{Email: "carol@example.com", Role: "member"}); err != nil {
		t.Fatal(err)
	}
	anonymous.do("POST", "/invitations/accept", `{"token":"`+m.last().Token+`"}`).want(t, http.StatusOK, "")
	anonymous.do("POST", "/sign-in", signUpBody("carol@example.com")).want(t, http.StatusOK, "")
}
