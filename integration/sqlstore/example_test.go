package sqlstore_test

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/rebac"
	"github.com/tohshi/authent/sqlstore"
	_ "modernc.org/sqlite"
)

// Update a customer's OAuth client as an operator from a separate tenant
// and read the resulting audit event from the customer's history.
func Example_crossTenantClientUpdate() {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	store, err := sqlstore.New(db, sqlstore.Config{Dialect: sqlstore.SQLite})
	if err != nil {
		panic(err)
	}
	for _, stmt := range store.Schema() {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			panic(err)
		}
	}
	schema, err := rebac.ParseSchema(`
type user
type customer_tenant {
    relation manage: [user]
}`, nil)
	if err != nil {
		panic(err)
	}
	a, err := authent.New(authent.Config{
		Store:    store,
		ReBAC:    schema,
		Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
	})
	if err != nil {
		panic(err)
	}
	ops, err := a.CreateTenant(ctx, "ops", authent.TenantSettings{Domain: "ops.example.com"})
	if err != nil {
		panic(err)
	}
	acme, err := a.CreateTenant(ctx, "acme", authent.TenantSettings{Domain: "acme.example.com"})
	if err != nil {
		panic(err)
	}
	const email, password = "operator@ops.example.com", "correct horse battery staple"
	operatorID, err := ops.Users().CreatePassword(ctx, authent.SignUp{Email: email, Password: password})
	if err != nil {
		panic(err)
	}
	customer := rebac.Obj("customer_tenant", acme.ID())
	grant := rebac.Tuple{Object: customer, Relation: "manage", Subject: rebac.Sub("user", operatorID)}
	if _, err := ops.Relationships().Write(ctx, []rebac.Tuple{grant}, nil); err != nil {
		panic(err)
	}
	const clientID = "portal"
	if err := acme.Clients().Set(ctx, authent.OAuthClient{
		ID: clientID, Public: true, RedirectURIs: []string{"https://portal.acme.example.com/callback"},
	}); err != nil {
		panic(err)
	}
	signIn, err := ops.SignIn(ctx, authent.Password{Email: email, Password: password})
	if err != nil {
		panic(err)
	}

	// Resolve the operator's session and authorize the update in ops.
	operator, err := ops.Session(ctx, signIn.Session.Token)
	if err != nil {
		panic(err)
	}
	allowed, err := ops.Check(ctx, operator, "manage", customer)
	if err != nil {
		panic(err)
	}
	if !allowed {
		panic(authent.ErrForbidden)
	}
	request, err := authent.WithAdminActor(ctx, authent.AdminActor{
		Kind: authent.AdminActorHuman, ID: operator.Subject, Tenant: ops.ID(),
	}, "req-portal-update")
	if err != nil {
		panic(err)
	}
	if err := acme.Clients().Update(request, clientID, authent.OAuthClientPatch{
		DisplayName: new("Acme Portal"),
	}); err != nil {
		panic(err)
	}

	page, err := store.QueryAdminAuditEvents(ctx, acme.ID(), sqlstore.AdminAuditQuery{
		ActorTenant: ops.ID(), ActorKind: authent.AdminActorHuman, ActorID: operator.Subject,
		Action: authent.AdminUpdateOAuthClient, ResourceID: clientID,
	})
	if err != nil {
		panic(err)
	}
	for _, event := range page.Events {
		fmt.Printf("%s actor.tenant=%s target.tenant=%s client=%s\n",
			event.Action, event.Actor.Tenant, event.Target.Tenant, event.Target.ResourceID)
	}
	// Output:
	// oauth.client.update actor.tenant=ops target.tenant=acme client=portal
}
