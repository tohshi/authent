package authent_test

import (
	"context"
	"fmt"
	"log"

	"github.com/tohshi/authent"
)

// Provision a user, sign in, and read the session. Real applications pass a
// sqlstore.Store instead of the memory store.
func Example() {
	a, err := authent.New(authent.Config{
		Store:    authent.NewMemoryStore(),
		Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	t := a.Default()

	if _, err := t.Users().CreatePassword(ctx, authent.SignUp{Email: "Alice@Example.com", Password: "correct horse battery staple"}); err != nil {
		log.Fatal(err)
	}
	_, err = t.SignIn(ctx, authent.Password{Email: "alice@example.com", Password: "wrong password!!"})
	fmt.Println(authent.CodeOf(err))

	res, err := t.SignIn(ctx, authent.Password{Email: "alice@example.com", Password: "correct horse battery staple"})
	if err != nil {
		log.Fatal(err)
	}
	s, err := t.Session(ctx, res.Session.Token)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(s.AMR)
	// Output:
	// invalid_credentials
	// [pwd]
}

func ExampleNormalizeEmail() {
	for _, in := range []string{"Alice@Example.COM", "bob@Bücher.example", "Carol <carol@example.com>"} {
		email, err := authent.NormalizeEmail(in)
		if err != nil {
			fmt.Println(authent.CodeOf(err))
			continue
		}
		fmt.Println(email)
	}
	// Output:
	// alice@example.com
	// bob@xn--bcher-kva.example
	// invalid_email
}

// Keep two tenants in one store. The same email address is a different
// user in each, and a session of one tenant is unknown in the other.
func ExampleAuth_CreateTenant() {
	a, err := authent.New(authent.Config{
		Store:    authent.NewMemoryStore(),
		Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	for _, id := range []string{"acme", "globex"} {
		if _, err := a.CreateTenant(ctx, id, authent.TenantSettings{Domain: id + ".example.com"}); err != nil {
			log.Fatal(err)
		}
	}

	// Per request, find the tenant, for example by the host.
	acme, err := a.TenantByDomain(ctx, "acme.example.com")
	if err != nil {
		log.Fatal(err)
	}
	if _, err := acme.Users().CreatePassword(ctx, authent.SignUp{Email: "alice@example.com", Password: "correct horse battery staple"}); err != nil {
		log.Fatal(err)
	}
	res, err := acme.SignIn(ctx, authent.Password{Email: "alice@example.com", Password: "correct horse battery staple"})
	if err != nil {
		log.Fatal(err)
	}
	globex, err := a.Tenant(ctx, "globex")
	if err != nil {
		log.Fatal(err)
	}
	_, err = globex.Session(ctx, res.Session.Token)
	fmt.Println(authent.CodeOf(err))
	_, err = a.Tenant(ctx, "initech")
	fmt.Println(authent.CodeOf(err))
	// Output:
	// invalid_session
	// tenant_not_found
}
