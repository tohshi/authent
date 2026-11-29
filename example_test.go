package authent_test

import (
	"context"
	"fmt"
	"log"

	"github.com/tohshi/authent"
)

// Sign a user up, then in, and read the session. Real applications pass a
// sqlstore.Store instead of the memory store.
func Example() {
	a, err := authent.New(authent.Config{
		Store:    authent.NewMemoryStore(),
		Password: &authent.PasswordPolicy{},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	t := a.Default()

	if _, err := t.SignUp(ctx, authent.SignUp{Email: "Alice@Example.com", Password: "correct horse battery staple"}); err != nil {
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
