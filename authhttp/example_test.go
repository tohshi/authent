package authhttp_test

import (
	"fmt"
	"log"
	"net/http"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
)

func Example() {
	a, err := authent.New(authent.Config{
		Store:    authent.NewMemoryStore(),
		Password: &authent.PasswordPolicy{},
	})
	if err != nil {
		log.Fatal(err)
	}
	h := authhttp.New(a, authhttp.Options{})

	mux := http.NewServeMux()
	mux.Handle("/auth/", http.StripPrefix("/auth", h))
	mux.Handle("GET /me", h.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := authhttp.SessionFrom(r.Context())
		fmt.Fprintln(w, "hello", s.Subject)
	})))
	// http.ListenAndServe(":8080", mux)
}
