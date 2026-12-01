package authhttp_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/internal/core"
	internalrebac "github.com/tohshi/authent/internal/rebac"
	"github.com/tohshi/authent/rebac"
)

func TestRequirePermission(t *testing.T) {
	schema, err := rebac.ParseSchema("type user\ntype doc { relation reader: [user] }", nil)
	if err != nil {
		t.Fatal(err)
	}
	st := &permissionStore{MemoryStore: authent.NewMemoryStore()}
	a, err := authent.New(authent.Config{
		Store: st, ReBAC: schema, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		Tenant: &authent.TenantSettings{Domain: "app.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := a.CreateTenant(t.Context(), "other", authent.TenantSettings{Domain: "other.example"})
	if err != nil {
		t.Fatal(err)
	}
	var mapped error
	h := authhttp.New(a, authhttp.Options{
		Carrier: authhttp.Header{}, TenantResolver: authhttp.Host(a),
		ErrorMapper: func(err error) (int, any) {
			mapped = err
			return authhttp.DefaultErrorMapper(err)
		},
	})
	mux := http.NewServeMux()
	mux.Handle("/auth/", http.StripPrefix("/auth", h))
	var resolved, reached int
	mux.Handle("GET /docs/{id}", h.RequirePermission("reader", func(r *http.Request) rebac.Object {
		resolved++
		return rebac.Obj("doc", r.PathValue("id"))
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached++
		s, sessionOK := authhttp.SessionFrom(r.Context())
		tn, tenantOK := authhttp.TenantFrom(r.Context())
		if !sessionOK || !tenantOK || tn.ID() != s.Tenant {
			t.Errorf("permission middleware dropped session or tenant")
		}
		w.WriteHeader(http.StatusOK)
	})))
	c := &client{t: t, h: mux, header: make(http.Header)}
	c.do("GET", "/docs/readme", "").want(t, 401, authent.CodeUnauthenticated)
	if resolved != 0 {
		t.Fatal("resolved the object without a valid session")
	}
	signIn := func(tenant *authent.Tenant, domain string) string {
		t.Helper()
		provisionPassword(t, tenant, "alice@example.com")
		res := c.do("POST", "/auth/sign-in", signUpBody("alice@example.com"), host(domain))
		res.want(t, 200, "")
		return res.body["session"].(map[string]any)["token"].(string)
	}
	tokenA, tokenB := signIn(a.Default(), "app.example"), signIn(other, "other.example")
	c.header.Set("Authorization", "Bearer "+tokenA)
	c.do("GET", "/docs/readme", "").want(t, 403, authent.CodeForbidden)
	t.Log("a signed-in user without the relationship receives 403")
	session, err := a.Default().Session(t.Context(), tokenA)
	if err != nil {
		t.Fatal(err)
	}
	grant := rebac.MustParseTuple("doc:readme#reader@user:" + session.Subject)
	if _, err := a.Default().Relationships().Write(t.Context(), []rebac.Tuple{grant}, nil); err != nil {
		t.Fatal(err)
	}
	c.do("GET", "/docs/readme", "").want(t, 200, "")
	t.Log("the same request receives 200 after the relationship is written")
	c.do("GET", "/docs/private", "").want(t, 403, authent.CodeForbidden)
	c.do("GET", "/docs/readme", "", host("other.example")).want(t, 401, authent.CodeInvalidSession)
	c.header.Set("Authorization", "Bearer "+tokenB)
	c.do("GET", "/docs/readme", "", host("other.example")).want(t, 403, authent.CodeForbidden)
	if err := other.Users().Delete(t.Context(), session.Subject); authent.CodeOf(err) != authent.CodeUserNotFound {
		t.Fatalf("deleted a user from a different tenant: %v", err)
	}

	c.header.Set("Authorization", "Bearer "+tokenA)
	st.err = errors.New("relationship store unavailable")
	c.do("GET", "/docs/readme", "").want(t, 500, authhttp.CodeInternal)
	if !errors.Is(mapped, st.err) {
		t.Errorf("ErrorMapper received %v, want %v", mapped, st.err)
	}
	st.err = nil
	if err := a.Default().Users().Delete(t.Context(), session.Subject); err != nil {
		t.Fatal(err)
	}
	c.do("GET", "/docs/readme", "").want(t, 401, authent.CodeInvalidSession)
	if reached != 1 {
		t.Errorf("protected handler reached %d times, want once", reached)
	}
}

type permissionStore struct {
	*authent.MemoryStore
	err error
}

func (s *permissionStore) Relationships(tenant string) core.RelationshipStore {
	return permissionRelationships{s.MemoryStore.Relationships(tenant), s}
}

type permissionRelationships struct {
	core.RelationshipStore
	owner *permissionStore
}

func (r permissionRelationships) Revision(ctx context.Context) (internalrebac.Revision, error) {
	if r.owner.err != nil {
		return 0, r.owner.err
	}
	return r.RelationshipStore.Revision(ctx)
}
