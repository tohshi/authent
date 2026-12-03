package authhttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/rebac"
)

type scimClient struct {
	t     *testing.T
	h     http.Handler
	token string
}

type scimResponse struct {
	status int
	header http.Header
	body   map[string]any
}

func (c *scimClient) do(method, path, body string) scimResponse {
	c.t.Helper()
	r := httptest.NewRequest(method, "https://app.example/scim/v2"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/scim+json")
	if c.token != "" {
		r.Header.Set("Authorization", "Bearer "+c.token)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	out := scimResponse{status: w.Code, header: w.Header()}
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &out.body); err != nil {
			c.t.Fatalf("%s %s: body %q: %v", method, path, w.Body, err)
		}
	}
	return out
}

func (r scimResponse) want(t *testing.T, status int) scimResponse {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d, want %d; body %v", r.status, status, r.body)
	}
	return r
}

func TestSCIMEndpoints(t *testing.T) {
	ctx := t.Context()
	dns := txtRecords{}
	schema, err := rebac.ParseSchema("type user\ntype organization { relation admin: [user]\nrelation member: [user] }", nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, ReBAC: schema, Resolver: dns,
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
	domain, err := orgs.AddDomain(ctx, org.ID, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	dns[domain.RecordName] = domain.RecordValue
	if _, err := orgs.VerifyDomain(ctx, org.ID, domain.Name); err != nil {
		t.Fatal(err)
	}
	_, token, err := orgs.CreateSCIMConnection(ctx, org.ID, authent.SCIMSettings{DefaultRole: "member", GroupRoles: map[string]string{"Admins": "admin"}})
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.New(a, authhttp.Options{})
	mux := http.NewServeMux()
	mux.Handle("/scim/v2/", http.StripPrefix("/scim/v2", h.SCIM()))
	anonymous := &scimClient{t: t, h: mux}
	r := anonymous.do("GET", "/Users", "").want(t, http.StatusUnauthorized)
	if !strings.HasPrefix(r.header.Get("WWW-Authenticate"), "Bearer") || r.body["schemas"].([]any)[0] != "urn:ietf:params:scim:api:messages:2.0:Error" {
		t.Errorf("unauthenticated response = %v %v", r.header, r.body)
	}
	(&scimClient{t: t, h: mux, token: "authent_scim_wrong"}).do("GET", "/Users", "").want(t, http.StatusUnauthorized)
	c := &scimClient{t: t, h: mux, token: token}

	c.do("GET", "/ServiceProviderConfig", "").want(t, http.StatusOK)
	if r := c.do("GET", "/ResourceTypes", "").want(t, http.StatusOK); r.body["totalResults"] != float64(2) {
		t.Errorf("ResourceTypes = %v", r.body)
	}
	c.do("GET", "/Schemas/urn:ietf:params:scim:schemas:core:2.0:User", "").want(t, http.StatusOK)
	c.do("POST", "/Bulk", "{}").want(t, http.StatusNotImplemented)

	// Okta creates a user after looking it up.
	if r := c.do("GET", `/Users?filter=userName%20eq%20%22alice@example.com%22&startIndex=1&count=100`, "").want(t, http.StatusOK); r.body["totalResults"] != float64(0) {
		t.Errorf("filter before creation = %v", r.body)
	}
	r = c.do("POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"alice@example.com",
		"name":{"givenName":"Alice","familyName":"Smith"},"emails":[{"primary":true,"value":"alice@example.com","type":"work"}],
		"active":true,"externalId":"00u1","password":"ignored","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"R&D"}}`).
		want(t, http.StatusCreated)
	alice, _ := r.body["id"].(string)
	meta, _ := r.body["meta"].(map[string]any)
	if alice == "" || r.body["userName"] != "alice@example.com" || r.body["active"] != true ||
		meta["location"] != "https://app.example/scim/v2/Users/"+alice || r.header.Get("Location") != meta["location"] {
		t.Errorf("created user = %v, %v", r.body, r.header)
	}
	if name, _ := r.body["name"].(map[string]any); name["givenName"] != "Alice" {
		t.Errorf("name = %v", r.body["name"])
	}
	c.do("POST", "/Users", `{"userName":"alice@example.com"}`).want(t, http.StatusConflict)
	c.do("POST", "/Users", `{"userName":"unrelated@other.example"}`).want(t, http.StatusForbidden)
	if r := c.do("GET", `/Users?filter=USERNAME+EQ+"ALICE@example.com"`, "").want(t, http.StatusOK); r.body["totalResults"] != float64(1) {
		t.Errorf("case-insensitive filter = %v", r.body)
	}
	c.do("GET", `/Users?filter=emails.value+co+"x"`, "").want(t, http.StatusBadRequest)
	c.do("GET", "/Users/unknown", "").want(t, http.StatusNotFound)
	if ms, err := orgs.Memberships(ctx, alice); err != nil || len(ms) != 1 || ms[0].Role != "member" {
		t.Errorf("memberships = %v, %v", ms, err)
	}

	// Entra deactivates with a string and a capitalized op.
	c.do("PATCH", "/Users/"+alice, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"Replace","path":"active","value":"False"},{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"Sales"}]}`).
		want(t, http.StatusOK)
	if ms, err := orgs.Memberships(ctx, alice); err != nil || len(ms) != 0 {
		t.Errorf("memberships after deactivation = %v, %v", ms, err)
	}
	// Okta reactivates without a path.
	if r := c.do("PATCH", "/Users/"+alice, `{"Operations":[{"op":"replace","value":{"active":true,"name.familyName":"Jones"}}]}`).want(t, http.StatusOK); r.body["active"] != true {
		t.Errorf("reactivated user = %v", r.body)
	}
	c.do("PATCH", "/Users/"+alice, `{"Operations":[{"op":"move","path":"active","value":true}]}`).want(t, http.StatusBadRequest)
	r = c.do("PUT", "/Users/"+alice, `{"userName":"alice@example.com","active":true,"displayName":"Alice S."}`).want(t, http.StatusOK)
	if r.body["displayName"] != "Alice S." {
		t.Errorf("replaced user = %v", r.body)
	}

	// Groups map to roles.
	bob := c.do("POST", "/Users", `{"userName":"bob@example.com","active":true}`).want(t, http.StatusCreated).body["id"].(string)
	r = c.do("POST", "/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Admins","members":[{"value":"`+alice+`"}]}`).
		want(t, http.StatusCreated)
	group := r.body["id"].(string)
	if ms, _ := orgs.Memberships(ctx, alice); len(ms) != 1 || ms[0].Role != "admin" {
		t.Errorf("memberships of a group member = %v", ms)
	}
	c.do("PATCH", "/Groups/"+group, `{"Operations":[{"op":"add","path":"members","value":[{"value":"`+bob+`"}]}]}`).want(t, http.StatusOK)
	c.do("PATCH", "/Groups/"+group, `{"Operations":[{"op":"remove","path":"members[value eq \"`+alice+`\"]"}]}`).want(t, http.StatusOK)
	r = c.do("GET", "/Groups/"+group, "").want(t, http.StatusOK)
	if members, _ := r.body["members"].([]any); len(members) != 1 || members[0].(map[string]any)["value"] != bob {
		t.Errorf("group members = %v", r.body["members"])
	}
	if ms, _ := orgs.Memberships(ctx, alice); len(ms) != 1 || ms[0].Role != "member" {
		t.Errorf("memberships after leaving the group = %v", ms)
	}
	r = c.do("PATCH", "/Groups/"+group, `{"Operations":[{"op":"remove","path":"members[value eq \"`+bob+`\"]"},{"op":"add","path":"members","value":[{"value":"`+bob+`"}]}]}`).want(t, http.StatusOK)
	if members, _ := r.body["members"].([]any); len(members) != 1 || members[0].(map[string]any)["value"] != bob {
		t.Errorf("group member after ordered patch = %v", r.body["members"])
	}
	r = c.do("PATCH", "/Groups/"+group, `{"Operations":[{"op":"add","path":"members","value":[{"value":"`+alice+`"}]},{"op":"replace","path":"members","value":[{"value":"`+bob+`"}]}]}`).want(t, http.StatusOK)
	if members, _ := r.body["members"].([]any); len(members) != 1 || members[0].(map[string]any)["value"] != bob {
		t.Errorf("group member after replacement = %v", r.body["members"])
	}
	// Entra removes members with a value, and renames.
	c.do("PATCH", "/Groups/"+group, `{"Operations":[{"op":"Remove","path":"members","value":[{"value":"`+bob+`"}]},{"op":"Replace","path":"displayName","value":"Administrators"}]}`).
		want(t, http.StatusOK)
	if r := c.do("GET", "/Groups?filter=displayName+eq+%22Administrators%22&excludedAttributes=members", "").want(t, http.StatusOK); r.body["totalResults"] != float64(1) {
		t.Errorf("groups by name = %v", r.body)
	}
	c.do("PATCH", "/Groups/"+group, `{"Operations":[{"op":"add","path":"members","value":[{"value":"unknown"}]}]}`).want(t, http.StatusNotFound)
	c.do("DELETE", "/Groups/"+group, "").want(t, http.StatusNoContent)
	c.do("DELETE", "/Groups/"+group, "").want(t, http.StatusNotFound)

	// Deleting deprovisions.
	c.do("DELETE", "/Users/"+alice, "").want(t, http.StatusNoContent)
	if ms, _ := orgs.Memberships(ctx, alice); len(ms) != 0 {
		t.Errorf("memberships after deletion = %v", ms)
	}
	if r := c.do("GET", "/Users?count=0", "").want(t, http.StatusOK); r.body["totalResults"] != float64(1) || len(r.body["Resources"].([]any)) != 0 {
		t.Errorf("count=0 = %v", r.body)
	}
	c.do("POST", "/Users", `{"userName":`).want(t, http.StatusBadRequest)
}
