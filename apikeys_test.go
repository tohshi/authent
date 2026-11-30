package authent

import (
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/rebac"
)

const keySchema = orgSchema + `
type project {
	relation reader: [user, organization]
}`

func apiKeyFixture(t *testing.T) *fixture {
	t.Helper()
	schema, err := rebac.ParseSchema(keySchema, nil)
	if err != nil {
		t.Fatal(err)
	}
	return newFixture(t, func(c *Config) {
		c.ReBAC = schema
		c.Organizations = &OrganizationPolicy{Roles: orgRoles}
		c.APIKeys = &APIKeyPolicy{Prefix: "acme"}
	})
}

func TestAPIKeyPolicyIsChecked(t *testing.T) {
	for _, p := range []APIKeyPolicy{{Prefix: "A"}, {Prefix: "toolongprefixxxxx"}, {MaxLifetime: -1}} {
		if _, err := New(Config{Store: NewMemoryStore(), APIKeys: &p}); err == nil {
			t.Errorf("New(%+v) succeeded", p)
		}
	}
	f := newFixture(t, nil)
	_, _, err := f.t.APIKeys().Create(ctx, NewAPIKey{})
	wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
	_, err = f.t.AuthenticateAPIKey(ctx, "x")
	wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
}

func TestAPIKeys(t *testing.T) {
	f := apiKeyFixture(t)
	keys := f.t.APIKeys()
	alice, _ := f.createPasswordSession(t, "alice@example.com")
	owner := rebac.Obj("user", alice)
	expires := f.clock.now().Add(30 * 24 * time.Hour)
	for _, in := range []NewAPIKey{
		{Owner: rebac.Obj("team", "x"), ExpiresAt: expires},
		{Owner: owner, ExpiresAt: f.clock.now()},
		{Owner: owner, ExpiresAt: f.clock.now().Add(366 * 24 * time.Hour)},
		{Owner: owner, ExpiresAt: expires, Name: "a\nb"},
		{Owner: owner, ExpiresAt: expires, Scopes: []string{"bad scope"}},
	} {
		_, _, err := keys.Create(ctx, in)
		wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)
	}
	_, _, err := keys.Create(ctx, NewAPIKey{Owner: rebac.Obj("user", "unknown"), ExpiresAt: expires})
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
	_, _, err = keys.Create(ctx, NewAPIKey{Owner: rebac.Obj(OrganizationType, "unknown"), ExpiresAt: expires})
	wantReject(t, err, ErrNotFound, CodeOrganizationNotFound)

	key, secret, err := keys.Create(ctx, NewAPIKey{Owner: owner, Name: "CI", Scopes: []string{"write", "read", "read"}, ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "acme_"+key.ID+"_") || key.Owner != owner || key.Name != "CI" ||
		!key.HasScope("read") || len(key.Scopes) != 2 || !key.ExpiresAt.Equal(expires) {
		t.Errorf("Create = %+v, %q", key, secret)
	}
	got, err := f.t.AuthenticateAPIKey(ctx, secret)
	if err != nil || got.ID != key.ID || got.Owner != owner {
		t.Fatalf("AuthenticateAPIKey = %+v, %v", got, err)
	}
	events := f.obs.take()
	if e := events[len(events)-1]; e.Op != OpAuthenticateAPIKey || e.Outcome != OutcomeSuccess || e.Subject != "user:"+alice {
		t.Errorf("event = %+v", e)
	}
	// Another last character, whatever the last one is.
	last := "x"
	if strings.HasSuffix(secret, last) {
		last = "y"
	}
	for _, bad := range []string{"", "acme_x_y", secret[:len(secret)-1] + last, strings.Replace(secret, "acme_", "other_", 1)} {
		_, err := f.t.AuthenticateAPIKey(ctx, bad)
		wantReject(t, err, ErrUnauthenticated, CodeInvalidAPIKey)
	}
	if list, err := keys.List(ctx, owner); err != nil || len(list) != 1 || list[0].ID != key.ID {
		t.Errorf("List = %+v, %v", list, err)
	}
	other, err := f.a.CreateTenant(ctx, "other", TenantSettings{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.AuthenticateAPIKey(ctx, secret)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidAPIKey)

	// A disabled owner's key stops working, and works again with them.
	if err := f.t.Users().SetDisabled(ctx, alice, true); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.AuthenticateAPIKey(ctx, secret)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidAPIKey)
	if err := f.t.Users().SetDisabled(ctx, alice, false); err != nil {
		t.Fatal(err)
	}
	// Expiry and revocation.
	f.clock.advance(30*24*time.Hour + time.Second)
	_, err = f.t.AuthenticateAPIKey(ctx, secret)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidAPIKey)
	if e := f.obs.take(); e[len(e)-1].Code != CodeAPIKeyExpired {
		t.Errorf("event of an expired key = %+v", e[len(e)-1])
	}
	key, secret, err = keys.Create(ctx, NewAPIKey{Owner: owner, ExpiresAt: f.clock.now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Revoke(ctx, key.ID); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.AuthenticateAPIKey(ctx, secret)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidAPIKey)
	if got, err := keys.Get(ctx, key.ID); err != nil || got.RevokedAt.IsZero() {
		t.Errorf("revoked key = %+v, %v", got, err)
	}
	wantReject(t, keys.Revoke(ctx, "unknown"), ErrNotFound, CodeAPIKeyNotFound)
	// Deleting the owner deletes the keys.
	if err := f.t.Users().Delete(ctx, alice); err != nil {
		t.Fatal(err)
	}
	_, err = keys.Get(ctx, key.ID)
	wantReject(t, err, ErrNotFound, CodeAPIKeyNotFound)
}

func TestCheckAPIKey(t *testing.T) {
	f := apiKeyFixture(t)
	keys := f.t.APIKeys()
	orgs := f.t.Organizations()
	acme, err := orgs.Create(ctx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice, _ := f.createPasswordSession(t, "alice@example.com")
	if _, err := orgs.SetMember(ctx, acme.ID, alice, "member"); err != nil {
		t.Fatal(err)
	}
	doc, project := rebac.Obj("doc", "plan"), rebac.Obj("project", "apollo")
	if _, err := f.t.Relationships().Write(ctx, []rebac.Tuple{
		{Object: doc, Relation: "org", Subject: rebac.Sub(OrganizationType, acme.ID)},
		{Object: project, Relation: "reader", Subject: rebac.Sub(OrganizationType, acme.ID)},
	}, nil); err != nil {
		t.Fatal(err)
	}
	expires := f.clock.now().Add(time.Hour)
	userKey, _, err := keys.Create(ctx, NewAPIKey{Owner: rebac.Obj("user", alice), ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	orgKey, _, err := keys.Create(ctx, NewAPIKey{Owner: rebac.Obj(OrganizationType, acme.ID), ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	check := func(k *APIKey, permission string, obj rebac.Object) (bool, error) {
		t.Helper()
		return f.t.CheckAPIKey(ctx, k, permission, obj)
	}
	if ok, err := check(userKey, "viewer", doc); !ok || err != nil {
		t.Errorf("user key on the organization's document = %v, %v", ok, err)
	}
	if ok, err := check(orgKey, "reader", project); !ok || err != nil {
		t.Errorf("organization key on its project = %v, %v", ok, err)
	}
	if ok, err := check(orgKey, "viewer", doc); ok || err != nil {
		t.Errorf("organization key on a relation for users = %v, %v", ok, err)
	}
	// A key passes no organization policy.
	if err := orgs.UpdateSettings(ctx, acme.ID, OrganizationSettings{RequireMFA: true}); err != nil {
		t.Fatal(err)
	}
	_, err = check(userKey, "viewer", doc)
	wantReject(t, err, ErrForbidden, CodeMFARequired)
	// Keys of deleted owners stop working.
	if err := orgs.Delete(ctx, acme.ID); err != nil {
		t.Fatal(err)
	}
	_, err = check(orgKey, "reader", project)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidAPIKey)
	expired := *userKey
	expired.ExpiresAt = f.clock.now()
	_, err = check(&expired, "viewer", doc)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidAPIKey)
}
