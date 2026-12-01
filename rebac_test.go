package authent_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/rebac"
)

func TestTenantAuthorization(t *testing.T) {
	ctx := t.Context()
	schema, err := rebac.ParseSchema("type user\ntype doc { relation viewer: [user, user:*] }", nil)
	if err != nil {
		t.Fatal(err)
	}
	var events []authent.Event
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), ReBAC: schema, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		Observer: authent.ObserverFunc(func(_ context.Context, e authent.Event) { events = append(events, e) }),
	})
	if err != nil {
		t.Fatal(err)
	}
	tenant := a.Default()
	other, err := a.CreateTenant(ctx, "other", authent.TenantSettings{})
	if err != nil {
		t.Fatal(err)
	}
	const email, password = "alice@example.com", "correct horse battery staple"
	if _, err := tenant.Users().CreatePassword(ctx, authent.SignUp{Email: email, Password: password}); err != nil {
		t.Fatal(err)
	}
	result, err := tenant.SignIn(ctx, authent.Password{Email: email, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	s, err := tenant.Session(ctx, result.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	document := rebac.Obj("doc", "readme")
	subject := rebac.Sub("user", s.Subject)
	relationships := tenant.Relationships()
	tuple := rebac.Tuple{Object: document, Relation: "viewer", Subject: subject}
	if allowed, err := tenant.Check(ctx, s, "viewer", document); allowed || err != nil {
		t.Fatalf("check before write = %v, %v", allowed, err)
	}
	if event := events[len(events)-1]; event.Op != authent.OpCheckPermission || event.Outcome != authent.OutcomeRejected || event.Code != authent.CodeForbidden || event.Subject != "" {
		t.Errorf("denied check event = %+v", event)
	}
	rev, err := relationships.Write(ctx, []rebac.Tuple{tuple}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if allowed, err := tenant.Check(ctx, s, "viewer", document, rebac.AtLeast(rev)); !allowed || err != nil {
		t.Fatalf("check at revision %v = %v, %v", rev, allowed, err)
	}
	if event := events[len(events)-1]; event.Op != authent.OpCheckPermission || event.Outcome != authent.OutcomeSuccess || event.Tenant != tenant.ID() || event.Subject != s.Subject {
		t.Errorf("allowed check event = %+v", event)
	}
	if allowed, err := tenant.Check(ctx, s, "viewer", document, rebac.AtLeast(rev+1)); allowed || !errors.Is(err, rebac.ErrFutureRevision) {
		t.Errorf("check at a future revision = %v, %v", allowed, err)
	}
	if allowed, err := other.Check(ctx, s, "viewer", document); allowed || !errors.Is(err, authent.ErrUnauthenticated) {
		t.Errorf("check with a foreign session = %v, %v", allowed, err)
	}
	if allowed, err := tenant.Check(ctx, nil, "viewer", document); allowed || !errors.Is(err, authent.ErrUnauthenticated) {
		t.Errorf("check without a session = %v, %v", allowed, err)
	}
	expired := *s
	expired.ExpiresAt = time.Now().Add(-time.Second)
	if allowed, err := tenant.Check(ctx, &expired, "viewer", document); allowed || !errors.Is(err, authent.ErrUnauthenticated) {
		t.Errorf("check with an expired session = %v, %v", allowed, err)
	}
	if got, err := relationships.ListObjects(ctx, "doc", "viewer", subject); err != nil || !slices.Equal(got, []rebac.Object{document}) {
		t.Errorf("ListObjects = %v, %v", got, err)
	}
	if got, err := other.Relationships().ListObjects(ctx, "doc", "viewer", subject); err != nil || len(got) > 0 {
		t.Errorf("ListObjects in the other tenant = %v, %v", got, err)
	}
	if got, err := relationships.ListSubjects(ctx, document, "viewer", "user"); err != nil || !got.Contains(subject) {
		t.Errorf("ListSubjects = %v, %v", got, err)
	}
	if got, err := relationships.Expand(ctx, document, "viewer"); err != nil || got == nil {
		t.Errorf("Expand = %v, %v", got, err)
	}
	items := []rebac.CheckItem{
		{Object: document, Permission: "viewer", Subject: subject},
		{Object: rebac.Obj("doc", "private"), Permission: "viewer", Subject: subject},
	}
	if got, err := relationships.CheckBulk(ctx, items); err != nil || len(got) != 2 || !got[0].Allowed || got[1].Allowed || got[0].Err != nil || got[1].Err != nil {
		t.Errorf("CheckBulk = %v, %v", got, err)
	}
	wildcard := rebac.Tuple{Object: document, Relation: "viewer", Subject: rebac.AllOf("user")}
	publicRev, err := relationships.Write(ctx, []rebac.Tuple{wildcard}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tenant.Users().Delete(ctx, s.Subject); err != nil {
		t.Fatal(err)
	}
	if allowed, err := tenant.Check(ctx, s, "viewer", document); allowed || !errors.Is(err, authent.ErrUnauthenticated) {
		t.Errorf("check with a deleted user and a wildcard grant = %v, %v", allowed, err)
	}
	watchCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var removed bool
	for change, err := range relationships.Watch(watchCtx, publicRev) {
		if err != nil || change.Op != rebac.ChangeDelete || change.Tuple != tuple {
			t.Fatalf("change after user deletion = %+v, %v", change, err)
		}
		removed = true
		break
	}
	if !removed {
		t.Error("Watch did not report the tuple removed by user deletion")
	}
}
