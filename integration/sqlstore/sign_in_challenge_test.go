package sqlstore_test

import (
	"context"
	"encoding/json/jsontext"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/sqlstore"
)

func TestSignInChallengeSharedSQLStore(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		st := e.store(t, sqlstore.Config{Users: e.appUsers(t)})
		cfg := authent.Config{
			Store:    st,
			Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
			SignInChallenge: &authent.SignInChallengePolicy{
				Name: "staff_check",
				Begin: func(_ context.Context, a authent.SignInChallengeAttempt) (*authent.SignInChallengeData, error) {
					return &authent.SignInChallengeData{State: []byte(a.ID)}, nil
				},
				Verify: func(_ context.Context, a authent.SignInChallengeAttempt, state []byte, response jsontext.Value) (bool, error) {
					return string(state) == a.ID && a.Tenant == "staff" && string(response) == "true", nil
				},
			},
		}
		a, err := authent.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		tenant, err := a.CreateTenant(ctx, "staff", authent.TenantSettings{})
		if err != nil {
			t.Fatal(err)
		}
		password := authent.Password{Email: "alice@example.com", Password: pw}
		sub, err := tenant.Users().CreatePassword(ctx, authent.SignUp(password))
		if err != nil {
			t.Fatal(err)
		}
		res, err := tenant.SignIn(ctx, password)
		if err != nil || res.Next != authent.StepSignInChallenge || res.Session != nil {
			t.Fatalf("SignIn = %+v, %v", res, err)
		}
		replica, err := authent.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		proof := authent.SignInChallengeResponse{Response: jsontext.Value("true")}
		if _, err := replica.Default().Continue(ctx, res.Pending, proof); authent.CodeOf(err) != authent.CodeInvalidPending {
			t.Fatalf("another tenant's continuation = %v", err)
		}
		current, err := replica.Tenant(ctx, tenant.ID())
		if err != nil {
			t.Fatal(err)
		}
		done, err := current.Continue(ctx, res.Pending, proof)
		if err != nil || done.Next != authent.StepDone || done.Session == nil {
			t.Fatalf("Continue = %+v, %v", done, err)
		}
		if session, err := current.Session(ctx, done.Session.Token); err != nil || session.Subject != sub {
			t.Fatalf("Session = %+v, %v", session, err)
		}
		if _, err := tenant.Continue(ctx, res.Pending, proof); authent.CodeOf(err) != authent.CodeInvalidPending {
			t.Fatalf("replayed continuation = %v", err)
		}
	})
}
