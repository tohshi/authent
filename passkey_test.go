package authent

import (
	"errors"
	"testing"

	"github.com/tohshi/authent/internal/webauthn"
)

func TestPasskeyOptionsAndSecondFactor(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Passkey = &PasskeyPolicy{}
		c.Tenant = &TenantSettings{Name: "Example", Origins: []string{"https://example.com"}}
	})
	id, s := f.createPasswordSession(t, "alice@example.com")
	reg, err := f.t.BeginPasskeyRegistration(ctx, s.Token)
	if err != nil {
		t.Fatal(err)
	}
	if reg.Pending == "" || len(reg.Options.Challenge) == 0 {
		t.Fatal("no registration challenge")
	}
	cred := webauthn.Credential{ID: []byte("credential"), Subject: id, UserHandle: []byte("handle"), PublicKey: []byte("key")}
	if err := f.store.SavePasskey(ctx, DefaultTenantID, cred); err != nil {
		t.Fatal(err)
	}
	res, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if res.Next != StepSecondFactor || len(res.Factors) != 1 || res.Factors[0] != FactorPasskey {
		t.Fatalf("MFA = %+v", res)
	}
	opts, err := f.t.PasskeyOptions(ctx, PasskeyOptionsRequest{Pending: res.Pending})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Pending == "" || len(opts.Options.AllowCredentials) != 1 {
		t.Fatalf("options = %+v", opts)
	}
	stepOpts, err := f.t.PasskeyOptions(ctx, PasskeyOptionsRequest{SessionToken: s.Token})
	if err != nil {
		t.Fatal(err)
	}
	if stepOpts.Pending == "" || len(stepOpts.Options.AllowCredentials) != 1 {
		t.Fatalf("step-up options = %+v", stepOpts)
	}
	if _, err := f.t.SignIn(ctx, PasskeyAssertion{Pending: stepOpts.Pending, Response: []byte(`{}`)}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("step-up challenge accepted for sign-in: %v", err)
	}
	if _, err := f.t.PasskeyOptions(ctx, PasskeyOptionsRequest{Pending: "bad"}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("bad MFA pending: %v", err)
	}
	discoverable, err := f.t.PasskeyOptions(ctx, PasskeyOptionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(discoverable.Options.AllowCredentials) != 0 {
		t.Fatal("discoverable flow exposed credentials")
	}
}
