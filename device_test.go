package authent

import (
	"slices"
	"strings"
	"testing"
)

func TestRememberedDeviceAssuranceAndRevocation(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.RememberDeviceKey = []byte(strings.Repeat("k", 32))
		c.TOTP = &TOTPPolicy{}
		c.Tenant = &TenantSettings{RememberDevice: true}
	})
	password := Password{Email: "alice@example.com", Password: pw}
	id, initial := f.createPasswordSession(t, password.Email)
	_, _, err := f.t.RememberDevice(ctx, initial.Token)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)

	codes := enrollRecovery(t, f.t, initial.Token, f.clock.now())
	source := func(code string) (*Session, string) {
		t.Helper()
		pending, err := f.t.SignIn(ctx, password)
		if err != nil || pending.Next != StepSecondFactor {
			t.Fatalf("MFA sign-in = %+v, %v", pending, err)
		}
		res, err := f.t.Continue(ctx, pending.Pending, RecoveryCode(code))
		if err != nil || res.Session == nil {
			t.Fatalf("MFA completion = %+v, %v", res, err)
		}
		token, exp, err := f.t.RememberDevice(ctx, res.Session.Token)
		if err != nil || token == "" || !exp.Equal(f.clock.now().Add(rememberedDeviceTTL)) {
			t.Fatalf("RememberDevice expiry = %v, %v", exp, err)
		}
		s, err := f.t.Session(ctx, res.Session.Token)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.t.SignOut(ctx, res.Session.Token); err != nil {
			t.Fatal(err)
		}
		return s, token
	}
	s, token := source(codes[0])
	tampered, err := f.t.SignInPassword(ctx, password, PasswordSignInOptions{RememberedDeviceToken: token + "x"})
	if err != nil || tampered.Next != StepSecondFactor {
		t.Fatalf("tampered cookie = %+v, %v", tampered, err)
	}
	res, err := f.t.SignInPassword(ctx, password, PasswordSignInOptions{RememberedDeviceToken: token})
	if err != nil || res.Session == nil {
		t.Fatalf("remembered sign-in = %+v, %v", res, err)
	}
	deviceSession, err := f.t.Session(ctx, res.Session.Token)
	if err != nil || deviceSession.ACR != "urn:authent:acr:single" || !slices.Equal(deviceSession.AMR, []string{"pwd", "remembered_device"}) {
		t.Fatalf("remembered session = %+v, %v", deviceSession, err)
	}
	_, _, err = f.t.RememberDevice(ctx, res.Session.Token)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)

	sessions, err := f.t.Users().ListSessions(ctx, id)
	if err != nil || len(sessions) != 1 || sessions[0].ID != deviceSession.ID {
		t.Fatalf("listed sessions = %+v, %v", sessions, err)
	}
	if err := f.t.Users().RevokeSession(ctx, id, s.ID); err != nil {
		t.Fatal(err)
	}
	res, err = f.t.SignInPassword(ctx, password, PasswordSignInOptions{RememberedDeviceToken: token})
	if err != nil || res.Next != StepSecondFactor {
		t.Fatalf("revoked device = %+v, %v", res, err)
	}

	_, token = source(codes[1])
	if err := f.t.Users().RevokeSessions(ctx, id); err != nil {
		t.Fatal(err)
	}
	res, err = f.t.SignInPassword(ctx, password, PasswordSignInOptions{RememberedDeviceToken: token})
	if err != nil || res.Next != StepSecondFactor {
		t.Fatalf("device after bulk revocation = %+v, %v", res, err)
	}

	_, token = source(codes[2])
	f.clock.advance(rememberedDeviceTTL)
	res, err = f.t.SignInPassword(ctx, password, PasswordSignInOptions{RememberedDeviceToken: token})
	if err != nil || res.Next != StepSecondFactor {
		t.Fatalf("expired remembered device = %+v, %v", res, err)
	}
}
