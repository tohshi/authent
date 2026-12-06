package authhttp_test

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
)

type mailbox struct {
	mu   sync.Mutex
	sent []authent.Mail
}

func (m *mailbox) Send(_ context.Context, mail authent.Mail) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, mail)
	return nil
}

func (m *mailbox) last() authent.Mail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sent[len(m.sent)-1]
}

// newAccountClient returns a client signed in as a verified user, with
// mail delivered to the returned mailbox.
func newAccountClient(t *testing.T, o authhttp.Options) (*client, *authent.Auth, *mailbox) {
	t.Helper()
	m := &mailbox{}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, Mailer: m,
		Tenant: &authent.TenantSettings{Domain: "app.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: authhttp.New(a, o)}
	c.do("POST", "/sign-up", signUpBody("alice@example.com")).want(t, http.StatusOK, "")
	c.do("POST", "/email-verification/complete", `{"token":"`+m.last().Token+`"}`).want(t, http.StatusNoContent, "")
	c.do("POST", "/sign-in", signUpBody("alice@example.com")).want(t, http.StatusOK, "")
	return c, a, m
}

func TestAccountEndpointsNeedASession(t *testing.T) {
	c := &client{t: t, h: authhttp.New(newAuth(t, nil), authhttp.Options{})}
	for _, e := range []struct{ method, path, body string }{
		{"POST", "/password/change", `{}`},
		{"POST", "/password/add", `{}`},
		{"POST", "/email/change", `{}`},
		{"GET", "/factors", ""},
		{"POST", "/passkey/rename", `{}`},
		{"POST", "/passkey/remove", `{}`},
		{"POST", "/totp/remove", ""},
		{"POST", "/recovery-codes/regenerate", ""},
		{"POST", "/account/delete", ""},
		{"GET", "/sessions", ""},
		{"POST", "/sessions/revoke", `{}`},
		{"POST", "/sessions/revoke-others", ""},
		{"GET", "/grants", ""},
		{"POST", "/grants/revoke", `{}`},
	} {
		t.Run(e.method+" "+e.path, func(t *testing.T) {
			c.do(e.method, e.path, e.body).want(t, http.StatusUnauthorized, authent.CodeUnauthenticated)
		})
	}
}

func TestChangePasswordEndpoint(t *testing.T) {
	c, _, m := newAccountClient(t, authhttp.Options{})
	other := &client{t: t, h: c.h}
	other.do("POST", "/sign-in", signUpBody("alice@example.com")).want(t, http.StatusOK, "")

	c.do("POST", "/password/change", `{"current_password":"wrong password here","new_password":"a new horse battery staple"}`).
		want(t, http.StatusUnauthorized, authent.CodeInvalidCredentials)
	// A wrong current password does not end the session.
	c.do("GET", "/session", "").want(t, http.StatusOK, "")
	c.do("POST", "/password/change", `{"current_password":"`+pw+`","new_password":"short"}`).
		want(t, http.StatusBadRequest, authent.CodePasswordTooShort)
	c.do("POST", "/password/change", `{"current_password":"`+pw+`","new_password":"a new horse battery staple","sign_out_others":true}`).
		want(t, http.StatusNoContent, "")
	if m.last().Kind != authent.MailPasswordChanged {
		t.Errorf("last mail = %+v", m.last())
	}
	c.do("GET", "/session", "").want(t, http.StatusOK, "")
	other.do("GET", "/session", "").want(t, http.StatusUnauthorized, authent.CodeInvalidSession)
	c.do("POST", "/password/add", `{"password":"`+pw+`"}`).want(t, http.StatusConflict, authent.CodePasswordExists)
}

func TestEmailChangeEndpoints(t *testing.T) {
	c, _, m := newAccountClient(t, authhttp.Options{})
	c.do("POST", "/email/change", `{"email":"alice@new.example","password":"wrong password guess"}`).
		want(t, http.StatusUnauthorized, authent.CodeInvalidCredentials)
	c.do("POST", "/email/change", `{"email":"alice@new.example","password":"`+pw+`"}`).want(t, http.StatusNoContent, "")
	mail := m.last()
	if mail.Kind != authent.MailConfirmEmailChange || mail.To != "alice@new.example" {
		t.Fatalf("mail = %+v", mail)
	}
	// The link may be opened in another browser.
	other := &client{t: t, h: c.h}
	other.do("POST", "/email/change/confirm", `{"token":"`+mail.Token+`"}`).want(t, http.StatusNoContent, "")
	other.do("POST", "/email/change/confirm", `{"token":"`+mail.Token+`"}`).want(t, http.StatusUnauthorized, authent.CodeInvalidFlowToken)
	if got := m.last(); got.Kind != authent.MailEmailChanged || got.To != "alice@example.com" {
		t.Errorf("notice = %+v", got)
	}
	other.do("POST", "/sign-in", signUpBody("alice@new.example")).want(t, http.StatusOK, "")
}

func TestFactorsEndpoint(t *testing.T) {
	c, _, _ := newAccountClient(t, authhttp.Options{})
	res := c.do("GET", "/factors", "")
	res.want(t, http.StatusOK, "")
	if res.body["password"] != true || res.body["totp"] != false || res.body["recovery_codes"] != float64(0) {
		t.Errorf("factors = %v", res.body)
	}
	for _, key := range []string{"passkeys", "links"} {
		if list, ok := res.body[key].([]any); !ok || len(list) != 0 {
			t.Errorf("%s = %#v, want []", key, res.body[key])
		}
	}
	c.do("POST", "/passkey/rename", `{"id":"AAAA","name":"Laptop"}`).want(t, http.StatusNotFound, authent.CodeFactorNotFound)
	c.do("POST", "/passkey/remove", `{"id":"AAAA"}`).want(t, http.StatusNotFound, authent.CodeFactorNotFound)
	c.do("POST", "/totp/remove", "").want(t, http.StatusNotFound, authent.CodeFactorNotFound)
	c.do("POST", "/recovery-codes/regenerate", "").want(t, http.StatusBadRequest, authent.CodeMethodDisabled)
}

func TestSessionsEndpoints(t *testing.T) {
	c, _, _ := newAccountClient(t, authhttp.Options{
		ClientIP: func(r *http.Request) string { return r.Header.Get("X-Test-Ip") },
	})
	phone := &client{t: t, h: c.h, header: http.Header{"User-Agent": {"Phone"}, "X-Test-Ip": {"192.0.2.9"}}}
	phone.do("POST", "/sign-in", signUpBody("alice@example.com")).want(t, http.StatusOK, "")

	res := c.do("GET", "/sessions", "")
	res.want(t, http.StatusOK, "")
	sessions := res.body["sessions"].([]any)
	if len(sessions) != 2 {
		t.Fatalf("sessions = %v", sessions)
	}
	// Sessions created in the same clock tick may list in either order.
	mine, theirs := sessions[0].(map[string]any), sessions[1].(map[string]any)
	if theirs["current"] == true {
		mine, theirs = theirs, mine
	}
	if mine["current"] != true || theirs["current"] != false || theirs["ip"] != "192.0.2.9" || theirs["user_agent"] != "Phone" {
		t.Errorf("sessions = %v", sessions)
	}
	if mine["last_used_at"] == nil || mine["id"] == "" {
		t.Errorf("session = %v", mine)
	}

	c.do("POST", "/sessions/revoke", `{"id":"`+theirs["id"].(string)+`"}`).want(t, http.StatusNoContent, "")
	phone.do("GET", "/session", "").want(t, http.StatusUnauthorized, authent.CodeInvalidSession)
	phone.do("POST", "/sign-in", signUpBody("alice@example.com")).want(t, http.StatusOK, "")
	c.do("POST", "/sessions/revoke-others", "").want(t, http.StatusNoContent, "")
	phone.do("GET", "/session", "").want(t, http.StatusUnauthorized, authent.CodeInvalidSession)

	// Revoking the session of the request signs it out.
	c.do("POST", "/sessions/revoke", `{"id":"`+mine["id"].(string)+`"}`).want(t, http.StatusNoContent, "")
	if len(c.cookies) != 0 {
		t.Errorf("cookies = %v, want the session cookie cleared", c.cookies)
	}
}

func TestDeleteAccountEndpoint(t *testing.T) {
	c, _, _ := newAccountClient(t, authhttp.Options{})
	res := c.do("GET", "/grants", "")
	res.want(t, http.StatusOK, "")
	if grants, ok := res.body["grants"].([]any); !ok || len(grants) != 0 {
		t.Errorf("grants = %#v", res.body["grants"])
	}
	c.do("POST", "/grants/revoke", `{"client_id":"portal"}`).want(t, http.StatusNoContent, "")
	c.do("POST", "/account/delete", "").want(t, http.StatusNoContent, "")
	if len(c.cookies) != 0 {
		t.Errorf("cookies = %v, want the session cookie cleared", c.cookies)
	}
	c.do("POST", "/sign-in", signUpBody("alice@example.com")).want(t, http.StatusUnauthorized, authent.CodeInvalidCredentials)
}
