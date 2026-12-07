package authhttp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"mime"
	"net/http"
	"net/url"

	"github.com/tohshi/authent"
)

const samlRedirectQueryLimit = 24 << 10

var samlIdPConfirmationPage = template.Must(template.New("SAML sign-in confirmation").Parse(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Single sign-on</title>
<h1>Continue to single sign-on</h1>
<p>Application: {{.ServiceProvider}}</p>
<form method="post">
<input type="hidden" name="confirmation" value="{{.Confirmation}}">
<button type="submit">Continue</button>
</form>
</html>
`))

var samlIdPResponsePage = template.Must(template.New("SAML sign-in response").Parse(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Single sign-on</title>
<form id="saml-response" method="post" action="{{.Response.ACSURL}}">
<input type="hidden" name="SAMLResponse" value="{{.Response.SAMLResponse}}">
{{if .Response.RelayState}}<input type="hidden" name="RelayState" value="{{.Response.RelayState}}">{{end}}
<button type="submit">Continue to application</button>
</form>
<script nonce="{{.Nonce}}">document.getElementById("saml-response").submit();</script>
</html>
`))

func samlIdPCookie(name, value string, age int) *http.Cookie {
	return &http.Cookie{
		Name: name, Value: value, MaxAge: age, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
}

func samlIdPConfirmation(key, request string) string {
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(request))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (h *Handler) samlIdPQuery(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if len(r.URL.RawQuery) > samlRedirectQueryLimit {
		h.fail(w, r, &authent.Error{Kind: authent.ErrInvalidInput, Code: CodeRequestTooLarge})
		return nil, false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		h.fail(w, r, &authent.Error{Kind: authent.ErrInvalidInput, Code: authent.CodeInvalidRequest})
		return nil, false
	}
	return query, true
}

func (h *Handler) samlIdPConfirm(w http.ResponseWriter, r *http.Request) {
	query, ok := h.samlIdPQuery(w, r)
	if !ok {
		return
	}
	tenant := h.tenant(r)
	sp, err := tenant.SAMLSignInServiceProvider(query)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	// The form submits to the same URL, including its original query. The
	// confirmation proves that this browser displayed that particular SP.
	key := rand.Text()
	http.SetCookie(w, samlIdPCookie("__Host-authent_saml_idp."+tenant.ID(), key, 300))
	samlIdPPageHeaders(w, "form-action 'self'")
	_ = samlIdPConfirmationPage.Execute(w, struct{ ServiceProvider, Confirmation string }{
		sp, samlIdPConfirmation(key, r.URL.RawQuery),
	})
}

func (h *Handler) samlIdPComplete(w http.ResponseWriter, r *http.Request) {
	query, ok := h.samlIdPQuery(w, r)
	if !ok {
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" {
		h.fail(w, r, &authent.Error{Kind: authent.ErrInvalidInput, Code: authent.CodeInvalidRequest})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil {
		h.fail(w, r, &authent.Error{Kind: authent.ErrInvalidInput, Code: authent.CodeInvalidRequest})
		return
	}
	tenant := h.tenant(r)
	cookieName := "__Host-authent_saml_idp." + tenant.ID()
	cookies := r.CookiesNamed(cookieName)
	if len(cookies) != 1 || cookies[0].Value == "" || len(r.PostForm) != 1 || len(r.PostForm["confirmation"]) != 1 ||
		!hmac.Equal([]byte(r.PostForm.Get("confirmation")), []byte(samlIdPConfirmation(cookies[0].Value, r.URL.RawQuery))) {
		h.fail(w, r, &authent.Error{Kind: authent.ErrForbidden, Code: authent.CodeForbidden})
		return
	}
	token, err := h.carrier.Token(r)
	if err != nil {
		h.fail(w, r, &authent.Error{Kind: authent.ErrUnauthenticated, Code: authent.CodeInvalidSession, Err: err})
		return
	}
	response, err := tenant.CompleteSAMLSignIn(r.Context(), token, query)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	http.SetCookie(w, samlIdPCookie(cookieName, "", -1))
	nonce := rand.Text()
	samlIdPPageHeaders(w, "form-action https: http:; script-src 'nonce-"+nonce+"'")
	_ = samlIdPResponsePage.Execute(w, struct {
		Response *authent.SAMLSignInResponse
		Nonce    string
	}{response, nonce})
}

func samlIdPPageHeaders(w http.ResponseWriter, policy string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "+policy)
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func (h *Handler) samlIdPMetadata(w http.ResponseWriter, r *http.Request) {
	data, err := h.tenant(r).SAMLIdentityProviderMetadata()
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data) //nolint:gosec // G705: generated XML with escaped values
}
