package authhttp

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/tohshi/authent"
)

// Carrier moves the session token between the client and the server.
type Carrier interface {
	// Token returns the session token r carries, or "" if it carries
	// none. A malformed or ambiguous token is an error.
	Token(r *http.Request) (string, error)
	// Issue hands a new session to the client. It reports whether the
	// token must also be sent in the response body.
	Issue(w http.ResponseWriter, r *http.Request, s *authent.IssuedSession) bool
	// Clear tells the client to forget its session.
	Clear(w http.ResponseWriter, r *http.Request)
}

// DefaultCookieName is the name of the session cookie. The __Host- prefix
// makes browsers accept it only if it is Secure, host-only and for the
// path "/", so that no other host or path can set it.
const DefaultCookieName = "__Host-authent_session"

// Cookie carries the session token in a cookie that is Secure, HttpOnly,
// host-only and for the path "/". Its name is Name, followed by a dot and
// the tenant ID for tenants other than the default one. Chrome and
// Firefox treat http://localhost as secure, so it also works there in
// development.
type Cookie struct {
	// Name is the cookie name. The default is DefaultCookieName.
	Name string
	// SameSite is the SameSite attribute. The default is Lax, which keeps
	// users signed in when they follow a link from another site.
	SameSite http.SameSite
}

// name returns the cookie name for the tenant of r. Tenants other than
// the default one add their ID, so that tenants on the same host, as with
// PathValue, keep their sessions apart.
func (c Cookie) name(r *http.Request) string {
	name := c.Name
	if name == "" {
		name = DefaultCookieName
	}
	if t, ok := TenantFrom(r.Context()); ok && t.ID() != authent.DefaultTenantID {
		name += "." + t.ID()
	}
	return name
}

var errDuplicateCookie = errors.New("authhttp: several session cookies")

// Token rejects a request with several cookies of the name, which another
// host or path could have planted.
func (c Cookie) Token(r *http.Request) (string, error) {
	cookies := r.CookiesNamed(c.name(r))
	switch len(cookies) {
	case 0:
		return "", nil
	case 1:
		return cookies[0].Value, nil
	}
	return "", errDuplicateCookie
}

func (c Cookie) Issue(w http.ResponseWriter, r *http.Request, s *authent.IssuedSession) bool {
	maxAge := int(time.Until(s.ExpiresAt).Seconds())
	if maxAge < 1 {
		maxAge = -1
	}
	http.SetCookie(w, c.cookie(r, s.Token, maxAge))
	return false
}

func (c Cookie) Clear(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, c.cookie(r, "", -1))
}

func (c Cookie) cookie(r *http.Request, value string, maxAge int) *http.Cookie {
	sameSite := c.SameSite
	if sameSite == 0 || sameSite == http.SameSiteDefaultMode {
		sameSite = http.SameSiteLaxMode
	}
	return &http.Cookie{ //nolint:gosec // G124: SameSite is Lax unless the caller sets another mode
		Name:     c.name(r),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: sameSite,
	}
}

// Header carries the session token in the Authorization header with the
// Bearer scheme (RFC 6750 §2.1). New sessions are sent in the response
// body. Use it for clients that are not browsers, such as mobile apps.
type Header struct{}

var errMalformedBearer = errors.New("authhttp: malformed bearer token")

// Token returns "" for a request without an Authorization header or with
// another scheme.
func (Header) Token(r *http.Request) (string, error) {
	values := r.Header.Values("Authorization")
	switch len(values) {
	case 0:
		return "", nil
	case 1:
	default:
		return "", errMalformedBearer
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", nil
	}
	if !ok || !isToken68(token) {
		return "", errMalformedBearer
	}
	return token, nil
}

// isToken68 reports whether s has the token68 syntax of RFC 9110 §11.2.
func isToken68(s string) bool {
	trimmed := strings.TrimRight(s, "=")
	if trimmed == "" {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-._~+/", c) >= 0) {
			return false
		}
	}
	return true
}

func (Header) Issue(http.ResponseWriter, *http.Request, *authent.IssuedSession) bool { return true }

func (Header) Clear(http.ResponseWriter, *http.Request) {}
