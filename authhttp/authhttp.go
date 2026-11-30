// Package authhttp serves the flows of authent over net/http.
//
// New returns a Handler that serves these endpoints, relative to where it
// is mounted:
//
//	POST /sign-up   {"email", "password"}  -> 200 result
//	POST /sign-in   {"email", "password"}  -> 200 result
//	POST /continue   {"pending", "totp"}    -> 200 result
//	POST /sign-out                         -> 204
//	GET  /session                          -> 200 session
//	GET  /social/{provider}/start          -> 303 to the provider
//	GET  /social/{provider}/callback       -> 303 to return_to
//
// A completed result is {"next": "done", "session": {"expires_at": ...}}.
// A result needing MFA carries "pending" and "factors" instead. The
// session token travels in a cookie by default; with the Header carrier
// it is in the result as "token" and comes back in the Authorization
// header. Errors are {"code": ...} with the authent.Code of the error.
//
// By default, a request is for the tenant whose domain is its host. Mount
// the Handler under a prefix with http.StripPrefix:
//
//	a, err := authent.New(authent.Config{
//		...
//		Tenant: &authent.TenantSettings{Domain: "example.com"},
//	})
//	h := authhttp.New(a, authhttp.Options{})
//	mux.Handle("/auth/", http.StripPrefix("/auth", h))
//	mux.Handle("/app/", h.Require(app))
//
// Every part that touches HTTP can be replaced through Options: which
// tenant a request is for (TenantResolver), how the token travels
// (Carrier), how bodies are encoded (Codec), and how errors become
// responses (ErrorMapper). With a cookie carrier, state-changing
// requests are checked with http.CrossOriginProtection, which rejects
// cross-origin requests from browsers.
//
// Applications that use another framework, or gRPC, call the methods of
// authent.Tenant directly instead.
package authhttp

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/tohshi/authent"
)

// Options configures a Handler. The zero value is safe.
type Options struct {
	// Limiter decides whether a request may enter an authentication flow.
	// It is called before the request body is decoded. Nil permits all requests.
	Limiter Limiter
	// Carrier carries the session token. The default is Cookie{}.
	Carrier Carrier
	// Codec decodes request bodies and encodes responses. The default is
	// JSON{}.
	Codec Codec
	// ErrorMapper turns errors into responses. The default is
	// DefaultErrorMapper.
	ErrorMapper ErrorMapper
	// TenantResolver decides which tenant a request is for. The default
	// is Host, so a single-tenant application sets the Domain of
	// Config.Tenant; a request for another host fails with
	// CodeTenantNotFound.
	TenantResolver TenantResolver
	// SocialResponse responds to a browser that returns from a social
	// login provider. The default is Handler.DefaultSocialResponse.
	SocialResponse SocialResponse
	// CrossOrigin checks requests that carry a cookie carrier's session.
	// The default is a new http.CrossOriginProtection; set one to add
	// trusted origins. It is not used with the Header carrier, whose
	// token a browser never sends on its own.
	CrossOrigin *http.CrossOriginProtection
}

// Handler serves the endpoints of authent and provides middleware for the
// application's own handlers.
type Handler struct {
	a       *authent.Auth
	carrier Carrier
	codec   Codec
	errs    ErrorMapper
	cross   *http.CrossOriginProtection
	mux     *http.ServeMux
	limiter Limiter
	tenants TenantResolver

	socialResponse SocialResponse
}

// Limiter is a caller supplied rate limit policy. It should use a shared,
// atomic counter when the application has more than one server process.
// Returning false rejects the request with a 429 response. An error is a
// server failure and is never treated as a rejected credential.
type Limiter interface {
	Allow(ctx context.Context, r *http.Request) (bool, error)
}

// New returns a Handler for a.
func New(a *authent.Auth, o Options) *Handler {
	h := &Handler{a: a, carrier: o.Carrier, codec: o.Codec, errs: o.ErrorMapper, cross: o.CrossOrigin, limiter: o.Limiter, tenants: o.TenantResolver, socialResponse: o.SocialResponse}
	if h.tenants == nil {
		h.tenants = Host(a)
	}
	if h.carrier == nil {
		h.carrier = Cookie{}
	}
	if h.codec == nil {
		h.codec = JSON{}
	}
	if h.errs == nil {
		h.errs = DefaultErrorMapper
	}
	if _, ok := h.carrier.(Header); ok {
		h.cross = nil
	} else if h.cross == nil {
		h.cross = http.NewCrossOriginProtection()
	}
	h.mux = http.NewServeMux()
	h.mux.HandleFunc("POST /sign-up", h.signUp)
	h.mux.HandleFunc("POST /sign-in", h.signIn)
	h.mux.HandleFunc("POST /step-up", h.stepUp)
	h.mux.HandleFunc("POST /continue", h.continueSignIn)
	h.mux.HandleFunc("POST /totp/begin", h.beginTOTP)
	h.mux.HandleFunc("POST /totp/confirm", h.confirmTOTP)
	h.mux.HandleFunc("POST /password-reset/request", h.requestPasswordReset)
	h.mux.HandleFunc("POST /password-reset/complete", h.resetPassword)
	h.mux.HandleFunc("POST /email-verification/request", h.requestEmailVerification)
	h.mux.HandleFunc("POST /email-verification/complete", h.verifyEmail)
	h.mux.HandleFunc("POST /passkey/options", h.passkeyOptions)
	h.mux.HandleFunc("POST /passkey/sign-in", h.passkeySignIn)
	h.mux.HandleFunc("POST /passkey/register/begin", h.passkeyRegisterBegin)
	h.mux.HandleFunc("POST /passkey/register/finish", h.passkeyRegisterFinish)
	h.mux.HandleFunc("POST /passkey/step-up", h.passkeyStepUp)
	h.mux.HandleFunc("GET /social/{provider}/start", h.socialStartGET)
	h.mux.HandleFunc("POST /social/{provider}/start", h.socialStartPOST)
	h.mux.HandleFunc("GET /social/{provider}/callback", h.socialCallbackGET)
	h.mux.HandleFunc("POST /social/{provider}/callback", h.socialCallbackPOST)
	h.mux.HandleFunc("POST /sign-out", h.signOut)
	h.mux.HandleFunc("GET /session", h.session)
	h.registerOpenID()
	return h
}

// corsPaths are the OAuth endpoints that browser-based clients, such as
// single-page applications and MCP clients, call from their own origin.
// The cookie of the session plays no part in them: they authenticate
// the client or a bearer token, so they need no cross-origin protection.
var corsPaths = map[string]bool{
	"/token":                            true,
	"/revoke":                           true,
	"/introspect":                       true,
	"/userinfo":                         true,
	"/jwks":                             true,
	"/.well-known/openid-configuration": true,
	"/.well-known/oauth-authorization-server": true,
}

func isCORSPath(p string) bool {
	return corsPaths[p] || strings.HasPrefix(p, "/.well-known/oauth-authorization-server/")
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isCORSPath(r.URL.Path) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
	} else if err := h.checkOrigin(r); err != nil {
		h.fail(w, r, err)
		return
	}
	r, err := h.resolveTenant(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	// Browser redirects can also start flows or redeem codes.
	if h.limiter != nil && (r.Method == http.MethodPost || strings.HasPrefix(r.URL.Path, "/social/") || r.URL.Path == "/authorize" || r.URL.Path == "/end-session") {
		allowed, err := h.limiter.Allow(r.Context(), r)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		if !allowed {
			h.fail(w, r, &authent.Error{Code: authent.CodeRateLimited, Kind: authent.ErrRateLimited})
			return
		}
	}
	h.mux.ServeHTTP(w, r)
}

// prepare checks the origin of r and returns r with its tenant, for
// TenantFrom.
func (h *Handler) prepare(r *http.Request) (*http.Request, error) {
	if err := h.checkOrigin(r); err != nil {
		return r, err
	}
	return h.resolveTenant(r)
}

func (h *Handler) resolveTenant(r *http.Request) (*http.Request, error) {
	t, err := h.tenants(r)
	if err != nil {
		return r, err
	}
	return r.WithContext(context.WithValue(r.Context(), tenantKey{}, t)), nil
}

func (h *Handler) checkOrigin(r *http.Request) error {
	if h.cross == nil {
		return nil
	}
	if err := h.cross.Check(r); err != nil {
		return &authent.Error{Code: authent.CodeForbidden, Kind: authent.ErrForbidden, Err: err}
	}
	return nil
}

// tenant returns the tenant of r, which prepare resolved.
func (h *Handler) tenant(r *http.Request) *authent.Tenant {
	t, _ := TenantFrom(r.Context())
	return t
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, authent.ErrUnauthenticated) && authent.CodeOf(err) == authent.CodeInvalidSession {
		h.carrier.Clear(w, r)
	}
	status, body := h.errs(err)
	h.codec.Encode(w, r, status, body)
}

type credentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (h *Handler) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := h.codec.Decode(r, v); err != nil {
		h.fail(w, r, &authent.Error{Code: authent.CodeInvalidRequest, Kind: authent.ErrInvalidInput, Err: err})
		return false
	}
	return true
}

func (h *Handler) signUp(w http.ResponseWriter, r *http.Request) {
	var in credentials
	if !h.decode(w, r, &in) {
		return
	}
	res, err := h.tenant(r).SignUp(r.Context(), authent.SignUp{Email: in.Email, Password: in.Password})
	h.result(w, r, res, err)
}

func (h *Handler) signIn(w http.ResponseWriter, r *http.Request) {
	var in credentials
	if !h.decode(w, r, &in) {
		return
	}
	res, err := h.tenant(r).SignIn(r.Context(), authent.Password{Email: in.Email, Password: in.Password})
	h.result(w, r, res, err)
}

func (h *Handler) stepUp(w http.ResponseWriter, r *http.Request) {
	token, err := h.carrier.Token(r)
	if err != nil {
		h.fail(w, r, &authent.Error{Code: authent.CodeInvalidSession, Kind: authent.ErrUnauthenticated, Err: err})
		return
	}
	if token == "" {
		h.fail(w, r, &authent.Error{Code: authent.CodeUnauthenticated, Kind: authent.ErrUnauthenticated})
		return
	}
	var in struct {
		Email        string `json:"email"`
		Password     string `json:"password"`
		TOTP         string `json:"totp"`
		RecoveryCode string `json:"recovery_code"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	var credential authent.Credential
	switch {
	case in.Password != "" && in.TOTP == "" && in.RecoveryCode == "":
		credential = authent.Password{Email: in.Email, Password: in.Password}
	case in.TOTP != "" && in.Password == "" && in.RecoveryCode == "":
		credential = authent.TOTPCode(in.TOTP)
	case in.RecoveryCode != "" && in.Password == "" && in.TOTP == "":
		credential = authent.RecoveryCode(in.RecoveryCode)
	default:
		h.fail(w, r, &authent.Error{Code: authent.CodeInvalidRequest, Kind: authent.ErrInvalidInput})
		return
	}
	res, err := h.tenant(r).StepUp(r.Context(), token, credential)
	h.result(w, r, res, err)
}

type resultBody struct {
	Next     authent.Step         `json:"next"`
	Session  *issuedBody          `json:"session,omitempty"`
	Pending  string               `json:"pending,omitempty"`
	Factors  []authent.FactorKind `json:"factors,omitempty"`
	ReturnTo string               `json:"return_to,omitempty"`
}

type issuedBody struct {
	Token     string    `json:"token,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// result writes the result of a flow that may sign a user in. A session
// the request carried is ended once a new one is issued, so that a
// browser never holds two.
func (h *Handler) result(w http.ResponseWriter, r *http.Request, res *authent.Result, err error) {
	if err == nil {
		if v := r.URL.Query()["interaction"]; len(v) > 0 {
			if len(v) != 1 {
				err = invalidOAuthRequest()
			} else {
				err = h.tenant(r).AuthorizationReturnTo(r.Context(), v[0], res)
			}
			if err != nil && res.Session != nil {
				_ = h.tenant(r).SignOut(context.WithoutCancel(r.Context()), res.Session.Token)
			}
		}
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeResult(w, r, res, res.Session != nil && h.issue(w, r, res.Session))
}

// issue hands a new session to the client and ends the one the request
// carried. It reports whether the token must be sent in the body.
func (h *Handler) issue(w http.ResponseWriter, r *http.Request, s *authent.IssuedSession) bool {
	if old, err := h.carrier.Token(r); err == nil && old != "" {
		// Best effort: the old session expires on its own.
		_ = h.tenant(r).SignOut(context.WithoutCancel(r.Context()), old)
	}
	return h.carrier.Issue(w, r, s)
}

// writeResult writes res, with the session token if withToken.
func (h *Handler) writeResult(w http.ResponseWriter, r *http.Request, res *authent.Result, withToken bool) {
	body := resultBody{Next: res.Next, Pending: res.Pending, Factors: res.Factors, ReturnTo: res.ReturnTo}
	if res.Session != nil {
		body.Session = &issuedBody{ExpiresAt: res.Session.ExpiresAt}
		if withToken {
			body.Session.Token = res.Session.Token
		}
	}
	h.codec.Encode(w, r, http.StatusOK, body)
}

func (h *Handler) signOut(w http.ResponseWriter, r *http.Request) {
	token, err := h.carrier.Token(r)
	if err == nil && token != "" {
		if err := h.tenant(r).SignOut(r.Context(), token); err != nil {
			h.fail(w, r, err)
			return
		}
	}
	h.carrier.Clear(w, r)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

type sessionBody struct {
	ID        string    `json:"id"`
	Tenant    string    `json:"tenant"`
	Subject   string    `json:"subject"`
	AuthTime  time.Time `json:"auth_time"`
	AMR       []string  `json:"amr"`
	ACR       string    `json:"acr"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (h *Handler) session(w http.ResponseWriter, r *http.Request) {
	s, err := h.authenticate(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if s == nil {
		h.fail(w, r, &authent.Error{Code: authent.CodeUnauthenticated, Kind: authent.ErrUnauthenticated})
		return
	}
	h.codec.Encode(w, r, http.StatusOK, sessionBody{
		ID: s.ID, Tenant: s.Tenant, Subject: s.Subject, AuthTime: s.AuthTime,
		AMR: s.AMR, ACR: s.ACR, CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt,
	})
}

// authenticate returns the session of r, or nil if r carries none.
func (h *Handler) authenticate(r *http.Request) (*authent.Session, error) {
	token, err := h.carrier.Token(r)
	if err != nil {
		return nil, &authent.Error{Code: authent.CodeInvalidSession, Kind: authent.ErrUnauthenticated, Err: err}
	}
	if token == "" {
		return nil, nil
	}
	return h.tenant(r).Session(r.Context(), token)
}

type sessionKey struct{}

// SessionFrom returns the session stored by Require, RequirePermission or Optional.
func SessionFrom(ctx context.Context) (*authent.Session, bool) {
	s, ok := ctx.Value(sessionKey{}).(*authent.Session)
	return s, ok
}

// Require returns middleware that lets a request through only with a valid
// session of the request's tenant, which next reads with SessionFrom and
// TenantFrom. Other requests get the response of the ErrorMapper, 401 by
// default.
func (h *Handler) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, err := h.prepare(r)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		s, err := h.authenticate(r)
		if err == nil && s == nil {
			err = &authent.Error{Code: authent.CodeUnauthenticated, Kind: authent.ErrUnauthenticated}
		}
		if err != nil {
			h.fail(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, s)))
	})
}

// Optional returns middleware that stores the session of a request, if it
// has a valid one, for next to read with SessionFrom. It stores the
// request's tenant for TenantFrom in any case. A request without a
// session, or with one that is no longer valid, goes through without it;
// an invalid session cookie is cleared.
func (h *Handler) Optional(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, err := h.prepare(r)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		s, err := h.authenticate(r)
		switch {
		case errors.Is(err, authent.ErrUnauthenticated):
			h.carrier.Clear(w, r)
		case err != nil:
			h.fail(w, r, err)
			return
		case s != nil:
			r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, s))
		}
		next.ServeHTTP(w, r)
	})
}
