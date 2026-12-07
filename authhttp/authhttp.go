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
// A signed-in user manages their account with these, among others:
//
//	POST /password/change  {"current_password", "new_password", "sign_out_others"} -> 204
//	POST /email/change     {"email", "password"} -> 204
//	GET  /factors                          -> 200 factors
//	GET  /sessions                         -> 200 {"sessions"}
//	GET  /grants                           -> 200 {"grants"}
//	POST /account/delete                   -> 204
//
// Sensitive ones need a session that authenticated recently; others get
// 403 with reauthentication_required, and POST /step-up makes the session
// recent. docs/http.md lists every endpoint.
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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/store"
)

// Options configures a Handler. The zero value is safe.
type Options struct {
	// Limiter replaces the default rate policy for authentication and recovery.
	Limiter Limiter
	// CounterStore supplies the default limiter. Nil uses Auth.CounterStore.
	CounterStore store.CounterStore
	// ChallengeVerifier checks proof from a bot challenge for tenants that
	// set RequireChallenge.
	ChallengeVerifier ChallengeVerifier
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
	// ClientIP returns the address of the client of a request, which
	// sessions record so that users can tell them apart. The default is
	// the host of RemoteAddr. Behind a reverse proxy, return the address
	// that your proxy reports; see Limiter.
	ClientIP func(r *http.Request) string
}

// Handler serves the endpoints of authent and provides middleware for the
// application's own handlers.
type Handler struct {
	a         *authent.Auth
	carrier   Carrier
	codec     Codec
	errs      ErrorMapper
	cross     *http.CrossOriginProtection
	mux       *http.ServeMux
	limiter   Limiter
	challenge ChallengeVerifier
	tenants   TenantResolver

	socialResponse SocialResponse
	clientIP       func(*http.Request) string
}

// Limiter is a caller supplied rate limit policy. It should use a shared,
// atomic counter when the application has more than one server process,
// such as a store.CounterStore. Returning false rejects the request with
// a 429 response. An error is a server failure and is never treated as a
// rejected credential.
//
// The Handler calls Allow for every request it routes, except CORS
// preflight requests, before it resolves the tenant, so that requests
// for unknown tenants are limited too. That Attempt has an empty Tenant
// and Account; count it by client address. Endpoints that check a
// credential call Allow again once they have decoded the body, with the
// Tenant and the Account that the credential is for, so that the Limiter
// can count guesses per account across client addresses. If the Limiter
// also implements Reporter, it learns how each such attempt ended.
//
// Behind a reverse proxy, the RemoteAddr of every request is the
// proxy's address. Take the client address from the header that your
// own proxy sets: for X-Forwarded-For, the entry that your outermost
// proxy appended, which is the rightmost entry once those of your inner
// proxies are removed. Never use the leftmost entry, which the client
// chooses.
type Limiter interface {
	Allow(ctx context.Context, a Attempt) (bool, error)
}

// Reporter is implemented by a Limiter that wants to learn the outcome
// of the attempts it allowed with an Account, for example to count only
// failures, or to reset a counter after a success. Report is called once
// the flow ends, with its error: nil if it succeeded or needs another
// step, such as a second factor. A rejection wraps one of the error kinds
// of authent, such as authent.ErrUnauthenticated; a store failure wraps
// none.
type Reporter interface {
	Report(ctx context.Context, a Attempt, err error)
}

// Attempt is a request that a Limiter decides on.
type Attempt struct {
	// Request is the request.
	Request *http.Request
	// Endpoint is the pattern of the route, relative to where the
	// Handler is mounted, such as "POST /sign-in" or
	// "GET /social/{provider}/start".
	Endpoint string
	// Tenant is the ID of the request's tenant. It is empty in the call
	// before the tenant is resolved.
	Tenant string
	// Account names what the credential of the request is for. It is
	// empty in the call before the body is decoded. It is "email:"
	// followed by the normalized address for sign-up, sign-in, and
	// requests for reset and verification mails. For the other
	// credential endpoints it is "session:", "pending:" or "token:"
	// followed by the hex SHA-256 digest of the session token (/step-up,
	// /passkey/step-up, /password/change, /email/change), the pending ID
	// (/continue, /totp/confirm) or the mailed token
	// (/password-reset/complete, /email-verification/complete,
	// /email/change/confirm, /invitations/accept). Secrets never appear in it.
	Account string
}

// New returns a Handler for a.
func New(a *authent.Auth, o Options) *Handler {
	h := &Handler{a: a, carrier: o.Carrier, codec: o.Codec, errs: o.ErrorMapper, cross: o.CrossOrigin, limiter: o.Limiter, challenge: o.ChallengeVerifier, tenants: o.TenantResolver, socialResponse: o.SocialResponse, clientIP: o.ClientIP}
	if h.limiter == nil {
		counters := o.CounterStore
		if counters == nil {
			counters = a.CounterStore()
		}
		h.limiter = defaultLimiter{counters: counters, clientIP: func(a Attempt) string { return h.requestIP(a.Request) }}
	}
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
	h.mux.HandleFunc("POST /password/assess", h.assessPassword)
	h.mux.HandleFunc("POST /sign-in", h.signIn)
	h.mux.HandleFunc("POST /email/start", h.startEmail)
	h.mux.HandleFunc("POST /email/sign-in", func(w http.ResponseWriter, r *http.Request) { h.completeEmail(w, r, false) })
	h.mux.HandleFunc("POST /email/sign-up", func(w http.ResponseWriter, r *http.Request) { h.completeEmail(w, r, true) })
	h.mux.HandleFunc("POST /passkey/sign-up/begin", h.passkeySignUpBegin)
	h.mux.HandleFunc("POST /passkey/sign-up/finish", h.passkeySignUpFinish)
	h.mux.HandleFunc("POST /account-unlock/request", h.requestAccountUnlock)
	h.mux.HandleFunc("POST /account-unlock/complete", h.unlockAccount)
	h.mux.HandleFunc("POST /step-up", h.stepUp)
	h.mux.HandleFunc("POST /continue", h.continueSignIn)
	h.mux.HandleFunc("POST /totp/begin", h.beginTOTP)
	h.mux.HandleFunc("POST /mfa/enrollment/begin", h.beginMFAEnrollment)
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
	h.mux.HandleFunc("POST /password/change", h.changePassword)
	h.mux.HandleFunc("POST /password/add", h.addPassword)
	h.mux.HandleFunc("POST /email/change", h.requestEmailChange)
	h.mux.HandleFunc("POST /email/change/confirm", h.confirmEmailChange)
	h.mux.HandleFunc("GET /factors", h.factors)
	h.mux.HandleFunc("POST /passkey/rename", h.renamePasskey)
	h.mux.HandleFunc("POST /passkey/remove", h.removePasskey)
	h.mux.HandleFunc("POST /totp/remove", h.removeTOTP)
	h.mux.HandleFunc("POST /recovery-codes/regenerate", h.regenerateRecoveryCodes)
	h.mux.HandleFunc("POST /account/delete", h.deleteAccount)
	h.mux.HandleFunc("GET /sessions", h.listSessions)
	h.mux.HandleFunc("POST /sessions/revoke", h.revokeSession)
	h.mux.HandleFunc("POST /sessions/revoke-others", h.revokeOtherSessions)
	h.mux.HandleFunc("GET /grants", h.listGrants)
	h.mux.HandleFunc("POST /grants/revoke", h.revokeGrant)
	h.mux.HandleFunc("POST /invitations/accept", h.acceptInvitation)
	h.mux.HandleFunc("GET /sso/start", h.ssoStartGET)
	h.mux.HandleFunc("POST /sso/start", h.ssoStartPOST)
	h.mux.HandleFunc("GET /sso/callback", h.ssoCallbackGET)
	h.mux.HandleFunc("POST /sso/callback", h.ssoCallbackPOST)
	h.mux.HandleFunc("POST /sso/saml/acs", h.ssoSAMLACS)
	h.mux.HandleFunc("GET /sso/saml/metadata", h.ssoSAMLMetadata)
	h.mux.HandleFunc("GET /saml/idp/metadata", h.samlIdPMetadata)
	h.mux.HandleFunc("GET /saml/idp/sso", h.samlIdPConfirm)
	h.mux.HandleFunc("POST /saml/idp/sso", h.samlIdPComplete)
	h.registerOpenID()
	return h
}

// corsPaths are the OAuth endpoints that browser-based clients, such as
// single-page applications and MCP clients, call from their own origin.
// The cookie of the session plays no part in them: they authenticate
// the client or a bearer token, so they need no cross-origin protection.
var corsPaths = map[string]bool{
	"/token":                            true,
	"/device_authorization":             true,
	"/register":                         true,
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

// oauthCORS sets the OAuth CORS headers and reports whether it answered
// the request as a preflight.
func oauthCORS(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate")
	if r.Method != http.MethodOptions {
		return false
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, DPoP")
	w.Header().Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
	return true
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isCORSPath(r.URL.Path) && oauthCORS(w, r) {
		return
	}
	handler, endpoint := h.mux.Handler(r)
	if endpoint == "" {
		// An unknown path or method needs no tenant.
		handler.ServeHTTP(w, r)
		return
	}
	fail := h.fail
	if isOAuthPath(r.URL.Path) {
		fail = func(w http.ResponseWriter, _ *http.Request, err error) { oauthFail(w, err) }
	}
	if !isCORSPath(r.URL.Path) && !crossSitePOST[endpoint] {
		if err := h.checkOrigin(r); err != nil {
			fail(w, r, err)
			return
		}
	}
	attempt := Attempt{Request: r, Endpoint: endpoint}
	_, builtin := h.limiter.(defaultLimiter)
	if !builtin {
		if err := h.allow(r.Context(), attempt); err != nil {
			fail(w, r, err)
			return
		}
	}
	r, err := h.resolveTenant(r)
	if builtin {
		attempt.Request = r
		if err == nil {
			attempt.Tenant = h.tenant(r).ID()
		}
		if limitErr := h.allow(r.Context(), attempt); limitErr != nil {
			fail(w, r, limitErr)
			return
		}
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	h.mux.ServeHTTP(w, h.withClient(r))
}

// crossSitePOST are the endpoints that browsers reach with forms that
// other sites post. They check the origin themselves if they need to.
var crossSitePOST = map[string]bool{
	"POST /authorize":    true,
	"POST /end-session":  true,
	"POST /sso/saml/acs": true,
}

// allow asks the Limiter about a and returns the rejection if it
// refuses.
func (h *Handler) allow(ctx context.Context, a Attempt) error {
	if h.limiter == nil {
		return nil
	}
	allowed, err := h.limiter.Allow(ctx, a)
	if err != nil {
		return err
	}
	if !allowed {
		return &authent.Error{Code: authent.CodeRateLimited, Kind: authent.ErrRateLimited}
	}
	return nil
}

// limitAccount asks the Limiter whether r may attempt a credential for
// account. If not, it answers r and returns false. Otherwise it returns
// the function to call with the outcome of the attempt.
func (h *Handler) limitAccount(w http.ResponseWriter, r *http.Request, account string) (func(error), bool) {
	if h.limiter == nil || account == "" {
		return func(error) {}, true
	}
	a := Attempt{Request: r, Endpoint: r.Pattern, Tenant: h.tenant(r).ID(), Account: account}
	if err := h.allow(r.Context(), a); err != nil {
		h.fail(w, r, err)
		return nil, false
	}
	reporter, ok := h.limiter.(Reporter)
	if !ok {
		return func(error) {}, true
	}
	return func(err error) { reporter.Report(context.WithoutCancel(r.Context()), a, err) }, true
}

// emailAccount is the Account of an email address, or "" if the address
// is not valid; the flow then rejects it without checking a credential.
func emailAccount(email string) string {
	normal, err := authent.NormalizeEmail(email)
	if err != nil {
		return ""
	}
	return "email:" + normal
}

// secretAccount is the Account of a secret of the given kind, or "" if
// there is none.
func secretAccount(kind, secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return kind + ":" + hex.EncodeToString(sum[:])
}

// prepare checks the origin of r and returns r with its tenant, for
// TenantFrom.
func (h *Handler) prepare(r *http.Request) (*http.Request, error) {
	if err := h.checkOrigin(r); err != nil {
		return r, err
	}
	r, err := h.resolveTenant(r)
	if err != nil {
		return r, err
	}
	return h.withClient(r), nil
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
	Email     string `json:"email"`
	Password  string `json:"password"`
	Challenge string `json:"challenge"`
}

func (h *Handler) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := h.codec.Decode(r, v); err != nil {
		h.fail(w, r, decodeError(err))
		return false
	}
	return true
}

// decodeError is the rejection of a body that cannot be decoded.
func decodeError(err error) error {
	code := authent.CodeInvalidRequest
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		code = CodeRequestTooLarge
	}
	return &authent.Error{Code: code, Kind: authent.ErrInvalidInput, Err: err}
}

func (h *Handler) signUp(w http.ResponseWriter, r *http.Request) {
	var in credentials
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, emailAccount(in.Email))
	if !ok {
		return
	}
	if err := h.verifyChallenge(r, "sign_up", in.Challenge); err != nil {
		done(err)
		h.fail(w, r, err)
		return
	}
	res, err := h.tenant(r).SignUp(r.Context(), authent.SignUp{Email: in.Email, Password: in.Password})
	done(err)
	h.result(w, r, res, err)
}

func (h *Handler) assessPassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	assessment, err := h.tenant(r).AssessPasswordForEmail(r.Context(), in.Email, in.Password)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.codec.Encode(w, r, http.StatusOK, assessment)
}

func (h *Handler) signIn(w http.ResponseWriter, r *http.Request) {
	var in struct {
		credentials
		Organization    string `json:"organization"`
		InvitationToken string `json:"invitation_token"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, emailAccount(in.Email))
	if !ok {
		return
	}
	if err := h.verifyChallenge(r, "sign_in", in.Challenge); err != nil {
		done(err)
		h.fail(w, r, err)
		return
	}
	opts := h.browserSignInOptions(r)
	opts.Organization, opts.InvitationToken = in.Organization, in.InvitationToken
	res, err := h.tenant(r).SignInPassword(r.Context(), authent.Password{Email: in.Email, Password: in.Password}, opts)
	done(err)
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
	done, ok := h.limitAccount(w, r, secretAccount("session", token))
	if !ok {
		return
	}
	res, err := h.tenant(r).StepUp(r.Context(), token, credential)
	done(err)
	h.result(w, r, res, err)
}

type resultBody struct {
	Organization string                   `json:"organization,omitempty"`
	Next         authent.Step             `json:"next"`
	Session      *issuedBody              `json:"session,omitempty"`
	Pending      string                   `json:"pending,omitempty"`
	Factors      []authent.FactorKind     `json:"factors,omitempty"`
	ReturnTo     string                   `json:"return_to,omitempty"`
	Challenge    *authent.SignInChallenge `json:"challenge,omitempty"`
}

type issuedBody struct {
	Token     string    `json:"token,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// result writes the result of a flow that may sign a user in. A session
// the request carried is ended once a new one is issued, so that a
// browser never holds two.
func (h *Handler) result(w http.ResponseWriter, r *http.Request, res *authent.Result, err error) {
	h.resultWithBrowserProofs(w, r, res, err, browserProofs{})
}

type browserProofs struct {
	remember  bool
	recognize bool
}

func (h *Handler) resultWithBrowserProofs(w http.ResponseWriter, r *http.Request, res *authent.Result, err error, proofs browserProofs) {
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
	if proofs.remember {
		h.rememberDevice(w, r, res.Session)
	}
	if proofs.recognize {
		h.recognizeBrowser(w, r, res.Session)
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
	body := resultBody{Next: res.Next, Organization: res.Organization, Pending: res.Pending, Factors: res.Factors, ReturnTo: res.ReturnTo, Challenge: res.Challenge}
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
	Organization string    `json:"organization,omitempty"`
	ID           string    `json:"id"`
	Tenant       string    `json:"tenant"`
	Subject      string    `json:"subject"`
	AuthTime     time.Time `json:"auth_time"`
	AMR          []string  `json:"amr"`
	ACR          string    `json:"acr"`
	SSO          []string  `json:"sso,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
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
		ID: s.ID, Tenant: s.Tenant, Subject: s.Subject, Organization: s.Organization, AuthTime: s.AuthTime,
		AMR: s.AMR, ACR: s.ACR, SSO: s.SSO, CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt,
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
