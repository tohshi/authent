package authhttp

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tohshi/authent"
)

const clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

func (h *Handler) registerOpenID() {
	h.mux.HandleFunc("GET /authorize", h.authorize)
	h.mux.HandleFunc("POST /authorize", h.authorize)
	h.mux.HandleFunc("GET /authorize/consent", h.authorizationConsent)
	h.mux.HandleFunc("POST /authorize/consent", h.completeConsent)
	h.mux.HandleFunc("POST /token", h.oauthToken)
	h.mux.HandleFunc("POST /device_authorization", h.deviceAuthorization)
	h.mux.HandleFunc("POST /device/verify", h.verifyUserCode)
	h.mux.HandleFunc("POST /register", h.registerClient)
	h.mux.HandleFunc("GET /userinfo", h.userInfo)
	h.mux.HandleFunc("POST /userinfo", h.userInfo)
	h.mux.HandleFunc("POST /revoke", h.revoke)
	h.mux.HandleFunc("POST /introspect", h.introspect)
	h.mux.HandleFunc("GET /end-session", h.endSession)
	h.mux.HandleFunc("POST /end-session", h.endSession)
	h.mux.HandleFunc("GET /jwks", h.jwks)
	h.mux.HandleFunc("GET /.well-known/openid-configuration", h.openIDConfiguration)
	h.mux.HandleFunc("GET /.well-known/oauth-authorization-server", h.authorizationServerMetadata)
}

// isOAuthPath reports whether p is an OAuth endpoint, whose errors have
// the OAuth shape {"error": ...}.
func isOAuthPath(p string) bool {
	switch p {
	case "/authorize", "/authorize/consent", "/end-session", "/device/verify":
		return true
	}
	return isCORSPath(p)
}

func oauthJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, status, body)
}

// publicMaxAge is how long relying parties may cache the keys and
// discovery documents of the OP. Stage a new signing key at least this
// long before activating it.
const publicMaxAge = 5 * time.Minute

// oauthPublicJSON writes a public document that clients may cache.
func oauthPublicJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(int(publicMaxAge.Seconds())))
	writeJSON(w, http.StatusOK, body)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func oauthFail(w http.ResponseWriter, err error) {
	code := authent.CodeOf(err)
	status := http.StatusBadRequest
	switch {
	case code == CodeRequestTooLarge:
		status = http.StatusRequestEntityTooLarge
		code = authent.CodeInvalidRequest
	case errors.Is(err, authent.ErrRateLimited):
		// RFC 6749 has no error for this. temporarily_unavailable is
		// the closest code it defines, and 429 tells clients to back
		// off.
		status = http.StatusTooManyRequests
		code = "temporarily_unavailable"
	case errors.Is(err, authent.ErrConflict):
		// A concurrent change, such as of the client registration. The
		// request can be retried.
		code = authent.CodeInvalidRequest
	case code == authent.CodeInvalidClient:
		status = http.StatusUnauthorized
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
	case errors.Is(err, authent.ErrNotFound):
		status = http.StatusNotFound
		code = authent.CodeInvalidRequest
	case errors.Is(err, authent.ErrUnauthenticated):
		status = http.StatusUnauthorized
		code = authent.CodeInvalidRequest
	case errors.Is(err, authent.ErrForbidden):
		status = http.StatusForbidden
		code = "access_denied"
	case !errors.Is(err, authent.ErrInvalidInput):
		status = http.StatusInternalServerError
		code = "server_error"
	}
	oauthJSON(w, status, map[string]authent.Code{"error": code})
}

func invalidOAuthRequest() error {
	return &authent.Error{Code: authent.CodeInvalidRequest, Kind: authent.ErrInvalidInput}
}

func oauthRedirect(w http.ResponseWriter, r *http.Request, redirect *authent.OAuthRedirect, err error) {
	if err != nil {
		oauthFail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, redirect.URL, http.StatusSeeOther) //nolint:gosec // G710: authent validates redirect destinations
}

func oauthQuery(r *http.Request) (url.Values, error) {
	if len(r.URL.RawQuery) > 24<<10 {
		return nil, invalidOAuthRequest()
	}
	v, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, invalidOAuthRequest()
	}
	return v, nil
}

// authorize serves authorization requests, by GET or by a form POST
// (OIDC Core 3.1.2.1). A form that another site posts does not carry
// the SameSite=Lax session cookie, so the request continues as one
// without a session: the browser goes to the LoginURL, and the
// interaction resumes after sign-in.
func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	var v url.Values
	var err error
	if r.Method == http.MethodPost {
		v, err = oauthFormValues(w, r)
	} else {
		v, err = oauthQuery(r)
	}
	if err != nil {
		oauthFail(w, err)
		return
	}
	token, err := h.carrier.Token(r)
	if err != nil {
		oauthFail(w, invalidOAuthRequest())
		return
	}
	t := h.tenant(r)
	var redirect *authent.OAuthRedirect
	if v.Has("interaction") {
		if len(v) != 1 || len(v["interaction"]) != 1 {
			oauthFail(w, invalidOAuthRequest())
			return
		}
		redirect, err = t.ResumeAuthorization(r.Context(), v.Get("interaction"), token)
	} else {
		redirect, err = t.Authorize(r.Context(), token, v)
	}
	oauthRedirect(w, r, redirect, err)
}

func (h *Handler) authorizationConsent(w http.ResponseWriter, r *http.Request) {
	v, err := oauthQuery(r)
	if err != nil || len(v["interaction"]) != 1 {
		oauthFail(w, invalidOAuthRequest())
		return
	}
	token, err := h.carrier.Token(r)
	if err != nil {
		oauthFail(w, invalidOAuthRequest())
		return
	}
	out, err := h.tenant(r).AuthorizationConsent(r.Context(), v.Get("interaction"), token)
	if err != nil {
		oauthFail(w, err)
		return
	}
	oauthJSON(w, http.StatusOK, out)
}

func (h *Handler) completeConsent(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Interaction string `json:"interaction"`
		Approve     *bool  `json:"approve"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	token, err := h.carrier.Token(r)
	if err != nil || in.Approve == nil {
		oauthFail(w, invalidOAuthRequest())
		return
	}
	out, err := h.tenant(r).CompleteConsent(r.Context(), in.Interaction, token, *in.Approve)
	if err != nil {
		oauthFail(w, err)
		return
	}
	// The consent page posts JSON with fetch, which would follow a
	// redirect itself instead of moving the browser to the client.
	w.Header().Set("Referrer-Policy", "no-referrer")
	oauthJSON(w, http.StatusOK, map[string]string{"url": out.URL})
}

// oauthMaxBodyBytes limits the form bodies of OAuth requests.
const oauthMaxBodyBytes = 32 << 10

// oauthFormValues returns the parameters of a form-encoded request
// without a query.
func oauthFormValues(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		return nil, invalidOAuthRequest()
	}
	r.Body = http.MaxBytesReader(w, r.Body, oauthMaxBodyBytes)
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return nil, decodeError(err)
		}
		return nil, invalidOAuthRequest()
	}
	return r.PostForm, nil
}

// oauthForm is oauthFormValues for requests in which only the
// repeatable parameters may appear more than once.
func oauthForm(w http.ResponseWriter, r *http.Request, repeatable ...string) (url.Values, error) {
	form, err := oauthFormValues(w, r)
	if err != nil {
		return nil, err
	}
	for name, values := range form {
		if len(values) > 1 && !slices.Contains(repeatable, name) {
			return nil, invalidOAuthRequest()
		}
	}
	return r.PostForm, nil
}

func oauthClientAuth(r *http.Request, form url.Values) (authent.OAuthClientAuth, error) {
	const invalid = authent.CodeInvalidClient
	bad := &authent.Error{Code: invalid, Kind: authent.ErrUnauthenticated}
	headers := r.Header.Values("Authorization")
	if len(headers) != 0 {
		id, secret, ok := r.BasicAuth()
		if len(headers) != 1 || !ok || form.Has("client_secret") || form.Has("client_assertion") || form.Has("client_assertion_type") {
			return authent.OAuthClientAuth{}, bad
		}
		id, idErr := url.QueryUnescape(id)
		secret, secretErr := url.QueryUnescape(secret)
		if idErr != nil || secretErr != nil || form.Has("client_id") && form.Get("client_id") != id {
			return authent.OAuthClientAuth{}, bad
		}
		return authent.OAuthClientAuth{ID: id, Secret: secret}, nil
	}
	if form.Has("client_assertion") != form.Has("client_assertion_type") ||
		form.Has("client_assertion_type") && form.Get("client_assertion_type") != clientAssertionType {
		return authent.OAuthClientAuth{}, bad
	}
	if form.Has("client_secret") {
		// client_secret_post (RFC 6749 section 2.3.1). A client uses one
		// method only.
		if form.Has("client_assertion") || form.Get("client_id") == "" || form.Get("client_secret") == "" {
			return authent.OAuthClientAuth{}, bad
		}
		return authent.OAuthClientAuth{ID: form.Get("client_id"), Secret: form.Get("client_secret")}, nil
	}
	return authent.OAuthClientAuth{ID: form.Get("client_id"), Assertion: form.Get("client_assertion")}, nil
}

func oauthAuthenticatedForm(w http.ResponseWriter, r *http.Request) (url.Values, authent.OAuthClientAuth, error) {
	v, err := oauthForm(w, r)
	if err != nil {
		return nil, authent.OAuthClientAuth{}, err
	}
	client, err := oauthClientAuth(r, v)
	return v, client, err
}

func (h *Handler) oauthToken(w http.ResponseWriter, r *http.Request) {
	v, client, err := oauthAuthenticatedForm(w, r)
	if err != nil {
		oauthFail(w, err)
		return
	}
	out, err := h.tenant(r).Token(r.Context(), authent.OAuthTokenRequest{
		Client: client, GrantType: v.Get("grant_type"), Code: v.Get("code"),
		RedirectURI: v.Get("redirect_uri"), CodeVerifier: v.Get("code_verifier"),
		RefreshToken: v.Get("refresh_token"), Scope: v.Get("scope"), Resource: v.Get("resource"),
		Audience: v.Get("audience"), SubjectToken: v.Get("subject_token"), SubjectTokenType: v.Get("subject_token_type"),
		DPoP:       r.Header.Values("DPoP"),
		ActorToken: v.Get("actor_token"), ActorTokenType: v.Get("actor_token_type"),
		RequestedTokenType: v.Get("requested_token_type"), DeviceCode: v.Get("device_code"),
	})
	if err != nil {
		oauthFail(w, err)
		return
	}
	oauthJSON(w, http.StatusOK, out)
}

func (h *Handler) deviceAuthorization(w http.ResponseWriter, r *http.Request) {
	v, client, err := oauthAuthenticatedForm(w, r)
	if err != nil {
		oauthFail(w, err)
		return
	}
	out, err := h.tenant(r).AuthorizeDevice(r.Context(), client, v.Get("scope"), v.Get("resource"))
	if err != nil {
		oauthFail(w, err)
		return
	}
	oauthJSON(w, http.StatusOK, out)
}

// verifyUserCode takes the user code that the device page posts, and
// answers {"url": ...} as completeConsent does: the login or consent
// page, or the device page with the result.
func (h *Handler) verifyUserCode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UserCode string `json:"user_code"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	token, err := h.carrier.Token(r)
	if err != nil {
		oauthFail(w, invalidOAuthRequest())
		return
	}
	out, err := h.tenant(r).VerifyUserCode(r.Context(), token, in.UserCode)
	if err != nil {
		oauthFail(w, err)
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	oauthJSON(w, http.StatusOK, map[string]string{"url": out.URL})
}

// registerClient serves Dynamic Client Registration (RFC 7591), with
// an initial access token as a Bearer token if the tenant needs one.
func (h *Handler) registerClient(w http.ResponseWriter, r *http.Request) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" || r.URL.RawQuery != "" {
		oauthFail(w, invalidOAuthRequest())
		return
	}
	var in authent.ClientMetadata
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		oauthFail(w, decodeError(err))
		return
	}
	if err := json.Unmarshal(body, &in); err != nil {
		oauthJSON(w, http.StatusBadRequest, map[string]authent.Code{"error": authent.CodeInvalidClientMetadata})
		return
	}
	token := ""
	if r.Header.Get("Authorization") != "" {
		if token, err = (Header{}).Token(r); err != nil || token == "" {
			invalidToken(w)
			return
		}
	}
	out, err := h.tenant(r).RegisterClient(r.Context(), token, in)
	if authent.CodeOf(err) == authent.CodeInvalidToken {
		invalidToken(w)
		return
	}
	if err != nil {
		oauthFail(w, err)
		return
	}
	oauthJSON(w, http.StatusCreated, out)
}

func invalidToken(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	oauthJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
}

func (h *Handler) userInfo(w http.ResponseWriter, r *http.Request) {
	values := r.Header.Values("Authorization")
	if len(values) == 1 {
		scheme, raw, _ := strings.Cut(values[0], " ")
		raw = strings.TrimLeft(raw, " ")
		if raw != "" {
			out, err := h.tenant(r).UserInfo(r.Context(), authent.UserInfoRequest{
				AccessToken: raw, Scheme: scheme, Method: r.Method, DPoP: r.Header.Values("DPoP"),
			})
			if err == nil {
				oauthJSON(w, http.StatusOK, out)
				return
			}
			if code := authent.CodeOf(err); code != authent.CodeInvalidGrant && code != authent.CodeInvalidDPoPProof {
				oauthFail(w, err)
				return
			}
			if strings.EqualFold(scheme, "DPoP") {
				w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token", algs="ES256 RS256 PS256 EdDSA"`)
				oauthJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
				return
			}
		}
	}
	invalidToken(w)
}

func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) {
	v, client, err := oauthAuthenticatedForm(w, r)
	if err == nil && v.Get("token") == "" {
		err = invalidOAuthRequest()
	}
	if err == nil {
		err = h.tenant(r).Revoke(r.Context(), client, v.Get("token"))
	}
	if err != nil {
		oauthFail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) introspect(w http.ResponseWriter, r *http.Request) {
	v, client, err := oauthAuthenticatedForm(w, r)
	if err == nil && v.Get("token") == "" {
		err = invalidOAuthRequest()
	}
	if err != nil {
		oauthFail(w, err)
		return
	}
	out, err := h.tenant(r).Introspect(r.Context(), client, v.Get("token"))
	if err != nil {
		oauthFail(w, err)
		return
	}
	oauthJSON(w, http.StatusOK, out)
}

func (h *Handler) endSession(w http.ResponseWriter, r *http.Request) {
	var v url.Values
	var err error
	if r.Method == http.MethodPost {
		v, err = oauthForm(w, r)
	} else {
		v, err = oauthQuery(r)
	}
	for _, values := range v {
		if len(values) != 1 {
			err = invalidOAuthRequest()
		}
	}
	if err != nil {
		oauthFail(w, err)
		return
	}
	// A request from another site, such as the form of a relying party,
	// must identify the user with an ID token, as a GET must. The
	// browser does not send the SameSite=Lax session cookie with such a
	// POST, but it does with a top-level GET, so send it there.
	crossSite := r.Method == http.MethodPost && h.checkOrigin(r) != nil
	if (r.Method != http.MethodPost || crossSite) && strings.TrimSpace(v.Get("id_token_hint")) == "" {
		oauthFail(w, invalidOAuthRequest())
		return
	}
	if crossSite {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// Relative, so that it keeps the prefix the Handler is mounted
		// under.
		w.Header().Set("Location", "end-session?"+v.Encode())
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	token, err := h.carrier.Token(r)
	if err != nil {
		oauthFail(w, invalidOAuthRequest())
		return
	}
	out, err := h.tenant(r).EndSession(r.Context(), token, authent.OAuthLogout{
		IDTokenHint: v.Get("id_token_hint"), ClientID: v.Get("client_id"),
		PostLogoutRedirectURI: v.Get("post_logout_redirect_uri"), State: v.Get("state"),
	})
	if err != nil {
		oauthFail(w, err)
		return
	}
	h.carrier.Clear(w, r)
	switch {
	case out != nil:
		oauthRedirect(w, r, out, nil)
	case r.Method == http.MethodGet:
		// A browser that navigated here would otherwise stay on the
		// page of the relying party.
		signedOut(w)
	default:
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

const signedOutPage = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Signed out</title>
<p>You are signed out.</p>
</html>
`

// signedOut answers a logout without a post-logout redirect.
func signedOut(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, signedOutPage)
}

func (h *Handler) jwks(w http.ResponseWriter, r *http.Request) {
	out, err := h.tenant(r).JWKS(r.Context())
	if err != nil {
		oauthFail(w, err)
		return
	}
	oauthPublicJSON(w, out)
}

func (h *Handler) openIDConfiguration(w http.ResponseWriter, r *http.Request) {
	out, err := h.tenant(r).OpenIDConfiguration()
	if err != nil {
		oauthFail(w, err)
		return
	}
	oauthPublicJSON(w, out)
}

// AuthorizationServerMetadata returns a handler to mount at the absolute
// path of Tenant.AuthorizationServerMetadataURL for path-based issuers.
// The normal authhttp mount serves metadata for a root issuer.
func (h *Handler) AuthorizationServerMetadata() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if oauthCORS(w, r) {
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := h.allow(r.Context(), Attempt{Request: r, Endpoint: "GET /.well-known/oauth-authorization-server"}); err != nil {
			oauthFail(w, err)
			return
		}
		r, err := h.prepare(r)
		if err != nil {
			oauthFail(w, err)
			return
		}
		h.authorizationServerMetadata(w, r)
	})
}

func (h *Handler) authorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	t := h.tenant(r)
	u, _ := url.Parse(t.AuthorizationServerMetadataURL())
	if r.URL.EscapedPath() != u.EscapedPath() {
		http.NotFound(w, r)
		return
	}
	out, err := t.AuthorizationServerMetadata()
	if err != nil {
		oauthFail(w, err)
		return
	}
	oauthPublicJSON(w, out)
}
