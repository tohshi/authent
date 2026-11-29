package authhttp

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/tohshi/authent"
)

const clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

func (h *Handler) registerOpenID() {
	h.mux.HandleFunc("GET /authorize", h.authorize)
	h.mux.HandleFunc("GET /authorize/consent", h.authorizationConsent)
	h.mux.HandleFunc("POST /authorize/consent", h.completeConsent)
	h.mux.HandleFunc("POST /token", h.oauthToken)
	h.mux.HandleFunc("GET /userinfo", h.userInfo)
	h.mux.HandleFunc("POST /userinfo", h.userInfo)
	h.mux.HandleFunc("POST /revoke", h.revoke)
	h.mux.HandleFunc("POST /introspect", h.introspect)
	h.mux.HandleFunc("GET /end-session", h.endSession)
	h.mux.HandleFunc("POST /end-session", h.endSession)
	h.mux.HandleFunc("GET /jwks", h.jwks)
	h.mux.HandleFunc("GET /.well-known/openid-configuration", h.openIDConfiguration)
	h.mux.HandleFunc("GET /.well-known/oauth-authorization-server", h.authorizationServerMetadata)
	h.mux.HandleFunc("OPTIONS /token", h.oauthTokenOptions)
}

func oauthJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func oauthFail(w http.ResponseWriter, err error) {
	code := authent.CodeOf(err)
	status := http.StatusBadRequest
	switch {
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

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	v, err := oauthQuery(r)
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
	oauthRedirect(w, r, out, err)
}

func oauthForm(w http.ResponseWriter, r *http.Request, repeatable ...string) (url.Values, error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		return nil, invalidOAuthRequest()
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		return nil, invalidOAuthRequest()
	}
	for name, values := range r.PostForm {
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
	if form.Has("client_secret") || form.Has("client_assertion") != form.Has("client_assertion_type") ||
		form.Has("client_assertion_type") && form.Get("client_assertion_type") != clientAssertionType {
		return authent.OAuthClientAuth{}, bad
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

func (h *Handler) oauthTokenOptions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) oauthToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	v, client, err := oauthAuthenticatedForm(w, r)
	if err != nil {
		oauthFail(w, err)
		return
	}
	out, err := h.tenant(r).Token(r.Context(), authent.OAuthTokenRequest{
		Client: client, GrantType: v.Get("grant_type"), Code: v.Get("code"),
		RedirectURI: v.Get("redirect_uri"), CodeVerifier: v.Get("code_verifier"),
		RefreshToken: v.Get("refresh_token"), Scope: v.Get("scope"), Resource: v.Get("resource"),
	})
	if err != nil {
		oauthFail(w, err)
		return
	}
	oauthJSON(w, http.StatusOK, out)
}

func (h *Handler) userInfo(w http.ResponseWriter, r *http.Request) {
	raw, err := (Header{}).Token(r)
	if err == nil && raw != "" {
		var out map[string]any
		out, err = h.tenant(r).UserInfo(r.Context(), raw)
		if err == nil {
			oauthJSON(w, http.StatusOK, out)
			return
		}
		if authent.CodeOf(err) != authent.CodeInvalidGrant {
			oauthFail(w, err)
			return
		}
	}
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	oauthJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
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
	token, err := h.carrier.Token(r)
	if err != nil || r.Method != http.MethodPost && strings.TrimSpace(v.Get("id_token_hint")) == "" {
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
	if out != nil {
		oauthRedirect(w, r, out, nil)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) jwks(w http.ResponseWriter, r *http.Request) {
	out, err := h.tenant(r).JWKS(r.Context())
	if err != nil {
		oauthFail(w, err)
		return
	}
	oauthJSON(w, http.StatusOK, out)
}

func (h *Handler) openIDConfiguration(w http.ResponseWriter, r *http.Request) {
	out, err := h.tenant(r).OpenIDConfiguration()
	if err != nil {
		oauthFail(w, err)
		return
	}
	oauthJSON(w, http.StatusOK, out)
}

// AuthorizationServerMetadata returns a handler to mount at the absolute
// path of Tenant.AuthorizationServerMetadataURL for path-based issuers.
// The normal authhttp mount serves metadata for a root issuer.
func (h *Handler) AuthorizationServerMetadata() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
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
	w.Header().Set("Access-Control-Allow-Origin", "*")
	oauthJSON(w, http.StatusOK, out)
}
