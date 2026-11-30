package resource

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

type tokenKey struct{}

// TokenFrom returns the verified access token installed by RequireAccessToken.
func TokenFrom(ctx context.Context) (*AccessToken, bool) {
	token, ok := ctx.Value(tokenKey{}).(*AccessToken)
	return token, ok
}

// RequireAccessToken checks the request before calling next. required is
// the complete set of scopes needed by the route. Mount it where r.URL
// still contains the externally visible path when DPoP is enabled.
func (v *Verifier) RequireAccessToken(next http.Handler, required ...string) http.Handler {
	scopes := append([]string(nil), required...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		if path == "" {
			path = "/"
		}
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 {
			var err error
			if len(auth) > 1 {
				err = ErrInvalidToken
			}
			v.challenge(w, err, scopes)
			return
		}
		token, err := v.Verify(r.Context(), Request{
			Authorization: auth[0], Method: r.Method, URL: v.origin + path, DPoP: r.Header.Values("DPoP"),
		}, scopes...)
		if err != nil {
			v.challenge(w, err, scopes)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenKey{}, token)))
	})
}

func (v *Verifier) challenge(w http.ResponseWriter, err error, required []string) {
	status, code := http.StatusUnauthorized, ""
	switch {
	case err == nil:
	case errors.Is(err, ErrInvalidToken):
		code = "invalid_token"
	case errors.Is(err, ErrInsufficientScope):
		status, code = http.StatusForbidden, "insufficient_scope"
	default:
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	params := []string{`resource_metadata="` + v.metadataURL + `"`}
	if code != "" {
		params = append(params, `error="`+code+`"`)
	}
	scopes := make([]string, 0, len(required))
	for _, s := range required {
		if validScope(s) {
			scopes = append(scopes, s)
		}
	}
	if len(scopes) != 0 {
		params = append(params, `scope="`+strings.Join(scopes, " ")+`"`)
	}
	w.Header().Add("WWW-Authenticate", "Bearer "+strings.Join(params, ", "))
	if v.proofs != nil {
		w.Header().Add("WWW-Authenticate", "DPoP "+strings.Join(params, ", ")+`, algs="ES256 RS256 PS256 EdDSA"`)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
}

// MetadataURL is the RFC 9728 well-known URL for the resource.
func (v *Verifier) MetadataURL() string { return v.metadataURL }

// MetadataHandler serves the JSON metadata at MetadataURL.
func (v *Verifier) MetadataHandler() http.Handler {
	at, _ := url.Parse(v.metadataURL)
	methods := []string{"header"}
	body := map[string]any{
		"resource": v.resource, "authorization_servers": []string{v.issuer},
		"bearer_methods_supported": methods,
	}
	if len(v.scopes) != 0 {
		body["scopes_supported"] = v.scopes
	}
	if v.proofs != nil {
		body["dpop_signing_alg_values_supported"] = []string{"ES256", "RS256", "PS256", "EdDSA"}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != at.EscapedPath() {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		// Clients may cache the metadata like that of the authorization
		// server.
		w.Header().Set("Cache-Control", "public, max-age=300")
		_ = json.NewEncoder(w).Encode(body)
	})
}
