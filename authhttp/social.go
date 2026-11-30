package authhttp

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/tohshi/authent"
)

// SocialCookieName starts the name of the cookie that binds a social
// login to the browser that started it. Like the session cookie, it ends
// with a dot and the tenant ID.
const SocialCookieName = "__Host-authent_social"

func socialCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	name := SocialCookieName
	if t, ok := TenantFrom(r.Context()); ok {
		name += "." + t.ID()
	}
	// Lax, so that the browser sends it when the provider redirects it
	// back with a top-level GET.
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

// start starts a flow and binds it to the browser with a cookie.
func (h *Handler) start(w http.ResponseWriter, r *http.Request, in authent.SocialStart) (*authent.Redirect, error) {
	return h.bind(w, r)(h.tenant(r).StartSocial(r.Context(), r.PathValue("provider"), in))
}

// bind returns a function that binds the flow of a redirect to the
// browser with a cookie.
func (h *Handler) bind(w http.ResponseWriter, r *http.Request) func(*authent.Redirect, error) (*authent.Redirect, error) {
	return func(redirect *authent.Redirect, err error) (*authent.Redirect, error) {
		if err != nil {
			return nil, err
		}
		http.SetCookie(w, socialCookie(r, redirect.Pending, max(1, int(time.Until(redirect.ExpiresAt).Seconds()))))
		return redirect, nil
	}
}

// socialStartGET sends the browser to the provider, so that a plain link
// signs in.
func (h *Handler) socialStartGET(w http.ResponseWriter, r *http.Request) {
	if err := h.verifyChallenge(r, "sign_in", ""); err != nil {
		h.fail(w, r, err)
		return
	}
	redirect, err := h.start(w, r, authent.SocialStart{ReturnTo: r.URL.Query().Get("return_to"), Interaction: r.URL.Query().Get("interaction")})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, redirect.URL, http.StatusSeeOther)
}

// socialStartPOST returns the URL of the provider, and with "link" links
// an account to the user of the session.
func (h *Handler) socialStartPOST(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ReturnTo    string `json:"return_to"`
		Interaction string `json:"interaction"`
		Link        bool   `json:"link"`
		Challenge   string `json:"challenge"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	start := authent.SocialStart{ReturnTo: in.ReturnTo, Interaction: in.Interaction}
	if in.Link {
		token, err := h.carrier.Token(r)
		if err != nil || token == "" {
			h.fail(w, r, &authent.Error{Code: authent.CodeUnauthenticated, Kind: authent.ErrUnauthenticated, Err: err})
			return
		}
		start.SessionToken = token
	} else if err := h.verifyChallenge(r, "sign_in", in.Challenge); err != nil {
		h.fail(w, r, err)
		return
	}
	redirect, err := h.start(w, r, start)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.codec.Encode(w, r, http.StatusOK, struct {
		URL string `json:"url"`
	}{redirect.URL})
}

// complete ends the flow of the browser's cookie with the parameters of
// the callback.
func (h *Handler) complete(w http.ResponseWriter, r *http.Request, params url.Values) (*authent.Result, error) {
	return h.completeWith(w, r, params, h.tenant(r).CompleteSocial)
}

// completeWith is complete for the flow that end completes.
func (h *Handler) completeWith(w http.ResponseWriter, r *http.Request, params url.Values,
	end func(context.Context, authent.SocialCallback) (*authent.Result, error)) (*authent.Result, error) {
	cb := authent.SocialCallback{
		Provider: r.PathValue("provider"),
		State:    params.Get("state"), Code: params.Get("code"), Error: params.Get("error"),
	}
	// The flow ends with this request whatever its outcome.
	cookies := r.CookiesNamed(socialCookie(r, "", 0).Name)
	http.SetCookie(w, socialCookie(r, "", -1))
	if len(cookies) == 1 {
		cb.Pending = cookies[0].Value
	}
	if token, err := h.carrier.Token(r); err == nil {
		cb.SessionToken = token
	}
	return end(r.Context(), cb)
}

// socialCallbackGET serves the browser that the provider sends back.
func (h *Handler) socialCallbackGET(w http.ResponseWriter, r *http.Request) {
	res, err := h.complete(w, r, r.URL.Query())
	h.callbackGET(w, r, res, err)
}

func (h *Handler) callbackGET(w http.ResponseWriter, r *http.Request, res *authent.Result, err error) {
	if err == nil && res.Session != nil && h.issue(w, r, res.Session) {
		// The carrier needs the token in a body, which a redirect
		// cannot carry.
		h.writeResult(w, r, res, true)
		return
	}
	h.social(w, r, res, err)
}

// socialCallbackPOST takes the parameters of the callback in a body, for
// an application that has the provider send the user to a page of its
// own, which posts them.
func (h *Handler) socialCallbackPOST(w http.ResponseWriter, r *http.Request) {
	var in struct {
		State string `json:"state"`
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	res, err := h.complete(w, r, url.Values{"state": {in.State}, "code": {in.Code}, "error": {in.Error}})
	h.result(w, r, res, err)
}

// SocialResponse responds to the browser that a social login provider
// sends back to GET /social/{provider}/callback, after the session of a
// successful sign-in is issued through the Carrier. res is nil if err is
// not.
type SocialResponse func(w http.ResponseWriter, r *http.Request, res *authent.Result, err error)

// DefaultSocialResponse redirects the browser with 303 to res.ReturnTo,
// or to "/" without one, when the flow is done or linked an account. It
// answers other results with the Codec, as POST /sign-in does, and
// errors with the ErrorMapper.
func (h *Handler) DefaultSocialResponse(w http.ResponseWriter, r *http.Request, res *authent.Result, err error) {
	switch {
	case err != nil:
		h.fail(w, r, err)
	case res.Next == authent.StepDone || res.Next == authent.StepLinked:
		to := res.ReturnTo
		if to == "" {
			to = "/"
		}
		w.Header().Set("Cache-Control", "no-store")
		// StartSocial accepted ReturnTo only as a path or a URL on an
		// origin of the tenant.
		http.Redirect(w, r, to, http.StatusSeeOther) //nolint:gosec // G710: ReturnTo is checked by authent
	default:
		h.result(w, r, res, nil)
	}
}

func (h *Handler) social(w http.ResponseWriter, r *http.Request, res *authent.Result, err error) {
	if h.socialResponse != nil {
		h.socialResponse(w, r, res, err)
		return
	}
	h.DefaultSocialResponse(w, r, res, err)
}
