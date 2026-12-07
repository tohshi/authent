package authhttp

import (
	"net/http"
	"time"

	"github.com/tohshi/authent"
)

// DeviceCookieName starts the name of the remembered-device cookie.
const DeviceCookieName = "__Host-authent_device"

// BrowserRecognitionCookieName starts the name of the adaptive MFA cookie.
const BrowserRecognitionCookieName = "__Host-authent_browser"

func (h *Handler) passwordSignInOptions(r *http.Request) authent.PasswordSignInOptions {
	return authent.PasswordSignInOptions{
		RememberedDeviceToken:   h.browserProof(r, DeviceCookieName),
		BrowserRecognitionToken: h.browserProof(r, BrowserRecognitionCookieName),
	}
}

func (h *Handler) browserProof(r *http.Request, name string) string {
	if h.cross == nil {
		return ""
	}
	cookies := r.CookiesNamed(name + "." + h.tenant(r).ID())
	if len(cookies) != 1 {
		return ""
	}
	return cookies[0].Value
}

func (h *Handler) rememberDevice(w http.ResponseWriter, r *http.Request, s *authent.IssuedSession) {
	if h.cross == nil || s == nil || !h.tenant(r).Settings().RememberDevice {
		return
	}
	token, expires, err := h.tenant(r).RememberDevice(r.Context(), s.Token)
	if err != nil {
		return
	}
	h.setBrowserProof(w, r, DeviceCookieName, token, expires)
}

func (h *Handler) recognizeBrowser(w http.ResponseWriter, r *http.Request, s *authent.IssuedSession) {
	if h.cross == nil || s == nil || h.tenant(r).Settings().AdaptiveMFA == "" {
		return
	}
	token, expires, err := h.tenant(r).RecognizeBrowser(r.Context(), s.Token)
	if err == nil {
		h.setBrowserProof(w, r, BrowserRecognitionCookieName, token, expires)
	}
}

func (h *Handler) setBrowserProof(w http.ResponseWriter, r *http.Request, name, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: name + "." + h.tenant(r).ID(), Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Expires: expires, MaxAge: max(1, int(time.Until(expires).Seconds())),
	})
}
