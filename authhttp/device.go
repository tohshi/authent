package authhttp

import (
	"net/http"
	"time"

	"github.com/tohshi/authent"
)

// DeviceCookieName starts the name of the remembered-device cookie.
const DeviceCookieName = "__Host-authent_device"

func (h *Handler) deviceCookieName(r *http.Request) string {
	return DeviceCookieName + "." + h.tenant(r).ID()
}

func (h *Handler) deviceToken(r *http.Request) string {
	if h.cross == nil {
		return ""
	}
	cookies := r.CookiesNamed(h.deviceCookieName(r))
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
	http.SetCookie(w, &http.Cookie{
		Name: h.deviceCookieName(r), Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Expires: expires, MaxAge: max(1, int(time.Until(expires).Seconds())),
	})
}
