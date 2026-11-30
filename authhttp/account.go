package authhttp

import (
	"net"
	"net/http"
	"time"

	"github.com/tohshi/authent"
)

// withClient returns r with the authent.ClientInfo of its client, which
// sessions record.
func (h *Handler) withClient(r *http.Request) *http.Request {
	c := authent.ClientInfo{IP: h.requestIP(r), UserAgent: r.UserAgent()}
	return r.WithContext(authent.WithClientInfo(r.Context(), c))
}

func (h *Handler) requestIP(r *http.Request) string {
	if h.clientIP != nil {
		return h.clientIP(r)
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// sessionToken returns the session token of r. If r carries none, it
// answers r and returns false.
func (h *Handler) sessionToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	token, err := h.carrier.Token(r)
	if err != nil {
		h.fail(w, r, &authent.Error{Code: authent.CodeInvalidSession, Kind: authent.ErrUnauthenticated, Err: err})
		return "", false
	}
	if token == "" {
		h.fail(w, r, &authent.Error{Code: authent.CodeUnauthenticated, Kind: authent.ErrUnauthenticated})
		return "", false
	}
	return token, true
}

// noContent answers r with 204, or with err.
func (h *Handler) noContent(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) changePassword(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	var in struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
		SignOutOthers   bool   `json:"sign_out_others"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, secretAccount("session", token))
	if !ok {
		return
	}
	err := h.tenant(r).ChangePassword(r.Context(), token, authent.PasswordChange{
		Current: in.CurrentPassword, New: in.NewPassword, SignOutOthers: in.SignOutOthers,
	})
	done(err)
	h.noContent(w, r, err)
}

func (h *Handler) addPassword(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	h.noContent(w, r, h.tenant(r).AddPassword(r.Context(), token, in.Password))
}

func (h *Handler) requestEmailChange(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, secretAccount("session", token))
	if !ok {
		return
	}
	err := h.tenant(r).RequestEmailChange(r.Context(), token, authent.EmailChange{Email: in.Email, Password: in.Password})
	done(err)
	h.noContent(w, r, err)
}

func (h *Handler) confirmEmailChange(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, secretAccount("token", in.Token))
	if !ok {
		return
	}
	err := h.tenant(r).ConfirmEmailChange(r.Context(), in.Token)
	done(err)
	h.noContent(w, r, err)
}

type factorsBody struct {
	Password      bool          `json:"password"`
	TOTP          bool          `json:"totp"`
	RecoveryCodes int           `json:"recovery_codes"`
	Passkeys      []passkeyBody `json:"passkeys"`
	Links         []linkBody    `json:"links"`
}

type passkeyBody struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at,omitzero"`
	Synced    bool      `json:"synced"`
}

type linkBody struct {
	Issuer    string    `json:"issuer"`
	Subject   string    `json:"subject"`
	CreatedAt time.Time `json:"created_at"`
}

func (h *Handler) factors(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	f, err := h.tenant(r).Factors(r.Context(), token)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	body := factorsBody{Password: f.Password, TOTP: f.TOTP, RecoveryCodes: f.RecoveryCodes,
		Passkeys: []passkeyBody{}, Links: []linkBody{}}
	for _, p := range f.Passkeys {
		body.Passkeys = append(body.Passkeys, passkeyBody{ID: p.ID, Name: p.Name, CreatedAt: p.CreatedAt, Synced: p.Synced})
	}
	for _, l := range f.Links {
		body.Links = append(body.Links, linkBody{Issuer: l.Issuer, Subject: l.Subject, CreatedAt: l.CreatedAt})
	}
	h.codec.Encode(w, r, http.StatusOK, body)
}

func (h *Handler) renamePasskey(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	var in struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	h.noContent(w, r, h.tenant(r).RenamePasskey(r.Context(), token, in.ID, in.Name))
}

func (h *Handler) removePasskey(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	var in struct {
		ID string `json:"id"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	h.noContent(w, r, h.tenant(r).RemovePasskey(r.Context(), token, in.ID))
}

func (h *Handler) removeTOTP(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	h.noContent(w, r, h.tenant(r).RemoveTOTP(r.Context(), token))
}

func (h *Handler) regenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	codes, err := h.tenant(r).RegenerateRecoveryCodes(r.Context(), token)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.codec.Encode(w, r, http.StatusOK, struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}{codes})
}

func (h *Handler) deleteAccount(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	if err := h.tenant(r).DeleteAccount(r.Context(), token); err != nil {
		h.fail(w, r, err)
		return
	}
	h.carrier.Clear(w, r)
	h.noContent(w, r, nil)
}

type listedSessionBody struct {
	ID         string    `json:"id"`
	AuthTime   time.Time `json:"auth_time"`
	AMR        []string  `json:"amr"`
	ACR        string    `json:"acr"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastUsedAt time.Time `json:"last_used_at"`
	IP         string    `json:"ip,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
	Current    bool      `json:"current"`
}

func (h *Handler) listSessions(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	sessions, err := h.tenant(r).Sessions(r.Context(), token)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	body := struct {
		Sessions []listedSessionBody `json:"sessions"`
	}{[]listedSessionBody{}}
	for _, s := range sessions {
		body.Sessions = append(body.Sessions, listedSessionBody{
			ID: s.ID, AuthTime: s.AuthTime, AMR: s.AMR, ACR: s.ACR, CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt,
			LastUsedAt: s.LastUsedAt, IP: s.IP, UserAgent: s.UserAgent, Current: s.Current,
		})
	}
	h.codec.Encode(w, r, http.StatusOK, body)
}

func (h *Handler) revokeSession(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	var in struct {
		ID string `json:"id"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	t := h.tenant(r)
	current, err := t.Session(r.Context(), token)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if err := t.RevokeSession(r.Context(), token, in.ID); err != nil {
		h.fail(w, r, err)
		return
	}
	if in.ID == current.ID {
		h.carrier.Clear(w, r)
	}
	h.noContent(w, r, nil)
}

func (h *Handler) revokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	h.noContent(w, r, h.tenant(r).RevokeOtherSessions(r.Context(), token))
}

type grantBody struct {
	ClientID   string    `json:"client_id"`
	ClientName string    `json:"client_name,omitempty"`
	Scopes     []string  `json:"scopes"`
	Resources  []string  `json:"resources"`
	CreatedAt  time.Time `json:"created_at,omitzero"`
}

func (h *Handler) listGrants(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	grants, err := h.tenant(r).Grants(r.Context(), token)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	body := struct {
		Grants []grantBody `json:"grants"`
	}{[]grantBody{}}
	for _, g := range grants {
		body.Grants = append(body.Grants, grantBody{
			ClientID: g.ClientID, ClientName: g.ClientName, Scopes: g.Scopes, Resources: g.Resources, CreatedAt: g.CreatedAt,
		})
	}
	h.codec.Encode(w, r, http.StatusOK, body)
}

func (h *Handler) revokeGrant(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessionToken(w, r)
	if !ok {
		return
	}
	var in struct {
		ClientID string `json:"client_id"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	h.noContent(w, r, h.tenant(r).RevokeGrant(r.Context(), token, in.ClientID))
}
