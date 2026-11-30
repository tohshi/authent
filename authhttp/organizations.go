package authhttp

import (
	"net/http"

	"github.com/tohshi/authent"
)

type membershipBody struct {
	Organization string `json:"organization"`
	User         string `json:"user"`
	Role         string `json:"role"`
}

// acceptInvitation accepts an invitation for the user of the request's
// session, or without one for the user with the invited address.
func (h *Handler) acceptInvitation(w http.ResponseWriter, r *http.Request) {
	session, err := h.carrier.Token(r)
	if err != nil {
		h.fail(w, r, &authent.Error{Code: authent.CodeInvalidSession, Kind: authent.ErrUnauthenticated, Err: err})
		return
	}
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
	m, err := h.tenant(r).AcceptInvitation(r.Context(), authent.InvitationAcceptance{Token: in.Token, SessionToken: session})
	done(err)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.codec.Encode(w, r, http.StatusOK, membershipBody{Organization: m.Organization, User: m.User, Role: m.Role})
}
