package authent

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/core"
)

// oauthConsent is the data of a consent that a user gave a client.
type oauthConsent struct {
	ClientID   string
	ClientName string    `json:",omitempty"`
	Audience   string    `json:",omitempty"`
	Scopes     []string  `json:",omitempty"`
	CreatedAt  time.Time `json:",omitzero"`
}

// Grant is a client of the tenant's OpenID Provider that a user
// consented to or that holds tokens of the user: a connected
// application.
type Grant struct {
	ClientID string
	// ClientName is the name the client had when the user last consented
	// or signed in to it.
	ClientName string
	// Scopes are the scopes the user granted, in all consents and grants.
	Scopes []string
	// Resources are the resource indicators of the tokens the user
	// granted the client, if any.
	Resources []string
	// CreatedAt is the time of the oldest consent or grant, or zero if
	// none of them recorded it.
	CreatedAt time.Time
}

// Grants returns the clients that the owner of sessionToken consented to
// or that hold their tokens, ordered by client ID.
func (t *Tenant) Grants(ctx context.Context, sessionToken string) ([]Grant, error) {
	o := t.observe(OpListGrants)
	s, err := t.session(ctx, sessionToken, t.observe(OpSession))
	if err != nil {
		return nil, o.done(ctx, "", err)
	}
	out, err := t.grants(ctx, s.Subject)
	return out, o.done(ctx, s.Subject, err)
}

// userOAuth is the OAuth records of a user that refer to a client.
type userOAuth struct {
	row      core.OAuthRecord
	clientID string
	// request is the authorization request of a code or grant.
	request *authorizationRequest
	consent *oauthConsent
	created time.Time
}

// oauthRecords returns the consents, codes and grants of subject. A
// record whose data cannot be read has an empty clientID.
func (t *Tenant) oauthRecords(ctx context.Context, subject string) ([]userOAuth, error) {
	var out []userOAuth
	for _, kind := range []string{"consent", "code", "grant"} {
		rows, err := t.a.core.OAuthBySubject(ctx, t.id, kind, subject)
		if err != nil {
			return nil, fmt.Errorf("authent: listing OAuth records: %w", err)
		}
		for _, row := range rows {
			r := userOAuth{row: row}
			switch kind {
			case "consent":
				var c oauthConsent
				if json.Unmarshal(row.Data, &c) == nil {
					r.consent, r.clientID, r.created = &c, c.ClientID, c.CreatedAt
				}
			case "code":
				var c oauthCode
				if json.Unmarshal(row.Data, &c) == nil {
					r.request, r.clientID = &c.Request, c.Request.ClientID
				}
			case "grant":
				var g oauthGrant
				if json.Unmarshal(row.Data, &g) == nil {
					r.request, r.clientID, r.created = &g.Request, g.Request.ClientID, g.CreatedAt
				}
			}
			out = append(out, r)
		}
	}
	return out, nil
}

func (t *Tenant) grants(ctx context.Context, subject string) ([]Grant, error) {
	records, err := t.oauthRecords(ctx, subject)
	if err != nil {
		return nil, err
	}
	now := t.a.now()
	byClient := map[string]*Grant{}
	for _, r := range records {
		if r.clientID == "" || r.row.Kind == "code" ||
			!r.row.ExpiresAt.IsZero() && !r.row.ExpiresAt.After(now) {
			continue
		}
		g := byClient[r.clientID]
		if g == nil {
			g = &Grant{ClientID: r.clientID}
			byClient[r.clientID] = g
		}
		var name, audience string
		var scopes []string
		if r.consent != nil {
			name, audience, scopes = r.consent.ClientName, r.consent.Audience, r.consent.Scopes
		} else {
			name, audience, scopes = r.request.ClientName, r.request.Audience, r.request.Scopes
		}
		if name != "" {
			g.ClientName = name
		}
		if audience != "" && !slices.Contains(g.Resources, audience) {
			g.Resources = append(g.Resources, audience)
		}
		for _, scope := range scopes {
			if !slices.Contains(g.Scopes, scope) {
				g.Scopes = append(g.Scopes, scope)
			}
		}
		if !r.created.IsZero() && (g.CreatedAt.IsZero() || r.created.Before(g.CreatedAt)) {
			g.CreatedAt = r.created
		}
	}
	out := make([]Grant, 0, len(byClient))
	for _, g := range byClient {
		slices.Sort(g.Scopes)
		slices.Sort(g.Resources)
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b Grant) int { return cmp.Compare(a.ClientID, b.ClientID) })
	return out, nil
}

// RevokeGrant disconnects the client with clientID from the owner of
// sessionToken: it deletes the user's consents to the client, so that the
// client must ask again, and the user's codes and grants of the client,
// so that its access and refresh tokens stop working. A client without
// any is not an error.
func (t *Tenant) RevokeGrant(ctx context.Context, sessionToken, clientID string) error {
	o := t.observe(OpRevokeGrant)
	s, err := t.session(ctx, sessionToken, t.observe(OpSession))
	if err != nil {
		return o.done(ctx, "", err)
	}
	return o.done(ctx, s.Subject, t.revokeClient(ctx, s.Subject, clientID))
}

func (t *Tenant) revokeClient(ctx context.Context, subject, clientID string) error {
	if clientID == "" {
		return reject(ErrInvalidInput, CodeInvalidRequest)
	}
	// A code exchanged while a pass deletes it leaves a grant that the
	// pass listed before it existed; the exchange writes the grant before
	// it marks the code used. Passes repeat until one finds nothing.
	for range 5 {
		records, err := t.oauthRecords(ctx, subject)
		if err != nil {
			return err
		}
		deleted := false
		for _, r := range records {
			// A consent that cannot be read may be for this client:
			// delete it, which at worst asks the user to consent again.
			if r.clientID == clientID || r.clientID == "" && r.row.Kind == "consent" {
				if err := t.deleteGrant(ctx, r.row); err != nil {
					return fmt.Errorf("authent: deleting OAuth %s: %w", r.row.Kind, err)
				}
				deleted = true
			}
		}
		if !deleted {
			return nil
		}
	}
	// The client keeps getting new codes; refuse rather than report
	// success.
	return reject(ErrRateLimited, CodeRateLimited)
}
