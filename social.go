package authent

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
)

// socialTTL is how long a user has to sign in at the provider.
const socialTTL = 10 * time.Minute

// SocialStart is a request to sign in with a social login provider.
type SocialStart struct {
	// Interaction optionally resumes an OpenID login after the callback.
	Interaction string
	// ReturnTo is where the application sends the user when the flow
	// ends, returned in Result.ReturnTo: a path such as "/settings", or
	// an absolute URL on one of the tenant's Origins. Anything else fails
	// with CodeInvalidReturnTo, so that the flow cannot send users to
	// another site.
	ReturnTo string
	// SessionToken, if set, links the account at the provider to the
	// user of the session instead of signing in. The session must have
	// authenticated within the last 10 minutes, with a second factor if
	// the user has one; otherwise StartSocial fails with
	// CodeReauthenticationRequired.
	SessionToken string
}

// Redirect sends the user to a provider.
type Redirect struct {
	// URL is the authorization URL at the provider to send the user to.
	URL string
	// Pending identifies the flow. Bind it to the browser that started
	// it, such as in an HttpOnly cookie, and pass it back in
	// SocialCallback.Pending: the callback of another browser must not
	// find it, or an attacker could sign a victim in to the attacker's
	// account.
	Pending string
	// ExpiresAt is when the flow expires.
	ExpiresAt time.Time
}

// SocialCallback is the request with which a provider sends the user
// back.
type SocialCallback struct {
	// Provider is the ID of the provider the callback is for. It must be
	// the provider of the flow.
	Provider string
	// Pending is Redirect.Pending of the flow.
	Pending string
	// State, Code and Error are the "state", "code" and "error"
	// parameters of the callback.
	State, Code, Error string
	// SessionToken is the session of the user, for a flow that links an
	// account. It must be the user who started it.
	SessionToken string
	// SAMLResponse is the "SAMLResponse" parameter that the SAML identity
	// provider of an organization posts, instead of State and Code.
	SAMLResponse string
}

// socialState is the stored state of a flow.
type socialState struct {
	Provider string      `json:"provider"`
	Secrets  flowSecrets `json:"secrets"`
	ReturnTo string      `json:"return_to,omitempty"`
	// Organization is the organization of a single sign-on.
	Organization string             `json:"org,omitempty"`
	Scope        organizationSignIn `json:"scope,omitzero"`
	RoutingEmail string             `json:"routing_email,omitempty"`
	// SAMLRequest is the ID of the request of a SAML single sign-on.
	SAMLRequest string `json:"saml_request,omitempty"`
}

func randomToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// StartSocial starts a sign-in with the provider of the tenant with the
// given ID, which fails with CodeProviderNotFound if the tenant has none.
// Send the user to Redirect.URL; the provider sends them back to its
// RedirectURL, where CompleteSocial ends the flow.
func (t *Tenant) StartSocial(ctx context.Context, provider string, in SocialStart) (*Redirect, error) {
	if err := t.usable(); err != nil {
		return nil, err
	}
	p, ok := t.provider(provider)
	if !ok {
		return nil, reject(ErrNotFound, CodeProviderNotFound)
	}
	return t.startFlow(ctx, pendingSocial, p, socialState{}, in)
}

// The kinds of pending flows that a provider's callback completes.
const (
	pendingSocial = "social"
	pendingSSO    = "sso"
)

// startFlow starts a flow of kind with provider p.
func (t *Tenant) startFlow(ctx context.Context, kind string, p Provider, st socialState, in SocialStart) (*Redirect, error) {
	returnTo, err := t.flowReturnTo(ctx, in)
	if err != nil {
		return nil, err
	}
	var subject string
	if in.SessionToken != "" {
		s, err := t.recentSession(ctx, in.SessionToken, ReauthenticateLinkIdentity)
		if err != nil {
			return nil, err
		}
		subject = s.Subject
	}
	conn, err := t.a.connector(ctx, t.id, p)
	if err != nil {
		return nil, err
	}
	authURL, secrets, err := conn.start(ctx)
	if err != nil {
		return nil, fmt.Errorf("authent: provider %q: %w", p.ID, err)
	}
	st.Provider, st.Secrets, st.ReturnTo = p.ID, secrets, returnTo
	data, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	expires := t.a.now().Add(t.policy.SocialTTL)
	pending, err := t.putPending(ctx, kind, subject, data, expires)
	if err != nil {
		return nil, err
	}
	return &Redirect{URL: authURL, Pending: pending, ExpiresAt: expires}, nil
}

// flowReturnTo checks that a flow can start and returns where it ends:
// in.ReturnTo, or the login of in.Interaction.
func (t *Tenant) flowReturnTo(ctx context.Context, in SocialStart) (string, error) {
	if t.a.pending == nil {
		return "", errors.New("authent: social login requires a PendingStore")
	}
	if in.Interaction != "" {
		if in.ReturnTo != "" || in.SessionToken != "" {
			return "", reject(ErrInvalidInput, CodeInvalidRequest)
		}
		resume, err := t.authorizationResumeURL(ctx, in.Interaction)
		if err != nil {
			return "", err
		}
		u, _ := url.Parse(resume)
		in.ReturnTo = u.RequestURI()
	}
	return t.checkReturnTo(in.ReturnTo)
}

// checkReturnTo returns returnTo if it is a path or a URL on one of the
// tenant's web origins.
func (t *Tenant) checkReturnTo(returnTo string) (string, error) {
	if returnTo == "" {
		return "", nil
	}
	invalid := reject(ErrInvalidInput, CodeInvalidReturnTo)
	// Browsers drop tabs and newlines from URLs and read a backslash as
	// a slash, which turns "/\evil.example" into another host.
	if len(returnTo) > 2048 || strings.ContainsFunc(returnTo, func(r rune) bool { return r <= ' ' || r == 0x7f || r == '\\' }) {
		return "", invalid
	}
	u, err := url.Parse(returnTo)
	if err != nil {
		return "", invalid
	}
	if strings.HasPrefix(returnTo, "/") && !strings.HasPrefix(returnTo, "//") && u.Scheme == "" && u.Host == "" {
		return returnTo, nil
	}
	if (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil {
		origin := u.Scheme + "://" + strings.ToLower(u.Host)
		for _, o := range t.settings.Origins {
			if strings.EqualFold(o, origin) {
				return returnTo, nil
			}
		}
	}
	return "", invalid
}

// CompleteSocial ends a flow of StartSocial with the callback of the
// provider, and signs the user in, links the account, or says what is
// needed next.
//
// A sign-in finds the user linked to the account at the provider. If
// there is none, the account's email address decides. It is vouched for
// if the provider has TrustEmail and says it verified the address.
//
//   - A vouched-for address without a user gets a new user, with the
//     email verified, and the account linked.
//   - A vouched-for address of a user whose email is verified links the
//     account to them. If their email is not verified, it fails with
//     CodeAccountExists.
//   - An address that is not vouched for fails with CodeLinkRequired if
//     Config.Mailer is set, whether or not it has a user, since only a
//     mail proves it. Without a Mailer, no address is proven: it gets a
//     new user with the email not verified, or fails with
//     CodeAccountExists for the address of a user.
//
// After CodeAccountExists or CodeLinkRequired, the user signs in another
// way and links the account.
//
// A user with a second factor gets StepSecondFactor, as after a
// password. A provider that sends no valid address fails with
// CodeInvalidEmail when the account is not linked yet. Result.ReturnTo is
// SocialStart.ReturnTo.
//
// A flow that links an account ends with StepLinked. An account linked to
// another user fails with CodeAccountLinked.
//
// A callback that does not match its flow fails with CodeInvalidPending,
// one that reports an error of the provider, such as a user who did not
// consent, with CodeProviderDenied, and a code or token that the provider
// rejects or that fails verification with CodeInvalidCredentials.
func (t *Tenant) CompleteSocial(ctx context.Context, cb SocialCallback) (*Result, error) {
	o := t.observe(OpCompleteSocial)
	res, subject, code, err := t.completeFlow(ctx, pendingSocial, cb)
	o.code = code
	return res, o.signInResult(ctx, res, subject, err)
}

// completeFlow ends a flow of kind with the callback of its provider.
func (t *Tenant) completeFlow(ctx context.Context, kind string, cb SocialCallback) (*Result, string, Code, error) {
	if err := t.usable(); err != nil {
		return nil, "", "", err
	}
	if t.a.pending == nil {
		return nil, "", "", errors.New("authent: social login requires a PendingStore")
	}
	p, err := t.takePending(ctx, cb.Pending, kind)
	if err != nil {
		return nil, "", "", err
	}
	var st socialState
	if err := json.Unmarshal(p.Data, &st); err != nil {
		return nil, "", "", fmt.Errorf("authent: reading social login state: %w", err)
	}
	var prov Provider
	var org *core.Organization
	var samlProv *SAMLProvider
	if kind == pendingSSO {
		if st.RoutingEmail != "" {
			o, ok, err := t.organizationByEmail(ctx, st.RoutingEmail)
			if err != nil {
				return nil, "", "", err
			}
			if !ok || o.ID != st.Organization {
				return nil, "", "", reject(ErrUnauthenticated, CodeInvalidPending)
			}
		}
		o, s, err := t.ssoProvider(ctx, st.Organization)
		if err != nil {
			return nil, "", "", err
		}
		org = &o
		switch {
		case st.SAMLRequest != "" && s.SAML != nil:
			samlProv = s.SAML
		case st.SAMLRequest == "" && s.Provider != nil:
			prov = *s.Provider
			// Users.ProviderToken finds tenant providers only.
			prov.StoreTokens = false
		default:
			// The organization changed the kind of its provider.
			return nil, "", "", reject(ErrUnauthenticated, CodeInvalidPending)
		}
	} else {
		if st.Provider != cb.Provider {
			return nil, "", "", reject(ErrUnauthenticated, CodeInvalidPending)
		}
		var ok bool
		if prov, ok = t.provider(st.Provider); !ok {
			return nil, "", "", reject(ErrNotFound, CodeProviderNotFound)
		}
	}
	var acct externalAccount
	if samlProv != nil {
		if cb.SAMLResponse == "" {
			return nil, "", "", reject(ErrUnauthenticated, CodeInvalidPending)
		}
		if acct, err = t.finishSAML(ctx, org.ID, *samlProv, st.SAMLRequest, cb.SAMLResponse); err != nil {
			return nil, "", "", err
		}
		prov = Provider{ID: ssoProviderID, Issuer: acct.Issuer}
	} else if acct, err = t.finishOAuth(ctx, prov, st, cb); err != nil {
		return nil, "", "", err
	}
	// A subject longer than OpenID Connect allows cannot be stored.
	if acct.Subject == "" || len(acct.Subject) > 255 || acct.Issuer != prov.issuer() {
		return nil, "", "", reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	link := core.Link{Issuer: acct.Issuer, Subject: acct.Subject, CreatedAt: t.a.now()}

	if p.Subject != "" {
		res, err := t.linkSocial(ctx, p.Subject, cb.SessionToken, link, prov, acct)
		if err != nil {
			return nil, "", "", err
		}
		res.ReturnTo = st.ReturnTo
		return res, p.Subject, "", nil
	}

	via := ""
	if org != nil {
		// An organization's provider vouches for addresses in the
		// domains that the organization has verified, and for no others.
		via = org.ID
		vouched := false
		if email, err := NormalizeEmail(acct.Email); err == nil {
			if st.Scope.ID != "" {
				var err error
				vouched, err = t.organizationVerifiedEmail(ctx, org.ID, email)
				if err != nil {
					return nil, "", "", err
				}
			} else {
				o, ok, err := t.organizationByEmail(ctx, email)
				if err != nil && CodeOf(err) != CodeSSOOrganizationRequired {
					return nil, "", "", err
				}
				vouched = ok && o.ID == org.ID
			}
		}
		prov.TrustEmail, acct.EmailVerified = vouched, vouched
	}
	return t.signInSocial(ctx, prov, acct, link, mfaState{
		Method: authn.MethodSocial, ReturnTo: st.ReturnTo, Via: via, Scope: st.Scope,
	})
}

// finishOAuth redeems the code of the callback cb of the flow st with
// provider prov.
func (t *Tenant) finishOAuth(ctx context.Context, prov Provider, st socialState, cb SocialCallback) (externalAccount, error) {
	if cb.SAMLResponse != "" {
		return externalAccount{}, reject(ErrUnauthenticated, CodeInvalidPending)
	}
	if cb.Error != "" {
		// An error response carries the state too (RFC 6749 §4.1.2.1).
		if subtle.ConstantTimeCompare([]byte(cb.State), []byte(st.Secrets.State)) != 1 {
			return externalAccount{}, reject(ErrUnauthenticated, CodeInvalidPending)
		}
		return externalAccount{}, reject(ErrUnauthenticated, CodeProviderDenied)
	}
	conn, err := t.a.connector(ctx, t.id, prov)
	if err != nil {
		return externalAccount{}, err
	}
	acct, err := conn.finish(ctx, st.Secrets, cb.State, cb.Code)
	switch {
	case errors.Is(err, errStateMismatch):
		return externalAccount{}, reject(ErrUnauthenticated, CodeInvalidPending)
	case errors.Is(err, errProviderRejected):
		return externalAccount{}, &Error{Code: CodeInvalidCredentials, Kind: ErrUnauthenticated, Err: err}
	case err != nil:
		return externalAccount{}, fmt.Errorf("authent: provider %q: %w", prov.ID, err)
	}
	return acct, nil
}

// signInSocial signs in the user of an account, linking or creating them
// if needed.
func (t *Tenant) signInSocial(ctx context.Context, prov Provider, acct externalAccount, link core.Link, state mfaState) (*Result, string, Code, error) {
	a := t.a
	id, err := a.core.IdentityByLink(ctx, t.id, link.Issuer, link.Subject)
	switch {
	case err == nil:
		return t.socialSessionWithLink(ctx, id, nil, state, prov, acct)
	case !errors.Is(err, core.ErrNotFound):
		return nil, "", "", fmt.Errorf("authent: looking up link: %w", err)
	}

	email, err := NormalizeEmail(acct.Email)
	if err != nil {
		return nil, "", "", reject(ErrInvalidInput, CodeInvalidEmail)
	}
	verified := prov.TrustEmail && acct.EmailVerified
	invited := state.Scope.InvitationHash != ""
	if invited {
		inv, err := t.signInInvitation(ctx, state.Scope)
		if err != nil {
			return nil, "", "", err
		}
		if inv.Email != email {
			return nil, "", "", reject(ErrForbidden, CodeInvitationMismatch)
		}
	}
	if !verified && !invited && (a.mailer != nil || t.policy.verifiedEmail) {
		// With a Mailer, addresses are proven before they count. Neither
		// a verification mail nor a reset may attach the address to an
		// account that whoever controls this provider account linked,
		// and the response must not tell whether the address has a user.
		return nil, "", "", reject(ErrForbidden, CodeLinkRequired)
	}
	existing, err := a.core.IdentityByEmail(ctx, t.id, email)
	switch {
	case err == nil:
		if invited && !verified {
			return nil, "", "", reject(ErrForbidden, CodeLinkRequired)
		}
		if !verified || !existing.EmailVerified {
			return nil, "", "", reject(ErrConflict, CodeAccountExists)
		}
		// The link is added once the user passes their second factor,
		// if they have one, so that an account that vouches for the
		// address cannot bypass it later.
		return t.socialSessionWithLink(ctx, existing, &link, state, prov, acct)
	case !errors.Is(err, core.ErrNotFound):
		return nil, "", "", fmt.Errorf("authent: looking up email: %w", err)
	}

	if state.Scope.ID != "" {
		if _, _, err := t.organizationSignInPolicy(ctx, state.Scope, core.Identity{Email: email}, state.Via); err != nil {
			return nil, "", "", err
		}
	}
	verified = verified || invited
	if !t.policy.socialSignUp || !t.allowSignUp(ctx, email, verified) {
		return nil, "", "", reject(ErrForbidden, CodeForbidden)
	}
	created, err := a.core.CreateIdentity(ctx, t.id, core.NewIdentity{Email: email, EmailVerified: verified, Link: &link}, "", a.coreHooks())
	switch {
	case errors.Is(err, core.ErrExists):
		// The address or the account was taken meanwhile.
		return nil, "", "", reject(ErrConflict, CodeAccountExists)
	case err != nil:
		return nil, "", "", fmt.Errorf("authent: creating user: %w", err)
	}
	// A reused ID must not inherit sessions of a deleted user.
	if err := a.ephemeral.DeleteSessions(ctx, t.id, created.ID); err != nil {
		return nil, "", "", fmt.Errorf("authent: clearing sessions of new user: %w", err)
	}
	return t.socialSessionWithLink(ctx, created, nil, state, prov, acct)
}

// socialSessionWithLink signs in id and, after any second factor, links
// the account of link to them and stores the tokens of acct if prov
// keeps them. via is the organization whose provider signed them in, if
// any.
func (t *Tenant) socialSessionWithLink(ctx context.Context, id core.Identity, link *core.Link, state mfaState, prov Provider, acct externalAccount) (*Result, string, Code, error) {
	if id.Disabled {
		return nil, "", CodeAccountDisabled, reject(ErrUnauthenticated, CodeInvalidCredentials)
	}
	if t.policy.verifiedEmail && !id.EmailVerified {
		return nil, "", "", reject(ErrUnauthenticated, CodeEmailNotVerified)
	}
	if err := t.beforeSignIn(ctx, id.ID, authn.MethodSocial); err != nil {
		return nil, "", "", err
	}
	if link != nil {
		state.Link = &mfaLink{Issuer: link.Issuer, Subject: link.Subject, Created: link.CreatedAt.UnixNano()}
	}
	var err error
	if state.Tokens, err = t.sealProviderTokens(id.ID, prov, acct); err != nil {
		return nil, "", "", err
	}
	mfa, err := t.secondFactorResult(ctx, id.ID, state)
	if err != nil {
		return nil, "", "", err
	}
	if mfa != nil {
		return mfa, id.ID, "", nil
	}
	res, err := t.completeSignIn(ctx, state, authn.Principal{Subject: id.ID, Method: state.Method, AuthTime: t.a.now(), Via: state.Via})
	if err != nil {
		return nil, "", "", err
	}
	return res, id.ID, "", nil
}

// addSocialLink links the account of l to the identity id.
func (t *Tenant) addSocialLink(ctx context.Context, id string, l core.Link) error {
	switch err := t.a.core.AddLink(ctx, t.id, id, l); {
	case errors.Is(err, core.ErrExists):
		// A concurrent sign-in with the account linked it first.
		return reject(ErrConflict, CodeAccountLinked)
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrUnauthenticated, CodeInvalidCredentials)
	case err != nil:
		return fmt.Errorf("authent: linking account: %w", err)
	}
	return nil
}

// linkSocial links an account to subject, who started the flow, and
// whose session token must come with the callback.
func (t *Tenant) linkSocial(ctx context.Context, subject, token string, link core.Link, prov Provider, acct externalAccount) (*Result, error) {
	if token == "" {
		return nil, reject(ErrUnauthenticated, CodeUnauthenticated)
	}
	s, err := t.recentSession(ctx, token, ReauthenticateLinkIdentity)
	if err != nil {
		return nil, err
	}
	if s.Subject != subject {
		return nil, reject(ErrUnauthenticated, CodeInvalidPending)
	}
	switch id, err := t.a.core.IdentityByLink(ctx, t.id, link.Issuer, link.Subject); {
	case err == nil && id.ID == subject:
		return t.linked(ctx, subject, prov, acct)
	case err == nil:
		return nil, reject(ErrConflict, CodeAccountLinked)
	case !errors.Is(err, core.ErrNotFound):
		return nil, fmt.Errorf("authent: looking up link: %w", err)
	}
	switch err := t.a.core.AddLink(ctx, t.id, subject, link); {
	case errors.Is(err, core.ErrExists):
		return nil, reject(ErrConflict, CodeAccountLinked)
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrUnauthenticated, CodeInvalidSession)
	case err != nil:
		return nil, fmt.Errorf("authent: linking account: %w", err)
	}
	return t.linked(ctx, subject, prov, acct)
}

// linked stores the tokens of an account just linked to subject, and
// reports the link.
func (t *Tenant) linked(ctx context.Context, subject string, prov Provider, acct externalAccount) (*Result, error) {
	sealed, err := t.sealProviderTokens(subject, prov, acct)
	if err == nil {
		err = t.saveProviderTokens(ctx, subject, sealed)
	}
	if err != nil {
		return nil, err
	}
	return &Result{Next: StepLinked}, nil
}

// Link is an account at a social login provider that a user signs in
// with.
type Link struct {
	// Issuer identifies the provider: the issuer of an OpenID Provider,
	// or GitHubIssuer.
	Issuer string
	// Subject identifies the account at the provider.
	Subject   string
	CreatedAt time.Time
}

// Links returns the accounts linked to user id, oldest first. An unknown
// user fails with CodeUserNotFound.
func (u *Users) Links(ctx context.Context, id string) ([]Link, error) {
	t := u.t
	switch _, err := t.a.core.Identity(ctx, t.id, id); {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		return nil, fmt.Errorf("authent: loading user: %w", err)
	}
	links, err := t.a.core.Links(ctx, t.id, id)
	if err != nil {
		return nil, fmt.Errorf("authent: listing links: %w", err)
	}
	out := make([]Link, len(links))
	for i, l := range links {
		out[i] = Link(l)
	}
	return out, nil
}

// Unlink removes the link of user id to the account subject at issuer,
// so that the account no longer signs them in. A link that the user does
// not have fails with CodeLinkNotFound. It does not check that the user
// has another way to sign in.
func (u *Users) Unlink(ctx context.Context, id, issuer, subject string) error {
	t := u.t
	switch err := t.a.core.RemoveLink(ctx, t.id, id, issuer, subject); {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeLinkNotFound)
	case err != nil:
		return fmt.Errorf("authent: removing link: %w", err)
	}
	return nil
}
