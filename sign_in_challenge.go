package authent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
)

const signInChallengeKind = "sign_in_challenge"

// SignInChallengePolicy registers one application verification step for
// password sign-in. Begin and Verify may run concurrently on different
// instances, which must share configuration and a PendingStore.
type SignInChallengePolicy struct {
	// Name identifies the challenge version. Use 1–64 lowercase ASCII
	// letters, digits, hyphens or underscores. Change it when replacing
	// the verifier with one that cannot read existing state.
	Name string
	// Begin runs after the password and BeforeSignIn have passed. Return
	// nil, nil to proceed with sign-in without an application challenge.
	Begin func(context.Context, SignInChallengeAttempt) (*SignInChallengeData, error)
	// Verify checks the untrusted response for this exact attempt. A false
	// result rejects sign-in. An error aborts it. Each attempt reaches
	// Verify at most once, including when verification fails.
	Verify func(ctx context.Context, attempt SignInChallengeAttempt, state []byte, response jsontext.Value) (bool, error)
}

// SignInChallengeAttempt identifies a password sign-in whose first
// credential was accepted. ID is unique to this attempt and can be used
// to bind an external verification to it.
type SignInChallengeAttempt struct {
	// Organization is the explicit sign-in organization, if selected.
	Organization string
	SignInAttempt
	ID        string
	ExpiresAt time.Time
}

// SignInChallengeData is returned by Begin to request a challenge.
type SignInChallengeData struct {
	// Payload is optional JSON sent to the client.
	Payload jsontext.Value
	// State is opaque server-side data passed to Verify. It is stored in
	// the PendingStore and must not contain credentials.
	State []byte
}

// SignInChallenge describes the application step the client must complete.
type SignInChallenge struct {
	Name      string         `json:"name"`
	Payload   jsontext.Value `json:"payload,omitempty"`
	ExpiresAt time.Time      `json:"expires_at"`
}

// SignInChallengeResponse is the application's response to StepSignInChallenge.
type SignInChallengeResponse struct {
	// Response is the non-null JSON value supplied by the client.
	Response jsontext.Value
	// Browser provides the same optional browser proofs as the initial
	// SignInPassword call. Proofs are rechecked before they can affect MFA.
	Browser PasswordSignInOptions
}

func (SignInChallengeResponse) credential() {}

type signInChallengeState struct {
	Scope             organizationSignIn
	Name              string
	State             []byte
	Binding           credentialBinding
	RememberedDevice  string
	RecognizedBrowser string
	RequireMFA        bool
}

func (t *Tenant) beginSignInChallenge(ctx context.Context, verified verifiedPassword, opts PasswordSignInOptions, scope organizationSignIn, requireMFA bool) (*Result, error) {
	id, err := randomToken()
	if err != nil {
		return nil, err
	}
	policy := t.a.signInChallenge
	expires := t.a.now().Add(pendingTTL)
	input := t.signInChallengeAttempt(verified.id.ID, id, expires, scope.ID)
	challenge, err := policy.Begin(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("authent: beginning sign-in challenge: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if challenge == nil {
		return nil, nil
	}
	if !expires.After(t.a.now()) {
		return nil, reject(ErrUnauthenticated, CodeInvalidPending)
	}
	payload := challenge.Payload.Clone()
	if len(payload) != 0 && !payload.IsValid() {
		return nil, errors.New("authent: invalid sign-in challenge payload")
	}
	state, err := json.Marshal(signInChallengeState{
		Name: policy.Name, State: challenge.State, Scope: scope,
		Binding:           credentialBinding{AttemptID: id, Tag: t.credentialTag(verified, id)},
		RememberedDevice:  browserProofHash(opts.RememberedDeviceToken),
		RecognizedBrowser: browserProofHash(opts.BrowserRecognitionToken),
		RequireMFA:        requireMFA,
	})
	if err != nil {
		return nil, fmt.Errorf("authent: encoding sign-in challenge: %w", err)
	}
	token, err := t.putPending(ctx, signInChallengeKind, verified.id.ID, state, expires)
	if err != nil {
		return nil, err
	}
	return &Result{
		Next: StepSignInChallenge, Pending: token, Organization: scope.ID,
		Challenge: &SignInChallenge{Name: policy.Name, Payload: payload, ExpiresAt: expires},
	}, nil
}

func (t *Tenant) signInChallengeAttempt(subject, id string, expires time.Time, org string) SignInChallengeAttempt {
	return SignInChallengeAttempt{
		Organization:  org,
		SignInAttempt: SignInAttempt{Tenant: t.id, Subject: subject, Method: string(authn.MethodPassword)},
		ID:            id,
		ExpiresAt:     expires,
	}
}

func (t *Tenant) continueSignInChallenge(ctx context.Context, pending string, c SignInChallengeResponse, o *observation) (*Result, string, error) {
	policy := t.a.signInChallenge
	invalid := reject(ErrUnauthenticated, CodeInvalidPending)
	if policy == nil || !t.policy.passwordEnabled {
		return nil, "", invalid
	}
	if c.Response.Kind() == 'n' || !c.Response.IsValid() {
		return nil, "", reject(ErrInvalidInput, CodeInvalidRequest)
	}
	// Consume before calling application code so racing requests cannot
	// verify a response twice or produce more than one continuation.
	p, err := t.takePending(ctx, pending, signInChallengeKind)
	if err != nil {
		return nil, "", err
	}
	var state signInChallengeState
	if err := json.Unmarshal(p.Data, &state); err != nil {
		return nil, "", fmt.Errorf("authent: decoding sign-in challenge: %w", err)
	}
	if state.Name != policy.Name || state.Binding.AttemptID == "" || len(state.Binding.Tag) != sha256.Size {
		return nil, "", invalid
	}
	if err := t.checkCredentialBinding(ctx, p.Subject, state.Binding); err != nil {
		return nil, "", err
	}
	input := t.signInChallengeAttempt(p.Subject, state.Binding.AttemptID, p.ExpiresAt, state.Scope.ID)
	ok, err := policy.Verify(ctx, input, state.State, c.Response)
	if err != nil {
		return nil, "", fmt.Errorf("authent: verifying sign-in challenge: %w", err)
	}
	if !ok {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidSignInChallenge)
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if !p.ExpiresAt.After(t.a.now()) {
		return nil, "", invalid
	}
	if err := t.checkCredentialBinding(ctx, p.Subject, state.Binding); err != nil {
		return nil, "", err
	}
	recognition := matchingBrowserProof(c.Browser.BrowserRecognitionToken, state.RecognizedBrowser)
	device := matchingBrowserProof(c.Browser.RememberedDeviceToken, state.RememberedDevice)
	o.adaptiveMFA = t.assessAdaptiveMFA(ctx, p.Subject, recognition)
	return t.finishVerifiedSignIn(ctx, p.Subject, device, state.RequireMFA || o.adaptiveMFA.enforced(), &state.Binding, state.Scope)
}

type credentialBinding struct {
	AttemptID string
	Tag       []byte
}

// Use the stored password verifier as the MAC key. The pending state only
// contains the tag, which is specific to this attempt and account.
func (t *Tenant) credentialTag(p verifiedPassword, attemptID string) []byte {
	mac := hmac.New(sha256.New, []byte(p.hash))
	mac.Write(secretAAD(signInChallengeKind, t.id, p.id.ID, p.id.Email, attemptID))
	return mac.Sum(nil)
}

func (t *Tenant) checkCredentialBinding(ctx context.Context, subject string, binding credentialBinding) error {
	invalid := reject(ErrUnauthenticated, CodeInvalidPending)
	id, err := t.a.core.Identity(ctx, t.id, subject)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return invalid
	case err != nil:
		return fmt.Errorf("authent: loading sign-in challenge user: %w", err)
	case id.Disabled || (t.policy.verifiedEmail || t.requireVerifiedSession()) && !id.EmailVerified:
		return invalid
	}
	hash, err := t.a.core.Password(ctx, t.id, subject)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return invalid
	case err != nil:
		return fmt.Errorf("authent: loading sign-in challenge credential: %w", err)
	case !hmac.Equal(t.credentialTag(verifiedPassword{id: id, hash: hash}, binding.AttemptID), binding.Tag):
		return invalid
	}
	return nil
}

func browserProofHash(token string) string {
	if len(token) == 0 || len(token) > maxBrowserProofBytes {
		return ""
	}
	return pendingHash(token)
}

func matchingBrowserProof(token, hash string) string {
	if hash != "" && subtle.ConstantTimeCompare([]byte(browserProofHash(token)), []byte(hash)) == 1 {
		return token
	}
	return ""
}
