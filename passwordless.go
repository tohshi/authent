package authent

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/webauthn"
	"github.com/tohshi/authent/store"
)

// EmailPurpose distinguishes sign-in, email account creation and passkey account creation.
const (
	emailProofAttempts   = 5
	emailAddressAttempts = 25
)

type EmailPurpose string

const (
	EmailSignIn        EmailPurpose = "sign_in"
	EmailSignUp        EmailPurpose = "sign_up"
	EmailPasskeySignUp EmailPurpose = "passkey_sign_up"
)

// EmailDelivery chooses a typed code or a magic link.
type EmailDelivery string

const (
	EmailCode EmailDelivery = "code"
	EmailLink EmailDelivery = "link"
)

// EmailProof is the secret kept by the initiating client and the proof
// delivered separately to the recipient's email address.
type EmailProof struct {
	Pending string
	Proof   string
}

// EmailFlow is returned to the client initiating an email flow. Keep
// Pending private and on that client until it submits its proof.
type EmailFlow struct {
	Pending   string    `json:"pending"`
	ExpiresAt time.Time `json:"expires_at"`
}

const emailFlowKind = "email_proof"

type emailFlowState struct {
	Email   string
	Purpose EmailPurpose
	Digest  string
}

func (t *Tenant) emailAvailable() error {
	if err := t.usable(); err != nil {
		return err
	}
	if !t.settings.Passwordless || t.a.mailer == nil || t.a.pending == nil {
		return reject(ErrInvalidInput, CodeMethodDisabled)
	}
	return nil
}

// StartEmail sends a code or magic link for purpose. Sign-in sends mail
// only to verified, enabled accounts without passkeys. Every valid
// address receives the same response shape. See Mailer.
func (t *Tenant) StartEmail(ctx context.Context, email string, purpose EmailPurpose, delivery EmailDelivery) (*EmailFlow, error) {
	o := t.observe(OpStartEmail)
	out, err := t.startEmail(ctx, email, purpose, delivery)
	return out, hideMailError(ctx, o, "", err)
}

func (t *Tenant) startEmail(ctx context.Context, email string, purpose EmailPurpose, delivery EmailDelivery) (*EmailFlow, error) {
	if err := t.emailAvailable(); err != nil {
		return nil, err
	}
	switch purpose {
	case EmailSignIn, EmailSignUp:
	case EmailPasskeySignUp:
		if t.rp == nil {
			return nil, reject(ErrInvalidInput, CodeMethodDisabled)
		}
	default:
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	var proof string
	var err error
	var kind MailKind
	switch delivery {
	case EmailCode:
		n, e := rand.Int(rand.Reader, big.NewInt(100_000_000))
		if e != nil {
			return nil, e
		}
		proof, kind = fmt.Sprintf("%08d", n.Int64()), MailEmailCode
	case EmailLink:
		proof, err = randomToken()
		kind = MailMagicLink
		if err != nil {
			return nil, err
		}
	default:
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	email, err = NormalizeEmail(email)
	if err != nil {
		return nil, err
	}
	pending, err := randomToken()
	if err != nil {
		return nil, err
	}
	expires := t.a.now().Add(t.policy.EmailProofTTL)
	digest := emailProofDigest(pending, proof)
	data, err := json.Marshal(emailFlowState{Email: email, Purpose: purpose, Digest: digest})
	if err != nil {
		return nil, err
	}
	if err := t.a.pending.PutPending(ctx, t.id, pendingHash(pending), store.Pending{Kind: emailFlowKind, Data: data, ExpiresAt: expires}); err != nil {
		return nil, err
	}
	out := &EmailFlow{Pending: pending, ExpiresAt: expires}
	if purpose == EmailSignIn {
		id, err := t.a.core.IdentityByEmail(ctx, t.id, email)
		switch {
		case errors.Is(err, core.ErrNotFound):
			return out, nil
		case err != nil:
			return nil, err
		case id.Disabled || !id.EmailVerified:
			return out, nil
		}
		passkeys, err := t.a.core.ListPasskeys(ctx, t.id, id.ID)
		if err != nil || len(passkeys) != 0 && boolOverride(t.policy.PasskeyEnabled, true) {
			return out, err
		}
		if err := t.a.core.IssueToken(ctx, t.id, id.ID, emailFlowKind, digest, expires); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				return out, nil
			}
			return nil, err
		}
	}
	return out, t.sendMail(ctx, Mail{Tenant: t.id, To: email, Kind: kind, Token: proof, ExpiresAt: expires, Purpose: purpose})
}

func emailProofDigest(pending, proof string) string {
	mac := hmac.New(sha256.New, []byte(pending))
	mac.Write([]byte(proof))
	return hex.EncodeToString(mac.Sum(nil))
}

// takeEmailProof reserves every attempt before comparing the proof. Only
// one of two correct submissions racing to consume the pending can win.
func (t *Tenant) takeEmailProof(ctx context.Context, in EmailProof, purpose EmailPurpose) (emailFlowState, error) {
	var state emailFlowState
	if err := t.emailAvailable(); err != nil {
		return state, err
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidFlowToken)
	if len(in.Pending) != 43 {
		return state, invalid
	}
	key := pendingHash(in.Pending)
	p, err := t.a.pending.PeekPending(ctx, t.id, key)
	now := t.a.now()
	switch {
	case errors.Is(err, store.ErrNotFound):
		return state, invalid
	case err != nil:
		return state, err
	case p.Kind != emailFlowKind || !p.ExpiresAt.After(now):
		return state, invalid
	}
	if err := json.Unmarshal(p.Data, &state); err != nil {
		return state, err
	}
	if state.Purpose != purpose {
		return state, invalid
	}
	attempts, err := t.a.core.IncrementAttempt(ctx, t.id, pendingHash("email-proof:"+key), now, core.AttemptWindow{ID: core.NewUUIDv7(), ExpiresAt: p.ExpiresAt})
	if err != nil {
		return state, err
	}
	if attempts.Count > int64(t.policy.EmailProofAttempts) {
		return state, invalid
	}
	n, err := t.a.counters.Increment(ctx, t.id, "email-account:"+pendingHash(state.Email), t.policy.EmailAddressWindow)
	if err != nil {
		return state, err
	}
	if n > int64(t.policy.EmailAddressAttempts) {
		return state, reject(ErrRateLimited, CodeRateLimited)
	}
	if (len(in.Proof) != 8 && len(in.Proof) != 43) || !hmac.Equal([]byte(state.Digest), []byte(emailProofDigest(in.Pending, in.Proof))) {
		return state, invalid
	}
	_, err = t.takePending(ctx, in.Pending, emailFlowKind)
	if CodeOf(err) == CodeInvalidPending {
		return state, invalid
	}
	return state, err
}

// SignInEmail verifies an email proof for an existing account.
func (t *Tenant) SignInEmail(ctx context.Context, proof EmailProof) (*Result, error) {
	o := t.observe(OpSignIn)
	res, subject, err := t.signInEmail(ctx, proof)
	return res, o.signInResult(ctx, res, subject, err)
}

func (t *Tenant) signInEmail(ctx context.Context, proof EmailProof) (*Result, string, error) {
	state, err := t.takeEmailProof(ctx, proof, EmailSignIn)
	if err != nil {
		return nil, "", err
	}
	id, err := t.a.core.ConsumeToken(ctx, t.id, state.Digest, emailFlowKind, t.a.now())
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil, "", reject(ErrUnauthenticated, CodeInvalidFlowToken)
	case err != nil:
		return nil, "", err
	case id.Email != state.Email:
		return nil, "", reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	passkeys, err := t.a.core.ListPasskeys(ctx, t.id, id.ID)
	if err != nil {
		return nil, "", err
	}
	if len(passkeys) != 0 && boolOverride(t.policy.PasskeyEnabled, true) {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidFlowToken)
	}
	if err := t.beforeSignIn(ctx, id.ID, authn.MethodEmail); err != nil {
		return nil, "", err
	}
	mfa, err := t.secondFactorResult(ctx, id.ID, mfaState{Method: authn.MethodEmail})
	if mfa != nil || err != nil {
		return mfa, id.ID, err
	}
	res, err := t.issue(ctx, id.ID, authn.MethodEmail)
	return res, id.ID, err
}

// SignUpEmail creates a verified account from a sign-up proof.
func (t *Tenant) SignUpEmail(ctx context.Context, proof EmailProof) (*Result, error) {
	o := t.observe(OpSignUp)
	state, err := t.takeEmailProof(ctx, proof, EmailSignUp)
	if err != nil {
		return nil, o.done(ctx, "", err)
	}
	res, subject, err := t.createPasswordless(ctx, state.Email, nil, authn.MethodEmail)
	return res, o.result(ctx, res, subject, err)
}

func (t *Tenant) createPasswordless(ctx context.Context, email string, passkey *webauthn.Credential, method authn.Method) (*Result, string, error) {
	if !t.allowSignUp(ctx, email, true) {
		return nil, "", reject(ErrForbidden, CodeForbidden)
	}
	id, err := t.a.core.CreateIdentity(ctx, t.id, core.NewIdentity{Email: email, EmailVerified: true, Passkey: passkey}, "", t.a.coreHooks())
	switch {
	case errors.Is(err, core.ErrExists):
		return nil, "", reject(ErrConflict, CodeAccountExists)
	case err != nil:
		return nil, "", err
	}
	if err := t.sessions.RevokeAll(ctx, id.ID); err != nil {
		return nil, "", err
	}
	if err := t.beforeSignIn(ctx, id.ID, method); err != nil {
		return nil, "", err
	}
	if t.policy.requireMFA && method == authn.MethodEmail {
		res, err := t.requireEnrollment(ctx, id.ID, mfaState{})
		return res, id.ID, err
	}
	res, err := t.issue(ctx, id.ID, method)
	return res, id.ID, err
}
