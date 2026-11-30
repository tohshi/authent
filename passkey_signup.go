package authent

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/webauthn"
)

const passkeySignUpKind = "passkey_sign_up"

// BeginPasskeySignUp starts passkey registration after verifying the
// sign-up email. It requires no session and creates no account yet.
func (t *Tenant) BeginPasskeySignUp(ctx context.Context, proof EmailProof) (*PasskeyRegistration, error) {
	o := t.observe(OpBeginPasskeyRegistration)
	res, err := t.beginPasskeySignUp(ctx, proof)
	return res, o.done(ctx, "", err)
}

func (t *Tenant) beginPasskeySignUp(ctx context.Context, proof EmailProof) (*PasskeyRegistration, error) {
	if t.rp == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	state, err := t.takeEmailProof(ctx, proof, EmailPasskeySignUp)
	if err != nil {
		return nil, err
	}
	handle, err := webauthn.NewUserHandle()
	if err != nil {
		return nil, err
	}
	// The final account ID may come from an application hook or a database.
	// This ceremony subject is replaced when the credential is stored.
	opts, challenge, err := t.rp.BeginRegistration(webauthn.User{
		Subject: state.Email, Handle: handle, Name: state.Email, DisplayName: state.Email,
	}, nil)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(challenge)
	if err != nil {
		return nil, err
	}
	pending, err := t.putPending(ctx, passkeySignUpKind, state.Email, raw, challenge.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return &PasskeyRegistration{Pending: pending, Options: opts}, nil
}

// FinishPasskeySignUp verifies the new passkey and creates a verified
// account with that passkey as its only credential, then signs it in.
func (t *Tenant) FinishPasskeySignUp(ctx context.Context, pending string, response []byte, name string) (*Result, error) {
	o := t.observe(OpSignUp)
	res, subject, err := t.finishPasskeySignUp(ctx, pending, response, name)
	return res, o.result(ctx, res, subject, err)
}

func (t *Tenant) finishPasskeySignUp(ctx context.Context, pending string, response []byte, name string) (*Result, string, error) {
	if err := t.emailAvailable(); err != nil {
		return nil, "", err
	}
	if t.rp == nil {
		return nil, "", reject(ErrInvalidInput, CodeMethodDisabled)
	}
	if err := checkPasskeyName(name); err != nil {
		return nil, "", err
	}
	p, err := t.takePending(ctx, pending, passkeySignUpKind)
	if err != nil {
		return nil, "", err
	}
	var challenge webauthn.Challenge
	if err := json.Unmarshal(p.Data, &challenge); err != nil {
		return nil, "", err
	}
	if p.Subject != challenge.Subject {
		return nil, "", reject(ErrUnauthenticated, CodeInvalidPending)
	}
	reg, err := t.rp.FinishRegistration(ctx, challenge, response)
	switch {
	case errors.Is(err, webauthn.ErrCredentialExists):
		return nil, "", reject(ErrConflict, CodeFactorAlreadyEnrolled)
	case errors.Is(err, webauthn.ErrVerificationFailed):
		return nil, "", reject(ErrUnauthenticated, CodeInvalidCredentials)
	case err != nil:
		return nil, "", err
	}
	reg.Credential.Name, reg.Credential.CreatedAt = name, t.a.now()
	return t.createPasswordless(ctx, p.Subject, &reg.Credential, authn.MethodWebAuthn)
}
