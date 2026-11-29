package oidc

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/oauth2"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/jwt"
	"github.com/tohshi/authent/internal/observe"
)

// ErrRefreshRejected means the provider rejected the refresh token, for
// example because it expired, was revoked or was already rotated; the
// user has to log in again. It wraps authn.ErrUnauthenticated.
var ErrRefreshRejected = fmt.Errorf("oidc: refresh rejected: %w", authn.ErrUnauthenticated)

// Refresh obtains new tokens with prev's refresh token (OpenID Connect
// Core §12). The client authenticates as in Exchange, including with
// private_key_jwt, and with Config.DPoP the request carries a proof and a
// Bearer access token is refused. prev is the Result of Exchange or of an
// earlier Refresh. Store the returned Result in its place: the provider
// may have rotated the refresh token.
//
// A new ID token in the response is verified like the one from Exchange,
// and must describe the same authentication as prev's (§12.2): the same
// "iss", "sub", "aud" and "azp", the same "auth_time" if it has one, and
// the same "nonce" if it has one. Without a new ID token, the result
// keeps prev's.
//
// A refresh rejected with an OAuth error response (a 400 or 401 with an
// error code such as invalid_grant) wraps ErrRefreshRejected. Network
// errors and other statuses, such as 408, 429 or 5xx, do not wrap
// authn.ErrUnauthenticated.
func (c *Client) Refresh(ctx context.Context, prev *Result) (*Result, error) {
	start := observe.Start(c.observer)
	res, err := c.refresh(ctx, prev)
	c.observeResult(ctx, start, res, err)
	return res, err
}

func (c *Client) refresh(ctx context.Context, prev *Result) (*Result, error) {
	if prev == nil || prev.Token == nil || prev.Token.RefreshToken == "" {
		return nil, errors.New("oidc: refresh: no refresh token")
	}
	if prev.IDToken == nil {
		return nil, errors.New("oidc: refresh: the previous ID token is required")
	}
	src := c.oauth.TokenSource(context.WithValue(ctx, oauth2.HTTPClient, c.client),
		&oauth2.Token{RefreshToken: prev.Token.RefreshToken})
	tok, err := src.Token()
	if err != nil {
		if tokenRejected(err) {
			return nil, fmt.Errorf("%w: %w", ErrRefreshRejected, err)
		}
		return nil, fmt.Errorf("oidc: refresh: %w", err)
	}
	if err := c.checkTokenType(tok); err != nil {
		return nil, err
	}

	res := &Result{Principal: prev.Principal, IDToken: prev.IDToken, RawIDToken: prev.RawIDToken, Token: tok}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return res, nil
	}
	claims, header, err := c.idTokenVerifier.VerifyWithHeader(ctx, raw)
	if err != nil {
		return nil, err
	}
	if err := c.checkIDToken(claims, header, tok.AccessToken); err != nil {
		return nil, err
	}
	if err := checkRefreshedIDToken(prev.IDToken, claims); err != nil {
		return nil, err
	}
	if res.Principal, err = jwt.PrincipalFromClaims(claims, authn.MethodOIDC); err != nil {
		return nil, err
	}
	res.IDToken, res.RawIDToken = claims, raw
	return res, nil
}

func checkRefreshedIDToken(prev, next *jwt.Claims) error {
	mismatch := func(claim string) error {
		return fmt.Errorf("%w: refreshed %s differs from the original", ErrInvalidIDToken, claim)
	}
	if next.Issuer != prev.Issuer {
		return mismatch("iss")
	}
	if next.Subject != prev.Subject {
		return mismatch("sub")
	}
	if !sameSet(next.Audience, prev.Audience) {
		return mismatch("aud")
	}
	prevAzp, prevHasAzp := prev.Extra["azp"].(string)
	nextAzp, nextHasAzp := next.Extra["azp"].(string)
	if _, present := next.Extra["azp"]; present != prevHasAzp || nextHasAzp != prevHasAzp || nextAzp != prevAzp {
		return mismatch("azp")
	}
	if nonce, present := next.Extra["nonce"]; present {
		got, _ := nonce.(string)
		want, _ := prev.Extra["nonce"].(string)
		if got == "" || got != want {
			return mismatch("nonce")
		}
	}
	nextAuth, err := next.AuthTime()
	if err != nil {
		return err
	}
	if !nextAuth.IsZero() {
		if prevAuth, err := prev.AuthTime(); err != nil || !nextAuth.Equal(prevAuth) {
			return mismatch("auth_time")
		}
	}
	return nil
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}
