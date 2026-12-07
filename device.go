package authent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/session"
)

const rememberedDeviceTTL = 30 * 24 * time.Hour

const rememberedDevicePurpose = "remember_device"

const maxBrowserProofBytes = 128

// RememberDevice issues a device token after recent password and
// second-factor authentication. It expires after the tenant lifetime and is
// revoked with the originating session or by revoking all sessions.
func (t *Tenant) RememberDevice(ctx context.Context, sessionToken string) (token string, expiresAt time.Time, err error) {
	if !t.settings.RememberDevice || len(t.a.deviceKey) == 0 || t.policy.requireMFA {
		return "", time.Time{}, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	return t.browserToken(ctx, sessionToken, rememberedDevicePurpose)
}

func (t *Tenant) browserToken(ctx context.Context, sessionToken, purpose string) (string, time.Time, error) {
	_, s, err := t.recentSessionState(ctx, sessionToken, ReauthenticateRememberDevice)
	if err != nil {
		return "", time.Time{}, err
	}
	factors := s.Factors()
	hasPassword := slices.ContainsFunc(factors, func(f session.Factor) bool { return f.Method == authn.MethodPassword })
	hasSecond := slices.ContainsFunc(factors, func(f session.Factor) bool {
		return t.reauthenticationFactorAllowed(f) && slices.Contains(secondFactors, f.Method)
	})
	if !hasPassword || !hasSecond {
		return "", time.Time{}, reject(ErrForbidden, CodeReauthenticationRequired)
	}
	expiresAt, err := t.sessions.Remember(ctx, s, t.a.now().Add(t.policy.RememberedDeviceTTL).Truncate(time.Second))
	if errors.Is(err, session.ErrInvalidSession) {
		return "", time.Time{}, reject(ErrUnauthenticated, CodeInvalidSession)
	}
	if err != nil {
		return "", time.Time{}, err
	}
	payload := s.ID() + "." + strconv.FormatInt(expiresAt.Unix(), 10)
	return payload + "." + base64.RawURLEncoding.EncodeToString(t.browserMAC(purpose, payload)), expiresAt, nil
}

func (t *Tenant) browserMAC(purpose, payload string) []byte {
	mac := hmac.New(sha256.New, t.a.deviceKey)
	mac.Write(secretAAD(purpose, t.id, payload))
	return mac.Sum(nil)
}

func (t *Tenant) deviceTrusted(ctx context.Context, subject, token string) (bool, error) {
	if !t.settings.RememberDevice || len(t.a.deviceKey) == 0 {
		return false, nil
	}
	return t.browserTokenValid(ctx, subject, token, rememberedDevicePurpose)
}

func (t *Tenant) browserTokenValid(ctx context.Context, subject, token, purpose string) (bool, error) {
	if len(token) > maxBrowserProofBytes {
		return false, nil
	}
	id, rest, ok := strings.Cut(token, ".")
	if !ok {
		return false, nil
	}
	// The signed payload is the session ID followed by the expiry. Find
	// the second delimiter without accepting a third in the signature.
	exp, sig, ok := strings.Cut(rest, ".")
	if !ok {
		return false, nil
	}
	expiry, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || expiry <= t.a.now().Unix() {
		return false, nil
	}
	proof, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(proof, t.browserMAC(purpose, id+"."+exp)) {
		return false, nil
	}
	return t.sessions.DeviceTrusted(ctx, subject, id)
}
