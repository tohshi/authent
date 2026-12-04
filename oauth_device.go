package authent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"time"

	"github.com/tohshi/authent/internal/core"
)

const (
	// deviceTTL is how long a user has to enter a device's code.
	deviceTTL = 10 * time.Minute
	// deviceInterval is the polling interval, in seconds, that a device
	// starts with; each slow_down adds as much.
	deviceInterval = 5
	// userCodeAlphabet has no vowels, so that codes spell no words, and
	// no characters that look alike (RFC 8628 section 6.1). Eight of
	// them give about 34 bits.
	userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	userCodeLength   = 8
)

// The states of a device authorization.
const (
	devicePending  = ""
	deviceApproved = "approved"
	deviceDenied   = "denied"
)

// deviceAuthorization is the stored state of a device authorization,
// keyed by the hash of its device code.
type deviceAuthorization struct {
	Request authorizationRequest
	Issuer  string
	// UserCode is the key of the user code's record.
	UserCode string
	Status   string   `json:",omitempty"`
	Session  *Session `json:",omitempty"`
	// Interval is the polling interval in seconds, and Polled when the
	// device last polled.
	Interval int64
	Polled   time.Time `json:",omitzero"`
}

// userCodeRecord leads from a user code to its device authorization.
type userCodeRecord struct {
	Device string
}

// DeviceAuthorization is the response of the device authorization
// endpoint (RFC 8628 section 3.2).
type DeviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// AuthorizeDevice starts a device authorization for a client, such as a
// CLI, that has GrantDeviceCode: the device shows the user code and
// verification URI, and polls the token endpoint with the device code
// until the user approves on another device. scope and resource are as
// in an authorization request. It fails with CodeMethodDisabled without
// TenantSettings.DeviceURL.
func (t *Tenant) AuthorizeDevice(ctx context.Context, client OAuthClientAuth, scope, resource string) (out *DeviceAuthorization, err error) {
	o := t.observe(OpAuthorizeDevice)
	defer func() { _ = o.done(ctx, "", err) }()

	if err := t.openID(); err != nil {
		return nil, err
	}
	if t.settings.DeviceURL == "" {
		return nil, reject(ErrNotFound, CodeMethodDisabled)
	}
	c, err := t.authenticateOAuthClient(ctx, client, "/device_authorization")
	if err != nil {
		return nil, err
	}
	if !c.allows(GrantDeviceCode) {
		return nil, oauthError(CodeUnauthorizedClient)
	}
	r := authorizationRequest{ClientID: c.ID, Revision: c.Revision, Audience: c.ID, ClientName: c.DisplayName}
	var resources []string
	if resource != "" {
		resources = []string{resource}
	}
	if failure := t.authorizeScopes(&r, c, scope, resources); failure != "" {
		return nil, oauthError(Code(failure))
	}
	deviceCode, err := randomToken()
	if err != nil {
		return nil, err
	}
	r.Device = pendingHash(deviceCode)
	expires := t.a.now().Add(t.policy.DeviceCodeTTL)
	// A code that another device has drawn fails to be written; draw
	// another.
	for range 3 {
		code, err := newUserCode()
		if err != nil {
			return nil, err
		}
		key := pendingHash(code)
		err = oauthWrite(ctx, t, core.OAuthRecord{Kind: "user_code", Key: key, ExpiresAt: expires}, userCodeRecord{Device: r.Device})
		if errors.Is(err, core.ErrOAuthChanged) {
			continue
		}
		if err != nil {
			return nil, err
		}
		d := deviceAuthorization{Request: r, Issuer: t.settings.Issuer, UserCode: key, Interval: deviceInterval}
		if err := oauthWrite(ctx, t, core.OAuthRecord{Kind: "device", Key: r.Device, ExpiresAt: expires}, d); err != nil {
			return nil, err
		}
		shown := code[:4] + "-" + code[4:]
		verify := t.deviceURL("")
		return &DeviceAuthorization{
			DeviceCode: deviceCode, UserCode: shown, VerificationURI: verify,
			VerificationURIComplete: verify + sep(verify) + "user_code=" + url.QueryEscape(shown),
			ExpiresIn:               int(t.policy.DeviceCodeTTL.Seconds()), Interval: deviceInterval,
		}, nil
	}
	return nil, errors.New("authent: no free user code")
}

func sep(u string) string {
	if strings.Contains(u, "?") {
		return "&"
	}
	return "?"
}

func newUserCode() (string, error) {
	var b strings.Builder
	n := big.NewInt(int64(len(userCodeAlphabet)))
	for range userCodeLength {
		i, err := rand.Int(rand.Reader, n)
		if err != nil {
			return "", err
		}
		b.WriteByte(userCodeAlphabet[i.Int64()])
	}
	return b.String(), nil
}

// normalizeUserCode returns a user code as it was issued, ignoring case,
// hyphens and spaces, or "" if it cannot be one.
func normalizeUserCode(raw string) string {
	if len(raw) > 32 {
		return ""
	}
	code := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(raw))
	if len(code) != userCodeLength || strings.Trim(code, userCodeAlphabet) != "" {
		return ""
	}
	return code
}

// deviceURL returns the absolute URL of the device page, with status as
// its "status" parameter if set.
func (t *Tenant) deviceURL(status string) string {
	page, _ := url.Parse(t.settings.DeviceURL)
	base, _ := url.Parse(t.settings.Issuer)
	u := base.ResolveReference(page)
	if status != "" {
		q := u.Query()
		q.Set("status", status)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// deviceResponse sends the browser back to the device page with the
// result of the approval: "approved", or an error such as
// "access_denied".
func (t *Tenant) deviceResponse(status string) *OAuthRedirect {
	out := &OAuthRedirect{URL: t.deviceURL(status)}
	if status != deviceApproved {
		out.code = Code(status)
	}
	return out
}

// VerifyUserCode begins the approval of the device whose user code the
// user entered on the device page, with the session of sessionToken if
// any. It continues as an authorization request does, through the login
// and consent pages, which a device always asks for, and back to the
// device page with a "status" parameter: "approved", or an error such as
// "access_denied". A code that is malformed, unknown, expired or already
// used fails with CodeInvalidUserCode.
func (t *Tenant) VerifyUserCode(ctx context.Context, sessionToken, userCode string) (out *OAuthRedirect, err error) {
	o := t.observe(OpVerifyUserCode)
	var subject string
	defer func() { o.oauthRedirect(ctx, out, subject, err) }()

	if err := t.openID(); err != nil {
		return nil, err
	}
	if t.settings.DeviceURL == "" {
		return nil, reject(ErrNotFound, CodeMethodDisabled)
	}
	invalid := reject(ErrInvalidInput, CodeInvalidUserCode)
	code := normalizeUserCode(userCode)
	if code == "" {
		return nil, invalid
	}
	row, err := t.a.core.OAuth(ctx, t.id, "user_code", pendingHash(code))
	if errors.Is(err, core.ErrNotFound) {
		return nil, invalid
	}
	if err != nil {
		return nil, err
	}
	var uc userCodeRecord
	if err := json.Unmarshal(row.Data, &uc); err != nil {
		return nil, err
	}
	_, d, err := t.loadDevice(ctx, uc.Device)
	if err != nil {
		return nil, err
	}
	if d.UserCode != row.Key {
		return nil, invalid
	}
	s, err := t.authorizationSession(ctx, sessionToken)
	if err != nil {
		return nil, err
	}
	r := d.Request
	if !t.satisfiesAuthorization(r, s) {
		if t.settings.LoginURL == "" {
			return t.authorizationResponse(r, "error", "login_required"), nil
		}
		var sid string
		if s != nil {
			sid = s.ID
		}
		return t.startInteraction(ctx, r, "login", "", sid, t.settings.LoginURL)
	}
	subject = s.Subject
	return t.afterAuthorizationLogin(ctx, r, s)
}

// loadDevice returns the pending device authorization with the given
// key, or fails with CodeInvalidUserCode.
func (t *Tenant) loadDevice(ctx context.Context, key string) (core.OAuthRecord, deviceAuthorization, error) {
	var d deviceAuthorization
	invalid := reject(ErrInvalidInput, CodeInvalidUserCode)
	row, err := t.a.core.OAuth(ctx, t.id, "device", key)
	if errors.Is(err, core.ErrNotFound) {
		return row, d, invalid
	}
	if err != nil {
		return row, d, err
	}
	if err := json.Unmarshal(row.Data, &d); err != nil {
		return row, d, err
	}
	if d.Issuer != t.settings.Issuer || d.Status != devicePending || !row.ExpiresAt.After(t.a.now()) {
		return row, d, invalid
	}
	return row, d, nil
}

// approveDevice records that the user of s approved the device of r. The
// user code can no longer be used.
func (t *Tenant) approveDevice(ctx context.Context, r authorizationRequest, s *Session) (*OAuthRedirect, error) {
	if err := t.decideDevice(ctx, r.Device, deviceApproved, s); err != nil {
		return nil, err
	}
	return t.deviceResponse(deviceApproved), nil
}

func (t *Tenant) denyDevice(ctx context.Context, key string) error {
	return t.decideDevice(ctx, key, deviceDenied, nil)
}

func (t *Tenant) decideDevice(ctx context.Context, key, status string, s *Session) error {
	var d deviceAuthorization
	for attempt := 0; ; attempt++ {
		var row core.OAuthRecord
		var err error
		row, d, err = t.loadDevice(ctx, key)
		if err != nil {
			return err
		}
		d.Status = status
		if s != nil {
			sess := grantSession(s)
			d.Session = &sess
		}
		writeCtx := ctx
		if s != nil && core.ConsentEvent(ctx) {
			writeCtx = core.WithDeviceConsent(ctx, s.Subject)
		}
		err = oauthWrite(writeCtx, t, row, d)
		if err == nil {
			break
		}
		// The device polled meanwhile; decide on what it wrote.
		if !errors.Is(err, core.ErrOAuthChanged) || attempt == 4 {
			return keyChange(err)
		}
	}
	code, err := t.a.core.OAuth(ctx, t.id, "user_code", d.UserCode)
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return t.deleteGrant(ctx, code)
}

// exchangeDeviceCode answers the polls of a device (RFC 8628 section
// 3.4): with tokens once the user approved, and otherwise with
// authorization_pending, slow_down for a device that polls too often,
// access_denied or expired_token.
func (t *Tenant) exchangeDeviceCode(ctx context.Context, c registeredClient, in OAuthTokenRequest) (*OAuthTokens, error) {
	if len(in.DeviceCode) != 43 {
		return nil, oauthError(CodeInvalidGrant)
	}
	row, err := t.a.core.OAuth(ctx, t.id, "device", pendingHash(in.DeviceCode))
	if errors.Is(err, core.ErrNotFound) {
		return nil, oauthError(CodeInvalidGrant)
	}
	if err != nil {
		return nil, err
	}
	var d deviceAuthorization
	if err := json.Unmarshal(row.Data, &d); err != nil {
		return nil, err
	}
	r := d.Request
	if d.Issuer != t.settings.Issuer || r.ClientID != c.ID || r.Revision != c.Revision {
		return nil, oauthError(CodeInvalidGrant)
	}
	now := t.a.now()
	if !row.ExpiresAt.After(now) {
		return nil, oauthError(CodeExpiredToken)
	}
	switch d.Status {
	case deviceDenied:
		if err := t.deleteGrant(ctx, row); err != nil {
			return nil, err
		}
		return nil, oauthError(CodeAccessDenied)
	case deviceApproved:
		if err := t.validateTokenResource(r, in.Resource); err != nil {
			return nil, err
		}
		// The device code is used once: whichever poll deletes it gets
		// the tokens.
		used := row
		used.Data = nil
		if err := t.a.core.WriteOAuth(ctx, t.id, used); err != nil {
			return nil, invalidGrantWrite(err)
		}
		if d.Session == nil {
			return nil, oauthError(CodeInvalidGrant)
		}
		out, _, err := t.issueGrant(ctx, c, oauthCode{Request: r, Session: *d.Session, Issuer: d.Issuer}, in.jkt)
		return out, err
	}
	code := CodeAuthorizationPending
	if !d.Polled.IsZero() && now.Sub(d.Polled) < time.Duration(d.Interval)*time.Second {
		code = CodeSlowDown
		d.Interval += deviceInterval
	}
	d.Polled = now
	if err := oauthWrite(ctx, t, row, d); err != nil && !errors.Is(err, core.ErrOAuthChanged) {
		return nil, err
	}
	return nil, oauthError(code)
}
