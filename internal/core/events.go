package core

import (
	"context"
	"time"
)

// AccountEventType names an auditable account change or sign-in result.
type AccountEventType string

const (
	AccountSignInSucceeded AccountEventType = "sign_in_succeeded"
	AccountSignInFailed    AccountEventType = "sign_in_failed"
	AccountSignedUp        AccountEventType = "signed_up"
	AccountPasswordChanged AccountEventType = "password_changed"
	AccountEmailChanged    AccountEventType = "email_changed"
	AccountEmailVerified   AccountEventType = "email_verified"
	AccountFactorsChanged  AccountEventType = "factors_changed"
	AccountSessionRevoked  AccountEventType = "session_revoked"
	AccountUserDisabled    AccountEventType = "user_disabled"
	AccountUserEnabled     AccountEventType = "user_enabled"
	AccountUserDeleted     AccountEventType = "user_deleted"
	AccountOAuthConsented  AccountEventType = "oauth_consented"
	AccountOAuthRevoked    AccountEventType = "oauth_revoked"
)

// AccountEvent is a pending record in the SQL account event outbox.
type AccountEvent struct {
	ID         string
	Tenant     string
	Type       AccountEventType
	OccurredAt time.Time
	// Subject is the account ID. It is empty on failed sign-ins.
	Subject string
	// Code is the reason for a failed sign-in, when available.
	Code      string
	IP        string
	UserAgent string
}

type AccountEventStore interface {
	RecordAccountEvent(ctx context.Context, tenant, subject string, kind AccountEventType, code string) error
}

type sessionEventKey struct{}

// WithSessionEvent marks a session write as originating from a flow
// that issues or revokes sessions. Session rotations and cleanup have
// no marker.
func WithSessionEvent(ctx context.Context, kind AccountEventType) context.Context {
	return context.WithValue(ctx, sessionEventKey{}, kind)
}

func SessionEvent(ctx context.Context) AccountEventType {
	kind, _ := ctx.Value(sessionEventKey{}).(AccountEventType)
	return kind
}

type consentEventKey struct{}

// WithConsentEvent marks the code issued by explicit consent for a
// client whose consent is never remembered.
func WithConsentEvent(ctx context.Context) context.Context {
	return context.WithValue(ctx, consentEventKey{}, true)
}

func ConsentEvent(ctx context.Context) bool {
	approved, _ := ctx.Value(consentEventKey{}).(bool)
	return approved
}

type deviceConsentKey struct{}

func WithDeviceConsent(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, deviceConsentKey{}, subject)
}

func DeviceConsent(ctx context.Context) string {
	subject, _ := ctx.Value(deviceConsentKey{}).(string)
	return subject
}

type rehashKey struct{}

func WithPasswordRehash(ctx context.Context) context.Context {
	return context.WithValue(ctx, rehashKey{}, true)
}

func PasswordRehash(ctx context.Context) bool {
	rehash, _ := ctx.Value(rehashKey{}).(bool)
	return rehash
}
