package core

import (
	"context"
	"errors"
	"time"
)

var ErrOAuthChanged = errors.New("authent: OAuth record changed")

// OAuthRecord is a tenant-owned row. Data is encoded by the flow that owns
// Kind. Subject is immutable and, when set, the row is deleted with the user.
type OAuthRecord struct {
	Kind, Key, Subject string
	Version            int64
	ExpiresAt          time.Time
	Data               []byte
}

type OAuthStore interface {
	OAuth(ctx context.Context, tenant, kind, key string) (OAuthRecord, error)
	// WriteOAuth compares the stored version with r.Version. Zero creates a
	// row; nil Data deletes it. A successful write increments the version.
	WriteOAuth(ctx context.Context, tenant string, r OAuthRecord) error
	// OAuthBySubject returns the records of kind that belong to subject,
	// expired ones included.
	OAuthBySubject(ctx context.Context, tenant, kind, subject string) ([]OAuthRecord, error)
}

type oauthExpectedDataKey struct{}

// WithOAuthExpectedData also compares the record payload on a write, so a
// deletion and reinsertion with the same version cannot pass the comparison.
func WithOAuthExpectedData(ctx context.Context, data []byte) context.Context {
	return context.WithValue(ctx, oauthExpectedDataKey{}, data)
}

func OAuthExpectedData(ctx context.Context) []byte {
	if data, ok := ctx.Value(oauthExpectedDataKey{}).([]byte); ok {
		return data
	}
	return ProviderTokenChangeFrom(ctx).Expected
}

type oauthOnDeleteKey struct{}

// WithOAuthOnDelete saves a subjectless outbox record in the transaction
// that deletes an identity.
func WithOAuthOnDelete(ctx context.Context, record OAuthRecord) context.Context {
	return context.WithValue(ctx, oauthOnDeleteKey{}, record)
}

func OAuthOnDelete(ctx context.Context) (OAuthRecord, bool) {
	record, ok := ctx.Value(oauthOnDeleteKey{}).(OAuthRecord)
	return record, ok
}
