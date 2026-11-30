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
