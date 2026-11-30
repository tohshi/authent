package core

import (
	"context"
	"errors"
	"time"
)

// SCIMConnection connects the directory of an organization, which
// provisions users and groups with SCIM. TokenHash is the hash of its
// bearer token.
type SCIMConnection struct {
	ID           string
	Organization string
	TokenHash    string
	// Settings are encoded by authent.
	Settings  []byte
	CreatedAt time.Time
}

// The types of SCIMResource.
const (
	SCIMUser  = "User"
	SCIMGroup = "Group"
)

// SCIMResource is a user or group that a connection provisioned. The ID
// of a user is the ID of its identity, which a connection provisions at
// most once.
type SCIMResource struct {
	Connection string
	Type       string
	ID         string
	ExternalID string
	// Name is the userName of a user, or the displayName of a group, in
	// the form that filters compare.
	Name string
	// Data holds the other attributes, encoded by authent.
	Data []byte
	// Version counts the writes of the resource, starting at 1.
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ErrChanged is returned when a resource changed since it was read.
var ErrChanged = errors.New("authent: changed concurrently")

// SCIMFilter selects resources by exact Name or ExternalID; empty fields
// match anything.
type SCIMFilter struct {
	Name       string
	ExternalID string
}

// SCIMStore keeps SCIM connections and the resources they provision.
type SCIMStore interface {
	// CreateSCIMConnection stores c. It returns ErrNotFound if its
	// organization does not exist, and ErrExists if the tenant has a
	// connection with the same ID or token hash.
	CreateSCIMConnection(ctx context.Context, tenant string, c SCIMConnection) error
	// SCIMConnection returns connection id or ErrNotFound.
	SCIMConnection(ctx context.Context, tenant, id string) (SCIMConnection, error)
	// SCIMConnectionByToken returns the connection whose token hash is
	// hash, or ErrNotFound.
	SCIMConnectionByToken(ctx context.Context, tenant, hash string) (SCIMConnection, error)
	// SCIMConnections returns the connections of organization org, oldest
	// first.
	SCIMConnections(ctx context.Context, tenant, org string) ([]SCIMConnection, error)
	// UpdateSCIMConnection replaces the token hash and settings of the
	// connection with the ID of c, or returns ErrNotFound.
	UpdateSCIMConnection(ctx context.Context, tenant string, c SCIMConnection) error
	// DeleteSCIMConnection deletes a connection and its resources, or
	// returns ErrNotFound.
	DeleteSCIMConnection(ctx context.Context, tenant, id string) error
	// PutSCIMResource creates r if r.Version is 0, or replaces the
	// resource of its connection with its type and ID if that has
	// r.Version, keeping its CreatedAt. It returns the new version. It
	// returns ErrExists if r.Version is 0 and the resource exists,
	// ErrChanged if it does not have r.Version, and ErrNotFound if the
	// connection does not exist, or if r is a user whose identity does
	// not exist.
	PutSCIMResource(ctx context.Context, tenant string, r SCIMResource) (int64, error)
	// SCIMResource returns a resource or ErrNotFound.
	SCIMResource(ctx context.Context, tenant, conn, typ, id string) (SCIMResource, error)
	// SCIMResources returns the resources of conn and typ that match f,
	// in byte order of their IDs, skipping offset of them and returning
	// at most limit, and how many match in total.
	SCIMResources(ctx context.Context, tenant, conn, typ string, f SCIMFilter, offset, limit int) ([]SCIMResource, int, error)
	// DeleteSCIMResource deletes a resource or returns ErrNotFound.
	DeleteSCIMResource(ctx context.Context, tenant, conn, typ, id string) error
}
