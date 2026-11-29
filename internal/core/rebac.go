package core

import (
	"context"
	"maps"
	"slices"

	"github.com/tohshi/authent/internal/rebac"
)

// UserType is the schema type that represents authent identities.
const UserType = "user"

// RelationshipStore is a tenant-bound store of tuples and their history.
// Writes must verify that every concrete user they reference exists in the
// tenant and serialize that check with DeleteIdentity.
type RelationshipStore interface {
	rebac.TupleStore
	Prune(ctx context.Context, before rebac.Revision) error
}

// RelationshipUsers returns the distinct user IDs in tuples in lock order.
func RelationshipUsers(tuples []rebac.Tuple) []string {
	ids := make(map[string]struct{})
	for _, t := range tuples {
		if t.Object.Type == UserType {
			ids[t.Object.ID] = struct{}{}
		}
		if o := t.Subject.Object; o.Type == UserType && o.ID != rebac.Wildcard {
			ids[o.ID] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(ids))
}
