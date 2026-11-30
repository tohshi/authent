package authent

import (
	"context"
	"errors"
	"fmt"
	"iter"

	"github.com/tohshi/authent/internal/core"
	engine "github.com/tohshi/authent/internal/rebac"
	"github.com/tohshi/authent/rebac"
)

// Check reports whether the signed-in user has permission on object.
// Pass the session just loaded by Tenant.Session or authhttp. A missing,
// expired, or foreign session, or one whose user is deleted or disabled,
// fails with ErrUnauthenticated. An ordinary denial returns false, nil.
func (t *Tenant) Check(ctx context.Context, s *Session, permission string, object rebac.Object, opts ...rebac.QueryOption) (bool, error) {
	o := t.observe(OpCheckPermission)
	allowed, err := t.checkPermission(ctx, s, permission, object, opts)
	switch {
	case err != nil:
		return false, o.done(ctx, "", err)
	case !allowed:
		_ = o.done(ctx, "", reject(ErrForbidden, CodeForbidden))
		return false, nil
	default:
		return true, o.done(ctx, s.Subject, nil)
	}
}

func (t *Tenant) checkPermission(ctx context.Context, s *Session, permission string, object rebac.Object, opts []rebac.QueryOption) (bool, error) {
	if err := t.usable(); err != nil {
		return false, err
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidSession)
	if s == nil || s.Tenant != t.id || s.ID == "" || s.Subject == "" || !t.a.now().Before(s.ExpiresAt) {
		return false, invalid
	}
	current := *s
	if !t.applySessionPolicy(&current) {
		return false, invalid
	}
	e := t.relationships.engine
	if e == nil {
		return false, reject(ErrForbidden, CodeForbidden)
	}
	u, err := t.a.core.Identity(ctx, t.id, s.Subject)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return false, invalid
	case err != nil:
		return false, fmt.Errorf("authent: loading user for permission check: %w", err)
	case u.Disabled || u.ID != s.Subject || t.requireVerifiedSession() && !u.EmailVerified:
		return false, invalid
	}
	if t.policy.orgs != nil {
		return t.checkWithPolicies(ctx, &current, u.ID, permission, object, opts)
	}
	return e.Check(ctx, object, permission, rebac.Sub(core.UserType, u.ID), opts...)
}

// Relationships manages and queries the relationships of a tenant.
// These methods are for trusted application code. They take explicit
// subjects for graph queries. Use Tenant.Check to authorize a session.
type Relationships struct {
	engine *engine.Engine
	store  core.RelationshipStore
}

var errNoReBAC = errors.New("authent: Config.ReBAC is not set")

func (t *Tenant) newRelationships() (Relationships, error) {
	s := t.a.core.Relationships(t.id)
	var tuples engine.TupleStore = s
	if t.a.orgs != nil && t.policy.orgs == nil {
		tuples = withoutOrganizations{s}
	}
	e, err := engine.NewEngine(t.a.schema, tuples)
	if err != nil {
		return Relationships{}, fmt.Errorf("authent: initializing relationships: %w", err)
	}
	return Relationships{e, s}, nil
}

// withoutOrganizations keeps organization tuples out of authorization
// queries while the capability is disabled. The stored graph is retained.
type withoutOrganizations struct{ engine.TupleStore }

func (s withoutOrganizations) Read(ctx context.Context, rev rebac.Revision, f engine.Filter) iter.Seq2[rebac.Tuple, error] {
	return func(yield func(rebac.Tuple, error) bool) {
		for tuple, err := range s.TupleStore.Read(ctx, rev, f) {
			if err == nil && (tuple.Object.Type == OrganizationType || tuple.Subject.Object.Type == OrganizationType) {
				continue
			}
			if !yield(tuple, err) {
				return
			}
		}
	}
}

// Relationships returns the tenant's relationship API. Its methods
// return an error if Config.ReBAC is not set.
func (t *Tenant) Relationships() *Relationships { return &t.relationships }

// Write validates writes against the schema and applies deletes and writes
// atomically. Every concrete user referenced by writes must exist in the
// tenant. Use sqlstore.WithTx to write relationships and application data
// in the same transaction. A revision from that transaction is usable
// outside it once it commits.
func (r *Relationships) Write(ctx context.Context, writes, deletes []rebac.Tuple) (rebac.Revision, error) {
	if r.engine == nil {
		return 0, errNoReBAC
	}
	rev, err := r.engine.Write(ctx, writes, deletes)
	if errors.Is(err, core.ErrNotFound) {
		return 0, reject(ErrNotFound, CodeUserNotFound)
	}
	return rev, err
}

// Revision returns the current revision of the tenant's relationships.
func (r *Relationships) Revision(ctx context.Context) (rebac.Revision, error) {
	if r.store == nil {
		return 0, errNoReBAC
	}
	return r.store.Revision(ctx)
}

// CheckBulk evaluates items at the same revision. Each result has its
// own allow decision and error. A revision error applies to the batch.
func (r *Relationships) CheckBulk(ctx context.Context, items []rebac.CheckItem, opts ...rebac.QueryOption) ([]rebac.CheckResult, error) {
	if r.engine == nil {
		return nil, errNoReBAC
	}
	return r.engine.CheckBulk(ctx, items, opts...)
}

// ListObjects returns the objects on which subject has permission.
func (r *Relationships) ListObjects(ctx context.Context, objectType, permission string, subject rebac.Subject, opts ...rebac.QueryOption) ([]rebac.Object, error) {
	if r.engine == nil {
		return nil, errNoReBAC
	}
	return r.engine.ListObjects(ctx, objectType, permission, subject, opts...)
}

// ListSubjects returns the subjects of subjectType that have permission
// on object. The result can express a wildcard with exceptions.
func (r *Relationships) ListSubjects(ctx context.Context, object rebac.Object, permission, subjectType string, opts ...rebac.QueryOption) (rebac.SubjectSet, error) {
	if r.engine == nil {
		return rebac.SubjectSet{}, errNoReBAC
	}
	return r.engine.ListSubjects(ctx, object, permission, subjectType, opts...)
}

// Expand returns the tree of relations and tuples that define permission
// on object.
func (r *Relationships) Expand(ctx context.Context, object rebac.Object, permission string, opts ...rebac.QueryOption) (*rebac.UsersetTree, error) {
	if r.engine == nil {
		return nil, errNoReBAC
	}
	return r.engine.Expand(ctx, object, permission, opts...)
}

// Watch streams the tenant's changes after a revision until ctx is
// cancelled or an error occurs. To resume, use the last revision whose
// changes were all received. Run it outside an application transaction.
func (r *Relationships) Watch(ctx context.Context, after rebac.Revision) iter.Seq2[rebac.Change, error] {
	if r.engine == nil {
		return func(yield func(rebac.Change, error) bool) { yield(rebac.Change{}, errNoReBAC) }
	}
	return r.engine.Watch(ctx, after)
}

// Prune discards history before before. Checks in progress or watches
// resuming from an earlier revision can fail with ErrRevisionExpired.
func (r *Relationships) Prune(ctx context.Context, before rebac.Revision) error {
	if r.store == nil {
		return errNoReBAC
	}
	return r.store.Prune(ctx, before)
}
