package authent

import (
	"context"
	"fmt"
	"iter"
	"maps"
	"slices"

	"github.com/tohshi/authent/internal/core"
	engine "github.com/tohshi/authent/internal/rebac"
	"github.com/tohshi/authent/rebac"
)

// OrganizationPolicyError is the cause of an error with CodeSSORequired
// or CodeMFARequired: the organization whose policy the session does not
// meet.
type OrganizationPolicyError struct {
	Organization string
}

func (e *OrganizationPolicyError) Error() string {
	return "authent: session does not meet the policy of organization " + e.Organization
}

// policyFailures returns, for each organization that user is related to
// directly and whose policy session s does not meet, the error that
// says why.
func (t *Tenant) policyFailures(ctx context.Context, s *Session, user string, rev rebac.Revision) (map[string]error, error) {
	subject := rebac.Sub(core.UserType, user)
	tuples, err := readTuples(ctx, t.relationships.store, rev, engine.Filter{ObjectType: OrganizationType, Subject: &subject})
	if err != nil {
		return nil, err
	}
	out := map[string]error{}
	seen := map[string]bool{}
	for _, tuple := range tuples {
		if t.policy.orgs.roleRank(tuple.Relation) < 0 {
			continue
		}
		org := tuple.Object.ID
		if seen[org] {
			continue
		}
		seen[org] = true
		c, err := t.Organizations().load(ctx, org)
		if CodeOf(err) == CodeOrganizationNotFound {
			continue
		}
		if err != nil {
			return nil, err
		}
		settings, err := readOrgPolicy(c.ID, c.Settings)
		if err != nil {
			return nil, err
		}
		cause := &OrganizationPolicyError{Organization: org}
		switch {
		case settings.RequireProvider && !slices.Contains(s.SSO, org):
			out[org] = &Error{Code: CodeSSORequired, Kind: ErrForbidden, Err: cause}
		case settings.RequireMFA && s.ACR != acrMFA:
			out[org] = &Error{Code: CodeMFARequired, Kind: ErrForbidden, Err: cause}
		}
	}
	return out, nil
}

// checkWithPolicies only permits access granted by the original graph and
// by the graph with noncompliant organization memberships withheld.
func (t *Tenant) checkWithPolicies(ctx context.Context, s *Session, user, permission string, object rebac.Object, opts []rebac.QueryOption) (bool, error) {
	source := t.relationships.store
	rev, err := source.Revision(ctx)
	if err != nil {
		return false, fmt.Errorf("authent: reading relationships: %w", err)
	}
	subject := rebac.Sub(core.UserType, user)
	failing, err := t.policyFailures(ctx, s, user, rev)
	if err != nil {
		return false, err
	}
	if object.Type == OrganizationType && failing[object.ID] != nil {
		return false, failing[object.ID]
	}
	snapshot := policySnapshot{TupleStore: source, rev: rev}
	base, err := engine.NewEngine(t.a.schema, snapshot)
	if err != nil {
		return false, err
	}
	allowed, err := base.Check(ctx, object, permission, subject, opts...)
	if err != nil || !allowed || len(failing) == 0 {
		return allowed, err
	}
	filter := hidingStore{policySnapshot: snapshot, orgs: failing, subject: subject, roles: t.policy.orgs.Roles}
	hidden, err := engine.NewEngine(t.a.schema, filter)
	if err != nil {
		return false, err
	}
	allowed, err = hidden.Check(ctx, object, permission, subject, opts...)
	if err != nil || allowed {
		return allowed, err
	}
	for _, org := range slices.Sorted(maps.Keys(failing)) {
		return false, failing[org]
	}
	return false, nil
}

type policySnapshot struct {
	engine.TupleStore
	rev rebac.Revision
}

func (s policySnapshot) Revision(context.Context) (rebac.Revision, error) {
	return s.rev, nil
}

// hidingStore withholds the direct membership roles of a noncompliant
// session while retaining the other relations of the same organization.
type hidingStore struct {
	policySnapshot
	orgs    map[string]error
	subject rebac.Subject
	roles   []string
}

func (h hidingStore) Read(ctx context.Context, rev rebac.Revision, f engine.Filter) iter.Seq2[rebac.Tuple, error] {
	return func(yield func(rebac.Tuple, error) bool) {
		for tuple, err := range h.TupleStore.Read(ctx, rev, f) {
			if err == nil && tuple.Object.Type == OrganizationType && h.orgs[tuple.Object.ID] != nil && tuple.Subject == h.subject && slices.Contains(h.roles, tuple.Relation) {
				continue
			}
			if !yield(tuple, err) {
				return
			}
		}
	}
}
