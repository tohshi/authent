package authent

import (
	"context"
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
func (t *Tenant) policyFailures(ctx context.Context, s *Session, user string) (map[string]error, error) {
	subject := rebac.Sub(core.UserType, user)
	tuples, err := t.tuples(ctx, engine.Filter{ObjectType: OrganizationType, Subject: &subject})
	if err != nil {
		return nil, err
	}
	out := map[string]error{}
	seen := map[string]bool{}
	for _, tuple := range tuples {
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
		settings, err := t.a.decodeOrgSettings(t.id, c.ID, c.Settings)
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

// checkWithPolicies checks permission as if user had no direct
// relationship to the organizations whose policy the session does not
// meet. A check on such an organization, and a check that only those
// relationships would allow, fail with the organization's error.
func (t *Tenant) checkWithPolicies(ctx context.Context, s *Session, user, permission string, object rebac.Object, opts []rebac.QueryOption) (bool, error) {
	e := t.relationships.engine
	subject := rebac.Sub(core.UserType, user)
	failing, err := t.policyFailures(ctx, s, user)
	if err != nil {
		return false, err
	}
	if len(failing) == 0 {
		return e.Check(ctx, object, permission, subject, opts...)
	}
	if object.Type == OrganizationType {
		if err := failing[object.ID]; err != nil {
			return false, err
		}
	}
	hidden, err := engine.NewEngine(t.a.schema, hidingStore{t.relationships.store, failing, subject})
	if err != nil {
		return false, err
	}
	allowed, err := hidden.Check(ctx, object, permission, subject, opts...)
	if err != nil || allowed {
		return allowed, err
	}
	// Say which policy stands in the way, if any does.
	if allowed, err := e.Check(ctx, object, permission, subject, opts...); err == nil && allowed {
		for _, org := range slices.Sorted(maps.Keys(failing)) {
			return false, failing[org]
		}
	}
	return false, nil
}

// hidingStore hides the tuples that relate subject directly to the
// organizations in orgs.
type hidingStore struct {
	engine.TupleStore
	orgs    map[string]error
	subject rebac.Subject
}

func (h hidingStore) Read(ctx context.Context, rev rebac.Revision, f engine.Filter) iter.Seq2[rebac.Tuple, error] {
	return func(yield func(rebac.Tuple, error) bool) {
		for tuple, err := range h.TupleStore.Read(ctx, rev, f) {
			if err == nil && tuple.Object.Type == OrganizationType && h.orgs[tuple.Object.ID] != nil && tuple.Subject == h.subject {
				continue
			}
			if !yield(tuple, err) {
				return
			}
		}
	}
}
