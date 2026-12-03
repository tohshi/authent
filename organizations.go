package authent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tohshi/authent/internal/core"
	engine "github.com/tohshi/authent/internal/rebac"
	"github.com/tohshi/authent/rebac"
)

// OrganizationType is the type of organizations in the ReBAC schema.
// Organization IDs are the IDs of its objects, and members are users
// related to them by one of the roles of OrganizationPolicy.
const OrganizationType = core.OrganizationType

// OrganizationPolicy enables organizations: groups of users within a
// tenant, such as the customers of a B2B application. It requires
// Config.ReBAC, whose schema must define OrganizationType with a relation
// for each role, for example:
//
//	type user
//	type organization {
//		relation owner: [user]
//		relation admin: [user]
//		relation member: [user]
//		relation manage: owner or admin
//	}
//
// Membership is kept as relationships, so Tenant.Check and
// authhttp.Handler.RequirePermission authorize members without anything else.
type OrganizationPolicy struct {
	// Roles are the relations of OrganizationType that make a user a
	// member, from the most to the least privileged. Each must allow
	// "user" directly, without a caveat. Organizations give a member one
	// role; a user with tuples for several roles counts as having the
	// first of them.
	Roles []string
	// InvitationTTL is how long an invitation can be accepted. The
	// default is 7 days; it is at most 30 days.
	InvitationTTL time.Duration
}

const (
	defaultInvitationTTL = 7 * 24 * time.Hour
	maxInvitationTTL     = 30 * 24 * time.Hour
)

// checkOrganizations checks p against the schema.
func checkOrganizations(p *OrganizationPolicy, schema *rebac.Schema) error {
	if schema == nil {
		return errors.New("authent: Config.Organizations requires Config.ReBAC")
	}
	if len(p.Roles) == 0 {
		return errors.New("authent: OrganizationPolicy.Roles is empty")
	}
	if p.InvitationTTL < 0 || p.InvitationTTL > maxInvitationTTL {
		return fmt.Errorf("authent: OrganizationPolicy.InvitationTTL %v is not between 0 and 30 days", p.InvitationTTL)
	}
	for i, role := range p.Roles {
		if slices.Contains(p.Roles[:i], role) {
			return fmt.Errorf("authent: organization role %q is listed twice", role)
		}
		t := rebac.Tuple{Object: rebac.Obj(OrganizationType, "o"), Relation: role, Subject: rebac.Sub(core.UserType, "u")}
		if !schema.Admits(t) || !schema.DirectObjectsOnly(OrganizationType, role, core.UserType) {
			return fmt.Errorf("authent: relation %s#%s of Config.ReBAC must admit only concrete users directly", OrganizationType, role)
		}
	}
	return nil
}

// Organization is an organization of a tenant.
type Organization struct {
	ID string
	// Name is the display name of the organization.
	Name      string
	CreatedAt time.Time
}

// Membership is the role of a user in an organization.
type Membership struct {
	Organization string
	User         string
	Role         string
}

// Organizations manages the organizations of a tenant. Its methods are
// for trusted application code, such as the application's own
// administration pages: they do not check who asks. Use Tenant.Check to
// decide whether a member may manage an organization.
//
// Every method fails with CodeMethodDisabled without
// Config.Organizations.
type Organizations struct {
	t *Tenant
}

// Organizations returns the organization management of the tenant.
func (t *Tenant) Organizations() *Organizations { return &Organizations{t} }

// enabled returns the organization policy, or an error without one.
func (o *Organizations) enabled() (*OrganizationPolicy, error) {
	if o.t.policy.orgs == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	return o.t.policy.orgs, nil
}

// checkOrganizationName rejects names that are empty, longer than 200
// bytes, not UTF-8, or that have control characters.
func checkOrganizationName(name string) error {
	if name == "" || len(name) > 200 || !utf8.ValidString(name) || strings.ContainsFunc(name, isControl) {
		return reject(ErrInvalidInput, CodeInvalidOrganizationName)
	}
	return nil
}

// Create creates an organization with the given name and a new ID. The
// name is 1 to 200 bytes of UTF-8 without control characters; otherwise
// Create fails with CodeInvalidOrganizationName. Names need not be
// unique.
func (o *Organizations) Create(ctx context.Context, name string) (*Organization, error) {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpCreateOrganization)
	org, err := o.create(ctx, name)
	return org, obs.done(ctx, "", err)
}

func (o *Organizations) create(ctx context.Context, name string) (*Organization, error) {
	if _, err := o.enabled(); err != nil {
		return nil, err
	}
	if err := checkOrganizationName(name); err != nil {
		return nil, err
	}
	c := core.Organization{ID: core.NewUUIDv7(), Name: name, Settings: []byte("{}"), CreatedAt: o.t.a.now()}
	if err := o.t.a.core.CreateOrganization(ctx, o.t.id, c); err != nil {
		return nil, fmt.Errorf("authent: creating organization: %w", err)
	}
	return organization(c), nil
}

func organization(c core.Organization) *Organization {
	return &Organization{ID: c.ID, Name: c.Name, CreatedAt: c.CreatedAt}
}

// load returns the stored organization id, or fails with
// CodeOrganizationNotFound.
func (o *Organizations) load(ctx context.Context, id string) (core.Organization, error) {
	if _, err := o.enabled(); err != nil {
		return core.Organization{}, err
	}
	c, err := o.t.a.core.Organization(ctx, o.t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return core.Organization{}, reject(ErrNotFound, CodeOrganizationNotFound)
	case err != nil:
		return core.Organization{}, fmt.Errorf("authent: loading organization: %w", err)
	}
	return c, nil
}

// Get returns organization id. An unknown organization fails with
// CodeOrganizationNotFound.
func (o *Organizations) Get(ctx context.Context, id string) (*Organization, error) {
	c, err := o.load(ctx, id)
	if err != nil {
		return nil, err
	}
	return organization(c), nil
}

// OrganizationQuery selects a page of organizations for
// Organizations.List.
type OrganizationQuery struct {
	// After is OrganizationPage.Next of the previous page, or empty for
	// the first page.
	After string
	// Limit is the most organizations on the page: 100 if it is 0, and at
	// most 1000.
	Limit int
}

// OrganizationPage is a page of organizations.
type OrganizationPage struct {
	// Organizations are in byte order of their IDs, which is about the
	// order in which they were created.
	Organizations []Organization
	// Next is OrganizationQuery.After for the next page, or empty if this
	// page is the last.
	Next string
}

// List returns a page of the organizations of the tenant.
func (o *Organizations) List(ctx context.Context, q OrganizationQuery) (*OrganizationPage, error) {
	if _, err := o.enabled(); err != nil {
		return nil, err
	}
	limit := q.Limit
	switch {
	case limit == 0:
		limit = 100
	case limit < 0 || limit > 1000:
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	orgs, err := o.t.a.core.ListOrganizations(ctx, o.t.id, q.After, limit+1)
	if err != nil {
		return nil, fmt.Errorf("authent: listing organizations: %w", err)
	}
	out := &OrganizationPage{Organizations: []Organization{}}
	if len(orgs) > limit {
		orgs = orgs[:limit]
		out.Next = orgs[limit-1].ID
	}
	for _, c := range orgs {
		out.Organizations = append(out.Organizations, *organization(c))
	}
	return out, nil
}

// Rename changes the name of organization id.
func (o *Organizations) Rename(ctx context.Context, id, name string) error {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpUpdateOrganization)
	err := o.rename(adminWrite(ctx, AdminRenameOrganization, id), id, name)
	return obs.done(ctx, "", err)
}

func (o *Organizations) rename(ctx context.Context, id, name string) error {
	if err := checkOrganizationName(name); err != nil {
		return err
	}
	c, err := o.load(ctx, id)
	if err != nil {
		return err
	}
	c.Name = name
	return o.update(ctx, c)
}

func (o *Organizations) update(ctx context.Context, c core.Organization) error {
	switch err := o.t.a.core.UpdateOrganization(ctx, o.t.id, c); {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeOrganizationNotFound)
	case err != nil:
		return fmt.Errorf("authent: updating organization: %w", err)
	}
	return nil
}

// Delete deletes organization id, its pending invitations, and every
// relationship that refers to it, such as its members' roles and tuples
// that grant its members access to other objects. Its users stay.
func (o *Organizations) Delete(ctx context.Context, id string) error {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpDeleteOrganization)
	if p := o.t.policy.orgs; p != nil {
		ctx = membershipAudit(ctx, p.Roles, "")
	}
	err := o.delete(ctx, id)
	return obs.done(ctx, "", err)
}

func (o *Organizations) delete(ctx context.Context, id string) error {
	if _, err := o.enabled(); err != nil {
		return err
	}
	switch err := o.t.a.core.DeleteOrganization(ctx, o.t.id, id); {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeOrganizationNotFound)
	case err != nil:
		return fmt.Errorf("authent: deleting organization: %w", err)
	}
	return nil
}

// roleRank returns the position of role in the policy, or -1.
func (p *OrganizationPolicy) roleRank(role string) int { return slices.Index(p.Roles, role) }

// tuples returns the live tuples matching f.
func (t *Tenant) tuples(ctx context.Context, f engine.Filter) ([]rebac.Tuple, error) {
	s := t.relationships.store
	rev, err := s.Revision(ctx)
	if err != nil {
		return nil, fmt.Errorf("authent: reading relationships: %w", err)
	}
	return readTuples(ctx, s, rev, f)
}

func readTuples(ctx context.Context, s engine.TupleStore, rev rebac.Revision, f engine.Filter) ([]rebac.Tuple, error) {
	var out []rebac.Tuple
	for tuple, err := range s.Read(ctx, rev, f) {
		if err != nil {
			return nil, fmt.Errorf("authent: reading relationships: %w", err)
		}
		out = append(out, tuple)
	}
	return out, nil
}

// isUserSubject reports whether s is a concrete user.
func isUserSubject(s rebac.Subject) bool {
	return s.Object.Type == core.UserType && s.Relation == "" && s.Object.ID != engine.Wildcard
}

// memberships returns the best role of each user in the tuples.
func (p *OrganizationPolicy) memberships(tuples []rebac.Tuple) []Membership {
	best := map[[2]string]int{}
	for _, tuple := range tuples {
		rank := p.roleRank(tuple.Relation)
		if rank < 0 || tuple.Object.Type != OrganizationType || !isUserSubject(tuple.Subject) || tuple.Caveat.Name != "" {
			continue
		}
		k := [2]string{tuple.Object.ID, tuple.Subject.Object.ID}
		if r, ok := best[k]; !ok || rank < r {
			best[k] = rank
		}
	}
	out := make([]Membership, 0, len(best))
	for k, rank := range best {
		out = append(out, Membership{Organization: k[0], User: k[1], Role: p.Roles[rank]})
	}
	slices.SortFunc(out, func(a, b Membership) int {
		return cmp.Or(cmp.Compare(a.Organization, b.Organization), cmp.Compare(a.User, b.User))
	})
	return out
}

// Members returns the members of organization org, ordered by user ID.
func (o *Organizations) Members(ctx context.Context, org string) ([]Membership, error) {
	p, err := o.enabled()
	if err != nil {
		return nil, err
	}
	if _, err := o.load(ctx, org); err != nil {
		return nil, err
	}
	tuples, err := o.t.tuples(ctx, engine.Filter{ObjectType: OrganizationType, ObjectID: org})
	if err != nil {
		return nil, err
	}
	return p.memberships(tuples), nil
}

// Memberships returns the organizations that user is a member of,
// ordered by organization ID. An unknown user fails with
// CodeUserNotFound.
func (o *Organizations) Memberships(ctx context.Context, user string) ([]Membership, error) {
	p, err := o.enabled()
	if err != nil {
		return nil, err
	}
	switch _, err := o.t.a.core.Identity(ctx, o.t.id, user); {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		return nil, fmt.Errorf("authent: loading user: %w", err)
	}
	subject := rebac.Sub(core.UserType, user)
	tuples, err := o.t.tuples(ctx, engine.Filter{ObjectType: OrganizationType, Subject: &subject})
	if err != nil {
		return nil, err
	}
	return p.memberships(tuples), nil
}

// role returns the role of user in org, or "" if they are no member.
func (o *Organizations) role(ctx context.Context, p *OrganizationPolicy, org, user string) (string, error) {
	subject := rebac.Sub(core.UserType, user)
	tuples, err := o.t.tuples(ctx, engine.Filter{ObjectType: OrganizationType, ObjectID: org, Subject: &subject})
	if err != nil {
		return "", err
	}
	if m := p.memberships(tuples); len(m) > 0 {
		return m[0].Role, nil
	}
	return "", nil
}

// roleTuples returns the tuples that give user role in org and take
// away the other roles.
func (o *Organizations) roleTuples(p *OrganizationPolicy, org, user, role string) (writes, deletes []rebac.Tuple, err error) {
	obj, subject := rebac.Obj(OrganizationType, org), rebac.Sub(core.UserType, user)
	for _, r := range p.Roles {
		t := rebac.Tuple{Object: obj, Relation: r, Subject: subject}
		if r == role {
			writes = append(writes, t)
		} else {
			deletes = append(deletes, t)
		}
	}
	writes, err = o.t.relationships.engine.Prepare(writes, deletes)
	if err != nil {
		return nil, nil, &Error{Code: CodeInvalidRequest, Kind: ErrInvalidInput, Err: err}
	}
	return writes, deletes, nil
}

// SetMember makes user a member of org with role, replacing any other
// role they have there. A role that is not in OrganizationPolicy.Roles
// fails with CodeInvalidRole, and an unknown user with
// CodeUserNotFound. Pass the returned revision to rebac.AtLeast to check
// permissions that depend on the change.
func (o *Organizations) SetMember(ctx context.Context, org, user, role string) (rebac.Revision, error) {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpSetMember)
	rev, err := o.setMember(ctx, org, user, role)
	return rev, obs.done(ctx, user, err)
}

func (o *Organizations) setMember(ctx context.Context, org, user, role string) (rebac.Revision, error) {
	p, err := o.enabled()
	if err != nil {
		return 0, err
	}
	if p.roleRank(role) < 0 {
		return 0, reject(ErrInvalidInput, CodeInvalidRole)
	}
	if user == "" {
		return 0, reject(ErrNotFound, CodeUserNotFound)
	}
	writes, deletes, err := o.roleTuples(p, org, user, role)
	if err != nil {
		return 0, err
	}
	return o.writeMembership(membershipAudit(ctx, p.Roles, user), org, writes, deletes)
}

func (o *Organizations) writeMembership(ctx context.Context, org string, writes, deletes []rebac.Tuple) (rebac.Revision, error) {
	rev, err := o.t.a.core.WriteMembership(ctx, o.t.id, org, writes, deletes)
	switch {
	case errors.Is(err, core.ErrNotFound):
		if _, err := o.load(ctx, org); err != nil {
			return 0, err
		}
		return 0, reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		return 0, fmt.Errorf("authent: writing membership: %w", err)
	}
	return rev, nil
}

// RemoveMember ends the membership of user in org: it deletes every
// tuple that relates user directly to the organization, whatever its
// relation, and the organization's pending invitations for the user's
// address. The user and their sessions stay, and permissions they have
// through the organization end with the returned revision. A user who
// has no such tuple fails with CodeNotMember.
func (o *Organizations) RemoveMember(ctx context.Context, org, user string) (rebac.Revision, error) {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpRemoveMember)
	rev, err := o.removeMember(ctx, org, user)
	return rev, obs.done(ctx, user, err)
}

func (o *Organizations) removeMember(ctx context.Context, org, user string) (rebac.Revision, error) {
	p, err := o.enabled()
	if err != nil {
		return 0, err
	}
	n, rev, err := o.t.a.core.RemoveMembership(membershipAudit(ctx, p.Roles, user), o.t.id, org, user)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return 0, reject(ErrNotFound, CodeOrganizationNotFound)
	case err != nil:
		return 0, fmt.Errorf("authent: removing member: %w", err)
	case n == 0:
		return 0, reject(ErrNotFound, CodeNotMember)
	}
	return rev, nil
}
