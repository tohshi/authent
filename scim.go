package authent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tohshi/authent/internal/core"
)

// SCIMSettings decide the roles of the users that a SCIM connection
// provisions.
type SCIMSettings struct {
	// DefaultRole is the role of active users who are in no group of
	// GroupRoles. If it is empty, they are no members.
	DefaultRole string
	// GroupRoles maps the display names of provisioned groups to roles.
	// A user in several of them gets the first of OrganizationPolicy.Roles
	// among their roles.
	GroupRoles map[string]string
}

// SCIMConnection connects the directory of an organization, such as its
// Okta or Microsoft Entra ID tenant, which provisions the organization's
// users and groups with SCIM 2.0 (RFC 7643, RFC 7644).
type SCIMConnection struct {
	ID           string
	Organization string
	Settings     SCIMSettings
	CreatedAt    time.Time
}

// scimTokenPrefix starts SCIM bearer tokens, so that secret scanners can
// recognize them.
const scimTokenPrefix = "authent_scim_"

func (s SCIMSettings) normalize(p *OrganizationPolicy) (SCIMSettings, error) {
	if s.DefaultRole != "" && p.roleRank(s.DefaultRole) < 0 {
		return s, reject(ErrInvalidInput, CodeInvalidRole)
	}
	s.GroupRoles = maps.Clone(s.GroupRoles)
	for name, role := range s.GroupRoles {
		if p.roleRank(role) < 0 {
			return s, reject(ErrInvalidInput, CodeInvalidRole)
		}
		if name == "" || len(name) > 1024 || !utf8.ValidString(name) {
			return s, reject(ErrInvalidInput, CodeInvalidRequest)
		}
	}
	return s, nil
}

func (o *Organizations) scimConnection(c core.SCIMConnection) (*SCIMConnection, error) {
	var s SCIMSettings
	if err := json.Unmarshal(c.Settings, &s); err != nil {
		return nil, fmt.Errorf("authent: settings of SCIM connection %q: %w", c.ID, err)
	}
	return &SCIMConnection{ID: c.ID, Organization: c.Organization, Settings: s, CreatedAt: c.CreatedAt}, nil
}

// newSCIMToken returns a new bearer token and its hash.
func newSCIMToken() (string, string, error) {
	raw, err := randomToken()
	if err != nil {
		return "", "", err
	}
	token := scimTokenPrefix + raw
	return token, pendingHash(token), nil
}

// CreateSCIMConnection connects a directory to organization org and
// returns the connection and its bearer token, which the directory sends
// to the SCIM endpoints of authhttp. authent keeps only a hash of the
// token: store it in the directory and nowhere else.
func (o *Organizations) CreateSCIMConnection(ctx context.Context, org string, s SCIMSettings) (*SCIMConnection, string, error) {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpCreateSCIMConnection)
	c, token, err := o.createSCIMConnection(ctx, org, s)
	return c, token, obs.done(ctx, "", err)
}

func (o *Organizations) createSCIMConnection(ctx context.Context, org string, s SCIMSettings) (*SCIMConnection, string, error) {
	p, err := o.enabled()
	if err != nil {
		return nil, "", err
	}
	if s, err = s.normalize(p); err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, "", err
	}
	token, hash, err := newSCIMToken()
	if err != nil {
		return nil, "", err
	}
	c := core.SCIMConnection{ID: core.NewUUIDv7(), Organization: org, TokenHash: hash, Settings: raw, CreatedAt: o.t.a.now()}
	switch err := o.t.a.core.CreateSCIMConnection(ctx, o.t.id, c); {
	case errors.Is(err, core.ErrNotFound):
		return nil, "", reject(ErrNotFound, CodeOrganizationNotFound)
	case err != nil:
		return nil, "", fmt.Errorf("authent: creating SCIM connection: %w", err)
	}
	return &SCIMConnection{ID: c.ID, Organization: org, Settings: s, CreatedAt: c.CreatedAt}, token, nil
}

// SCIMConnections returns the SCIM connections of organization org,
// oldest first.
func (o *Organizations) SCIMConnections(ctx context.Context, org string) ([]SCIMConnection, error) {
	if _, err := o.load(ctx, org); err != nil {
		return nil, err
	}
	list, err := o.t.a.core.SCIMConnections(ctx, o.t.id, org)
	if err != nil {
		return nil, fmt.Errorf("authent: listing SCIM connections: %w", err)
	}
	out := make([]SCIMConnection, 0, len(list))
	for _, c := range list {
		sc, err := o.scimConnection(c)
		if err != nil {
			return nil, err
		}
		out = append(out, *sc)
	}
	return out, nil
}

// loadSCIMConnection returns connection id of organization org, or fails
// with CodeSCIMConnectionNotFound.
func (o *Organizations) loadSCIMConnection(ctx context.Context, org, id string) (core.SCIMConnection, error) {
	if _, err := o.enabled(); err != nil {
		return core.SCIMConnection{}, err
	}
	c, err := o.t.a.core.SCIMConnection(ctx, o.t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound) || err == nil && c.Organization != org:
		return core.SCIMConnection{}, reject(ErrNotFound, CodeSCIMConnectionNotFound)
	case err != nil:
		return core.SCIMConnection{}, fmt.Errorf("authent: loading SCIM connection: %w", err)
	}
	return c, nil
}

// UpdateSCIMConnection replaces the settings of connection id of
// organization org, and gives its users the roles that the new settings
// decide.
func (o *Organizations) UpdateSCIMConnection(ctx context.Context, org, id string, s SCIMSettings) error {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpUpdateSCIMConnection)
	err := o.updateSCIMConnection(ctx, org, id, s)
	return obs.done(ctx, "", err)
}

func (o *Organizations) updateSCIMConnection(ctx context.Context, org, id string, s SCIMSettings) error {
	p, err := o.enabled()
	if err != nil {
		return err
	}
	if s, err = s.normalize(p); err != nil {
		return err
	}
	c, err := o.loadSCIMConnection(ctx, org, id)
	if err != nil {
		return err
	}
	if c.Settings, err = json.Marshal(s); err != nil {
		return err
	}
	ctx = scimOperationScope(adminWrite(ctx, AdminUpdateSCIMConnection, c.ID), c)
	if err := o.saveSCIMConnection(ctx, c); err != nil {
		return err
	}
	d := &Directory{t: o.t, conn: c, settings: s}
	var users []string
	for offset := 0; ; offset += 1000 {
		list, total, err := o.t.a.core.SCIMResources(ctx, o.t.id, c.ID, core.SCIMUser, core.SCIMFilter{}, offset, 1000)
		if err != nil {
			return fmt.Errorf("authent: listing SCIM users: %w", err)
		}
		for _, r := range list {
			users = append(users, r.ID)
		}
		if offset+len(list) >= total || len(list) == 0 {
			break
		}
	}
	return d.sync(ctx, users...)
}

func (o *Organizations) saveSCIMConnection(ctx context.Context, c core.SCIMConnection) error {
	switch err := o.t.a.core.UpdateSCIMConnection(ctx, o.t.id, c); {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeSCIMConnectionNotFound)
	case err != nil:
		return fmt.Errorf("authent: updating SCIM connection: %w", err)
	}
	return nil
}

// RotateSCIMToken gives connection id of organization org a new bearer
// token and returns it. The old token stops working at once.
func (o *Organizations) RotateSCIMToken(ctx context.Context, org, id string) (string, error) {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpRotateSCIMToken)
	token, err := o.rotateSCIMToken(ctx, org, id)
	return token, obs.done(ctx, "", err)
}

func (o *Organizations) rotateSCIMToken(ctx context.Context, org, id string) (string, error) {
	c, err := o.loadSCIMConnection(ctx, org, id)
	if err != nil {
		return "", err
	}
	token, hash, err := newSCIMToken()
	if err != nil {
		return "", err
	}
	c.TokenHash = hash
	ctx = adminWrite(ctx, AdminRotateSCIMToken, c.ID)
	if err := o.saveSCIMConnection(ctx, c); err != nil {
		return "", err
	}
	return token, nil
}

// DeleteSCIMConnection deletes connection id of organization org and
// what it provisioned, except the users and their memberships, which
// stay as they are.
func (o *Organizations) DeleteSCIMConnection(ctx context.Context, org, id string) error {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpDeleteSCIMConnection)
	err := o.deleteSCIMConnection(ctx, org, id)
	return obs.done(ctx, "", err)
}

func (o *Organizations) deleteSCIMConnection(ctx context.Context, org, id string) error {
	if _, err := o.loadSCIMConnection(ctx, org, id); err != nil {
		return err
	}
	switch err := o.t.a.core.DeleteSCIMConnection(ctx, o.t.id, id); {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeSCIMConnectionNotFound)
	case err != nil:
		return fmt.Errorf("authent: deleting SCIM connection: %w", err)
	}
	return nil
}

// Directory provisions the users and groups of the organization of a
// SCIM connection. authhttp serves it as a SCIM 2.0 service provider;
// other transports call it directly.
//
// Provisioned users are users of the tenant. Provisioning an address
// that has a user links the connection to that user; otherwise it creates
// one without a password, whose address counts as verified if its domain
// is a verified domain of the organization. The organization role of a
// provisioned user follows SCIMSettings, and only while the user is
// active: deactivating or deleting them removes their membership, as
// Organizations.RemoveMember does, but keeps the user.
type Directory struct {
	t        *Tenant
	conn     core.SCIMConnection
	settings SCIMSettings
}

// Directory returns the directory of the SCIM connection whose bearer
// token is token. A token that no connection of the tenant has fails
// with CodeInvalidSCIMToken.
func (t *Tenant) Directory(ctx context.Context, token string) (*Directory, error) {
	if err := t.usable(); err != nil {
		return nil, err
	}
	if t.policy.orgs == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidSCIMToken)
	if !strings.HasPrefix(token, scimTokenPrefix) || len(token) > 128 {
		return nil, invalid
	}
	c, err := t.a.core.SCIMConnectionByToken(ctx, t.id, pendingHash(token))
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil, invalid
	case err != nil:
		return nil, fmt.Errorf("authent: loading SCIM connection: %w", err)
	}
	sc, err := t.Organizations().scimConnection(c)
	if err != nil {
		return nil, err
	}
	return &Directory{t: t, conn: c, settings: sc.Settings}, nil
}

// Organization returns the ID of the directory's organization.
func (d *Directory) Organization() string { return d.conn.Organization }

// DirectoryUser is a user that a directory provisions.
type DirectoryUser struct {
	// ID is the ID of the user in the tenant. It is set by CreateUser.
	ID string
	// ExternalID is the directory's own ID of the user.
	ExternalID string
	// UserName is the directory's unique name of the user, often an
	// email address. Filters compare it case-insensitively.
	UserName string
	// Email is the address of the user. CreateUser uses UserName if it
	// is empty. It changes the user's address only if the old and the
	// new address are in verified domains of the organization; otherwise
	// the address of the user stays.
	Email       string
	Active      bool
	GivenName   string
	FamilyName  string
	DisplayName string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	// Version changes with every change, for ETags.
	Version int64
}

// DirectoryGroup is a group that a directory provisions.
type DirectoryGroup struct {
	// ID is set by CreateGroup.
	ID          string
	ExternalID  string
	DisplayName string
	// Members are the IDs of provisioned users.
	Members   []string
	CreatedAt time.Time
	UpdatedAt time.Time
	Version   int64
}

// DirectoryQuery selects users or groups.
type DirectoryQuery struct {
	// Name selects by UserName, compared case-insensitively, or by the
	// DisplayName of a group, compared exactly.
	Name string
	// ExternalID selects by ExternalID, compared exactly.
	ExternalID string
	// Offset skips results; Limit is at most 1000, and 100 if it is 0.
	Offset, Limit int
}

type storedDirectoryUser struct {
	UserName    string `json:"user_name"`
	Active      bool   `json:"active"`
	GivenName   string `json:"given_name,omitempty"`
	FamilyName  string `json:"family_name,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
}

type storedDirectoryGroup struct {
	Members []string `json:"members"`
}

// maxDirectoryText is the most bytes of a name or ID of a directory.
const maxDirectoryText = 1024

func checkDirectoryText(values ...string) error {
	for _, v := range values {
		if len(v) > maxDirectoryText || !utf8.ValidString(v) || strings.ContainsFunc(v, isControl) {
			return reject(ErrInvalidInput, CodeInvalidRequest)
		}
	}
	return nil
}

func (q DirectoryQuery) limit() (int, error) {
	switch {
	case q.Offset < 0 || q.Limit < 0 || q.Limit > 1000:
		return 0, reject(ErrInvalidInput, CodeInvalidRequest)
	case q.Limit == 0:
		return 100, nil
	}
	return q.Limit, nil
}

func (d *Directory) user(ctx context.Context, r core.SCIMResource) (*DirectoryUser, error) {
	var st storedDirectoryUser
	if err := json.Unmarshal(r.Data, &st); err != nil {
		return nil, fmt.Errorf("authent: reading SCIM user: %w", err)
	}
	id, err := d.t.a.core.Identity(ctx, d.t.id, r.ID)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		return nil, fmt.Errorf("authent: loading user: %w", err)
	}
	return &DirectoryUser{
		ID: r.ID, ExternalID: r.ExternalID, UserName: st.UserName, Email: id.Email, Active: st.Active,
		GivenName: st.GivenName, FamilyName: st.FamilyName, DisplayName: st.DisplayName,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, Version: r.Version,
	}, nil
}

func (d *Directory) resource(ctx context.Context, typ, id string) (core.SCIMResource, error) {
	r, err := d.t.a.core.SCIMResource(ctx, d.t.id, d.conn.ID, typ, id)
	switch {
	case errors.Is(err, core.ErrNotFound) && typ == core.SCIMUser:
		return core.SCIMResource{}, reject(ErrNotFound, CodeUserNotFound)
	case errors.Is(err, core.ErrNotFound):
		return core.SCIMResource{}, reject(ErrNotFound, CodeGroupNotFound)
	case err != nil:
		return core.SCIMResource{}, fmt.Errorf("authent: loading SCIM resource: %w", err)
	}
	return r, nil
}

// User returns provisioned user id, or fails with CodeUserNotFound.
func (d *Directory) User(ctx context.Context, id string) (*DirectoryUser, error) {
	r, err := d.resource(ctx, core.SCIMUser, id)
	if err != nil {
		return nil, err
	}
	return d.user(ctx, r)
}

// Users returns the provisioned users that q selects, in order of their
// IDs, and how many it selects in all.
func (d *Directory) Users(ctx context.Context, q DirectoryQuery) ([]DirectoryUser, int, error) {
	limit, err := q.limit()
	if err != nil {
		return nil, 0, err
	}
	list, total, err := d.t.a.core.SCIMResources(ctx, d.t.id, d.conn.ID, core.SCIMUser,
		core.SCIMFilter{Name: strings.ToLower(q.Name), ExternalID: q.ExternalID}, q.Offset, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("authent: listing SCIM users: %w", err)
	}
	out := make([]DirectoryUser, 0, len(list))
	for _, r := range list {
		u, err := d.user(ctx, r)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *u)
	}
	return out, total, nil
}

// CreateUser provisions a user, and returns it with its ID. A user that
// the connection provisioned already fails with CodeSCIMUserExists, and
// an address that NormalizeEmail rejects with CodeInvalidEmail.
func (d *Directory) CreateUser(ctx context.Context, u DirectoryUser) (*DirectoryUser, error) {
	ctx = d.auditContext(ctx)
	o := d.t.observe(OpProvisionUser)
	out, err := d.createUser(ctx, u)
	subject := ""
	if out != nil {
		subject = out.ID
	}
	return out, o.done(ctx, subject, err)
}

func (d *Directory) createUser(ctx context.Context, u DirectoryUser) (*DirectoryUser, error) {
	if err := checkDirectoryText(u.ExternalID, u.UserName, u.GivenName, u.FamilyName, u.DisplayName); err != nil {
		return nil, err
	}
	if u.UserName == "" {
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	if u.Email == "" {
		u.Email = u.UserName
	}
	email, err := NormalizeEmail(u.Email)
	if err != nil {
		return nil, err
	}
	org, ok, err := d.t.organizationByEmail(ctx, email)
	if err != nil && CodeOf(err) != CodeSSOOrganizationRequired {
		return nil, err
	}
	if !ok || org.ID != d.conn.Organization {
		return nil, reject(ErrForbidden, CodeSCIMUnverifiedDomain)
	}
	a := d.t.a
	id, err := a.core.IdentityByEmail(ctx, d.t.id, email)
	switch {
	case errors.Is(err, core.ErrNotFound):
		id, err = a.core.CreateIdentity(adminWrite(ctx, AdminProvisionUser, ""), d.t.id, core.NewIdentity{Email: email, EmailVerified: true}, "", a.coreHooks())
		if errors.Is(err, core.ErrExists) {
			// Created meanwhile; the next attempt links it.
			return nil, reject(ErrConflict, CodeSCIMUserExists)
		}
		if err != nil {
			return nil, fmt.Errorf("authent: creating user: %w", err)
		}
		// A reused ID must not inherit sessions of a deleted user.
		if err := a.ephemeral.DeleteSessions(ctx, d.t.id, id.ID); err != nil {
			return nil, fmt.Errorf("authent: clearing sessions of new user: %w", err)
		}
	case err != nil:
		return nil, fmt.Errorf("authent: looking up email: %w", err)
	}
	now := a.now()
	r := core.SCIMResource{Connection: d.conn.ID, Type: core.SCIMUser, ID: id.ID, CreatedAt: now, UpdatedAt: now}
	if err := d.putUser(ctx, &r, u); err != nil {
		if errors.Is(err, core.ErrExists) {
			return nil, reject(ErrConflict, CodeSCIMUserExists)
		}
		return nil, err
	}
	if err := d.sync(ctx, id.ID); err != nil {
		return nil, err
	}
	return d.user(ctx, r)
}

// putUser writes u to r and stores it.
func (d *Directory) putUser(ctx context.Context, r *core.SCIMResource, u DirectoryUser) error {
	raw, err := json.Marshal(storedDirectoryUser{
		UserName: u.UserName, Active: u.Active, GivenName: u.GivenName, FamilyName: u.FamilyName, DisplayName: u.DisplayName,
	})
	if err != nil {
		return err
	}
	r.ExternalID, r.Name, r.Data = u.ExternalID, strings.ToLower(u.UserName), raw
	v, err := d.t.a.core.PutSCIMResource(ctx, d.t.id, *r)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeUserNotFound)
	case errors.Is(err, core.ErrChanged):
		return reject(ErrConflict, CodeSCIMChanged)
	case errors.Is(err, core.ErrExists):
		return err
	case err != nil:
		return fmt.Errorf("authent: storing SCIM user: %w", err)
	}
	r.Version = v
	return nil
}

// UpdateUser replaces the attributes of provisioned user u.ID with those
// of u. If u.Version is not 0, it must be the user's version; otherwise
// it fails with CodeSCIMChanged.
func (d *Directory) UpdateUser(ctx context.Context, u DirectoryUser) (*DirectoryUser, error) {
	ctx = d.auditContext(ctx)
	o := d.t.observe(OpProvisionUser)
	out, err := d.updateUser(ctx, u)
	return out, o.done(ctx, u.ID, err)
}

func (d *Directory) updateUser(ctx context.Context, u DirectoryUser) (*DirectoryUser, error) {
	if err := checkDirectoryText(u.ExternalID, u.UserName, u.GivenName, u.FamilyName, u.DisplayName); err != nil {
		return nil, err
	}
	if u.UserName == "" {
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	r, err := d.resource(ctx, core.SCIMUser, u.ID)
	if err != nil {
		return nil, err
	}
	if u.Version != 0 && u.Version != r.Version {
		return nil, reject(ErrConflict, CodeSCIMChanged)
	}
	if u.Email != "" {
		if err := d.changeEmail(ctx, u.ID, u.Email); err != nil {
			return nil, err
		}
	}
	r.UpdatedAt = d.t.a.now()
	if err := d.putUser(ctx, &r, u); err != nil {
		return nil, err
	}
	if err := d.sync(ctx, u.ID); err != nil {
		return nil, err
	}
	return d.user(ctx, r)
}

// changeEmail changes the address of user id to email if both addresses
// are in verified domains of the organization.
func (d *Directory) changeEmail(ctx context.Context, id, email string) error {
	norm, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	user, err := d.t.a.core.Identity(ctx, d.t.id, id)
	if err != nil {
		return fmt.Errorf("authent: loading user: %w", err)
	}
	if user.Email == norm {
		return nil
	}
	for _, addr := range []string{user.Email, norm} {
		org, ok, err := d.t.organizationByEmail(ctx, addr)
		if err != nil && CodeOf(err) != CodeSSOOrganizationRequired {
			return err
		}
		if !ok || org.ID != d.conn.Organization {
			// The organization does not control the address; keep it.
			return nil
		}
	}
	switch err := d.t.a.core.ChangeEmail(adminWrite(ctx, AdminUpdateUserEmail, id), d.t.id, id, user.Email, norm); {
	case errors.Is(err, core.ErrExists):
		return reject(ErrConflict, CodeAccountExists)
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrConflict, CodeSCIMChanged)
	case err != nil:
		return fmt.Errorf("authent: changing email: %w", err)
	}
	return nil
}

// DeleteUser stops provisioning user id and removes their membership.
// The user stays; delete them with Users.Delete.
func (d *Directory) DeleteUser(ctx context.Context, id string) error {
	ctx = d.auditContext(ctx)
	o := d.t.observe(OpDeprovisionUser)
	err := d.deleteUser(ctx, id)
	return o.done(ctx, id, err)
}

func (d *Directory) deleteUser(ctx context.Context, id string) error {
	switch err := d.t.a.core.DeleteSCIMResource(ctx, d.t.id, d.conn.ID, core.SCIMUser, id); {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		return fmt.Errorf("authent: deleting SCIM user: %w", err)
	}
	return d.sync(ctx, id)
}

func (d *Directory) group(r core.SCIMResource) (*DirectoryGroup, error) {
	var st storedDirectoryGroup
	if err := json.Unmarshal(r.Data, &st); err != nil {
		return nil, fmt.Errorf("authent: reading SCIM group: %w", err)
	}
	return &DirectoryGroup{
		ID: r.ID, ExternalID: r.ExternalID, DisplayName: r.Name, Members: st.Members,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, Version: r.Version,
	}, nil
}

// Group returns provisioned group id, or fails with CodeGroupNotFound.
func (d *Directory) Group(ctx context.Context, id string) (*DirectoryGroup, error) {
	r, err := d.resource(ctx, core.SCIMGroup, id)
	if err != nil {
		return nil, err
	}
	return d.group(r)
}

// Groups returns the provisioned groups that q selects, in order of
// their IDs, and how many it selects in all.
func (d *Directory) Groups(ctx context.Context, q DirectoryQuery) ([]DirectoryGroup, int, error) {
	limit, err := q.limit()
	if err != nil {
		return nil, 0, err
	}
	list, total, err := d.t.a.core.SCIMResources(ctx, d.t.id, d.conn.ID, core.SCIMGroup,
		core.SCIMFilter{Name: q.Name, ExternalID: q.ExternalID}, q.Offset, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("authent: listing SCIM groups: %w", err)
	}
	out := make([]DirectoryGroup, 0, len(list))
	for _, r := range list {
		g, err := d.group(r)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *g)
	}
	return out, total, nil
}

// members checks that ids are provisioned users and returns them
// sorted, without duplicates.
func (d *Directory) members(ctx context.Context, ids []string) ([]string, error) {
	out := slices.Clone(ids)
	slices.Sort(out)
	out = slices.Compact(out)
	for _, id := range out {
		if _, err := d.resource(ctx, core.SCIMUser, id); err != nil {
			return nil, err
		}
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

// CreateGroup provisions a group with a new ID. Its members must be
// provisioned users; otherwise it fails with CodeUserNotFound.
func (d *Directory) CreateGroup(ctx context.Context, g DirectoryGroup) (*DirectoryGroup, error) {
	ctx = d.auditContext(ctx)
	o := d.t.observe(OpProvisionGroup)
	out, err := d.writeGroup(ctx, g, true)
	return out, o.done(ctx, "", err)
}

// UpdateGroup replaces the attributes and members of group g.ID. If
// g.Version is not 0, it must be the group's version; otherwise it fails
// with CodeSCIMChanged.
func (d *Directory) UpdateGroup(ctx context.Context, g DirectoryGroup) (*DirectoryGroup, error) {
	ctx = d.auditContext(ctx)
	o := d.t.observe(OpProvisionGroup)
	out, err := d.writeGroup(ctx, g, false)
	return out, o.done(ctx, "", err)
}

func (d *Directory) writeGroup(ctx context.Context, g DirectoryGroup, create bool) (*DirectoryGroup, error) {
	if err := checkDirectoryText(g.ExternalID, g.DisplayName); err != nil {
		return nil, err
	}
	if g.DisplayName == "" {
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	members, err := d.members(ctx, g.Members)
	if err != nil {
		return nil, err
	}
	now := d.t.a.now()
	r := core.SCIMResource{Connection: d.conn.ID, Type: core.SCIMGroup, ID: core.NewUUIDv7(), CreatedAt: now}
	var before []string
	if !create {
		if r, err = d.resource(ctx, core.SCIMGroup, g.ID); err != nil {
			return nil, err
		}
		if g.Version != 0 && g.Version != r.Version {
			return nil, reject(ErrConflict, CodeSCIMChanged)
		}
		old, err := d.group(r)
		if err != nil {
			return nil, err
		}
		before = old.Members
	}
	raw, err := json.Marshal(storedDirectoryGroup{Members: members})
	if err != nil {
		return nil, err
	}
	r.ExternalID, r.Name, r.Data, r.UpdatedAt = g.ExternalID, g.DisplayName, raw, now
	v, err := d.t.a.core.PutSCIMResource(ctx, d.t.id, r)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeGroupNotFound)
	case errors.Is(err, core.ErrChanged), errors.Is(err, core.ErrExists):
		return nil, reject(ErrConflict, CodeSCIMChanged)
	case err != nil:
		return nil, fmt.Errorf("authent: storing SCIM group: %w", err)
	}
	r.Version = v
	if err := d.sync(ctx, append(before, members...)...); err != nil {
		return nil, err
	}
	return d.group(r)
}

// UpdateGroupMembers adds and removes members of group id, retrying if
// the group changes meanwhile, so that concurrent changes of members are
// not lost.
func (d *Directory) UpdateGroupMembers(ctx context.Context, id string, add, remove []string) (*DirectoryGroup, error) {
	ctx = d.auditContext(ctx)
	o := d.t.observe(OpProvisionGroup)
	out, err := d.updateGroupMembers(ctx, id, add, remove)
	return out, o.done(ctx, "", err)
}

func (d *Directory) updateGroupMembers(ctx context.Context, id string, add, remove []string) (*DirectoryGroup, error) {
	if _, err := d.members(ctx, add); err != nil {
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		g, err := d.Group(ctx, id)
		if err != nil {
			return nil, err
		}
		members := slices.DeleteFunc(append(slices.Clone(g.Members), add...), func(m string) bool { return slices.Contains(remove, m) })
		g.Members = members
		out, err := d.writeGroupMembers(ctx, *g, add, remove)
		if CodeOf(err) == CodeSCIMChanged && attempt < 10 {
			continue
		}
		return out, err
	}
}

// writeGroupMembers stores g, whose members changed, if it is still at
// its version.
func (d *Directory) writeGroupMembers(ctx context.Context, g DirectoryGroup, add, remove []string) (*DirectoryGroup, error) {
	members := slices.Clone(g.Members)
	slices.Sort(members)
	members = slices.Compact(members)
	if members == nil {
		members = []string{}
	}
	raw, err := json.Marshal(storedDirectoryGroup{Members: members})
	if err != nil {
		return nil, err
	}
	r := core.SCIMResource{Connection: d.conn.ID, Type: core.SCIMGroup, ID: g.ID, ExternalID: g.ExternalID, Name: g.DisplayName,
		Data: raw, Version: g.Version, CreatedAt: g.CreatedAt, UpdatedAt: d.t.a.now()}
	v, err := d.t.a.core.PutSCIMResource(ctx, d.t.id, r)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeGroupNotFound)
	case errors.Is(err, core.ErrChanged):
		return nil, reject(ErrConflict, CodeSCIMChanged)
	case err != nil:
		return nil, fmt.Errorf("authent: storing SCIM group: %w", err)
	}
	r.Version = v
	if err := d.sync(ctx, append(slices.Clone(add), remove...)...); err != nil {
		return nil, err
	}
	return d.group(r)
}

// DeleteGroup deletes provisioned group id, and gives its members the
// roles they have without it.
func (d *Directory) DeleteGroup(ctx context.Context, id string) error {
	ctx = d.auditContext(ctx)
	o := d.t.observe(OpProvisionGroup)
	err := d.deleteGroup(ctx, id)
	return o.done(ctx, "", err)
}

func (d *Directory) deleteGroup(ctx context.Context, id string) error {
	g, err := d.Group(ctx, id)
	if err != nil {
		return err
	}
	switch err := d.t.a.core.DeleteSCIMResource(ctx, d.t.id, d.conn.ID, core.SCIMGroup, id); {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeGroupNotFound)
	case err != nil:
		return fmt.Errorf("authent: deleting SCIM group: %w", err)
	}
	return d.sync(ctx, g.Members...)
}

// sync gives users the organization roles that the directory decides:
// the best role of their mapped groups, or DefaultRole, while they are
// provisioned and active, and no membership otherwise.
func (d *Directory) sync(ctx context.Context, users ...string) error {
	if len(users) == 0 {
		return nil
	}
	p := d.t.policy.orgs
	users = slices.Compact(slices.Sorted(slices.Values(users)))
	groupRoles := map[string][]string{}
	for offset := 0; len(d.settings.GroupRoles) > 0; offset += 1000 {
		list, total, err := d.t.a.core.SCIMResources(ctx, d.t.id, d.conn.ID, core.SCIMGroup, core.SCIMFilter{}, offset, 1000)
		if err != nil {
			return fmt.Errorf("authent: listing SCIM groups: %w", err)
		}
		for _, r := range list {
			role, ok := d.settings.GroupRoles[r.Name]
			if !ok {
				continue
			}
			g, err := d.group(r)
			if err != nil {
				return err
			}
			for _, m := range g.Members {
				groupRoles[m] = append(groupRoles[m], role)
			}
		}
		if offset+len(list) >= total || len(list) == 0 {
			break
		}
	}
	orgs := d.t.Organizations()
	for _, user := range users {
		role := ""
		r, err := d.t.a.core.SCIMResource(ctx, d.t.id, d.conn.ID, core.SCIMUser, user)
		switch {
		case err == nil:
			var st storedDirectoryUser
			if err := json.Unmarshal(r.Data, &st); err != nil {
				return fmt.Errorf("authent: reading SCIM user: %w", err)
			}
			if st.Active {
				role = d.settings.DefaultRole
				for _, candidate := range groupRoles[user] {
					if role == "" || p.roleRank(candidate) < p.roleRank(role) {
						role = candidate
					}
				}
			}
		case !errors.Is(err, core.ErrNotFound):
			return fmt.Errorf("authent: loading SCIM user: %w", err)
		}
		writeCtx := membershipAudit(ctx, p.Roles, user)
		if role == "" {
			_, _, err = d.t.a.core.RemoveMembership(writeCtx, d.t.id, d.conn.Organization, user)
		} else {
			writes, deletes, terr := orgs.roleTuples(p, d.conn.Organization, user, role)
			if terr != nil {
				return terr
			}
			_, err = d.t.a.core.WriteMembership(writeCtx, d.t.id, d.conn.Organization, writes, deletes)
		}
		switch {
		case errors.Is(err, core.ErrNotFound):
			// The organization or the user was deleted meanwhile.
		case err != nil:
			return fmt.Errorf("authent: syncing membership: %w", err)
		}
	}
	return nil
}

func scimOperationScope(ctx context.Context, c core.SCIMConnection) context.Context {
	op := core.AdminOperationFrom(ctx)
	op.Organization, op.ConnectionID = c.Organization, c.ID
	return core.WithAdminOperation(ctx, op)
}

func (d *Directory) auditContext(ctx context.Context) context.Context {
	// The directory was obtained with this connection's bearer token.
	_, requestID := AdminActorFrom(ctx)
	ctx = context.WithValue(ctx, adminActorKey{}, adminAuditContext{actor: AdminActor{Kind: AdminActorSCIM, ID: d.conn.ID}, requestID: requestID})
	return scimOperationScope(adminOperation(ctx, "scim"), d.conn)
}
