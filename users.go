package authent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tohshi/authent/internal/core"
)

// Users manages the users of a tenant.
type Users struct {
	t *Tenant
}

// Users returns the user management of the tenant.
func (t *Tenant) Users() *Users { return &Users{t} }

// CreatePassword provisions an unverified password account and returns its
// ID. It requires Config.Password, enforces the password policy, and runs the
// user creation hooks. It does not issue a session or send a verification
// email. With a Mailer, use RequestEmailVerification to verify the address.
// Call this from trusted application code only. An address in use returns
// CodeAccountExists. Use Tenant.SignUp for self-service registration.
func (u *Users) CreatePassword(ctx context.Context, in SignUp) (string, error) {
	ctx = adminOperation(ctx, "support")
	t := u.t
	o := t.observe(OpCreatePasswordUser)
	if err := t.usable(); err != nil {
		return "", o.done(ctx, "", err)
	}
	id, err := t.provisionUser(adminWrite(ctx, AdminProvisionUser, ""), ProvisionUser{Email: in.Email, Password: in.Password}, true)
	if errors.Is(err, core.ErrExists) {
		err = reject(ErrConflict, CodeAccountExists)
	}
	return id.ID, o.done(ctx, id.ID, err)
}

// ProvisionUser describes an account for trusted provisioning. Set
// EmailVerified only after establishing ownership independently. A blank
// Password creates an account that can use another sign-in method.
type ProvisionUser struct {
	Email         string
	EmailVerified bool
	Password      string
}

// Provision creates an account regardless of public enrollment settings.
// It runs the user creation hooks without sending mail or issuing a session.
func (u *Users) Provision(ctx context.Context, in ProvisionUser) (string, error) {
	ctx = adminOperation(ctx, "support")
	t := u.t
	o := t.observe(OpProvisionUser)
	if err := t.usable(); err != nil {
		return "", o.done(ctx, "", err)
	}
	id, err := t.provisionUser(adminWrite(ctx, AdminProvisionUser, ""), in, false)
	if errors.Is(err, core.ErrExists) {
		err = reject(ErrConflict, CodeAccountExists)
	}
	return id.ID, o.done(ctx, id.ID, err)
}

// CreateMFAEnrollmentToken creates the same single-use proof as
// MailMFAEnrollment for an enabled user with a verified address that
// has yet to enroll. Only trusted application code should call it.
// Deliver the proof privately to the verified user, without logging it.
func (u *Users) CreateMFAEnrollmentToken(ctx context.Context, id string) (string, time.Time, error) {
	ctx = adminOperation(ctx, "support")
	t := u.t
	o := t.observe(OpCreateMFAEnrollmentToken)
	if err := t.usable(); err != nil {
		return "", time.Time{}, o.done(ctx, "", err)
	}
	if !t.policy.requireMFA {
		return "", time.Time{}, o.done(ctx, "", reject(ErrInvalidInput, CodeMethodDisabled))
	}
	user, err := t.a.core.Identity(ctx, t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return "", time.Time{}, o.done(ctx, "", reject(ErrNotFound, CodeUserNotFound))
	case err != nil:
		return "", time.Time{}, o.done(ctx, "", fmt.Errorf("authent: loading user: %w", err))
	}
	if user.Disabled || !user.EmailVerified {
		return "", time.Time{}, o.done(ctx, "", reject(ErrForbidden, CodeMFARequired))
	}
	enrolled, err := t.hasSecondFactor(ctx, id)
	if err != nil {
		return "", time.Time{}, o.done(ctx, "", err)
	}
	if enrolled {
		return "", time.Time{}, o.done(ctx, "", reject(ErrConflict, CodeFactorAlreadyEnrolled))
	}
	token, expires, err := t.newEnrollmentProof(adminWrite(ctx, AdminIssueMFAEnrollmentProof, id), user)
	return token, expires, o.done(ctx, id, err)
}

// SetDisabled suspends or enables a user. Suspension blocks sign-in and
// use of existing sessions. To end those sessions, call RevokeSessions.
// Suspension also ends the user's durable email flow tokens, so that
// enabling the user again does not revive a token mailed
// before; while the user is disabled, no new ones are mailed.
// With sqlstore, the users mapping must have a Disabled flag.
func (u *Users) SetDisabled(ctx context.Context, id string, disabled bool) error {
	ctx = adminOperation(ctx, "support")
	o := u.t.observe(OpSetUserDisabled)
	var targets []logoutTarget
	if disabled {
		var err error
		if targets, err = u.t.userLogoutTargets(ctx, id); err != nil {
			return o.done(ctx, id, err)
		}
	}
	err := u.t.a.core.SetIdentityDisabled(ctx, u.t.id, id, disabled)
	if err == nil {
		err = u.t.sendAdminLogouts(ctx, id, targets)
	}
	switch {
	case errors.Is(err, core.ErrNotFound):
		err = reject(ErrNotFound, CodeUserNotFound)
	case errors.Is(err, core.ErrNoDisabledFlag):
		err = reject(ErrInvalidInput, CodeMethodDisabled)
	case err != nil:
		err = fmt.Errorf("authent: setting user disabled flag: %w", err)
	}
	return o.done(ctx, id, err)
}

// ListSessions returns the user's unexpired sessions, oldest first.
// Each Session.ID identifies a session without exposing its token.
func (u *Users) ListSessions(ctx context.Context, id string) ([]Session, error) {
	o := u.t.observe(OpListUserSessions)
	subject, err := u.sessionSubject(ctx, id)
	if err != nil {
		return nil, o.done(ctx, "", err)
	}
	sessions, err := u.t.sessions.List(ctx, subject)
	if err != nil {
		return nil, o.done(ctx, "", err)
	}
	out := make([]Session, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, u.t.describeSession(s))
	}
	return out, o.done(ctx, subject, nil)
}

// RevokeSession ends the user's session with the supplied Session.ID.
// If the user exists, an unknown or foreign session ID has no effect.
func (u *Users) RevokeSession(ctx context.Context, id, sessionID string) error {
	ctx = adminOperation(ctx, "support")
	o := u.t.observe(OpRevokeUserSession)
	subject, err := u.sessionSubject(ctx, id)
	if err == nil {
		err = u.revokeSession(adminWrite(ctx, AdminRevokeUserSession, sessionID), subject, sessionID)
	}
	return o.done(ctx, subject, err)
}

func (u *Users) revokeSession(ctx context.Context, subject, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	ctx = core.WithSessionEvent(ctx, core.AccountSessionRevoked)
	sessions, err := u.t.sessions.List(ctx, subject)
	if err != nil {
		return err
	}
	// A session being rotated is briefly stored under both tokens; end
	// both. Rotation fails if its old record is deleted underneath it.
	for _, s := range sessions {
		if s.ID() == sessionID {
			if err := u.t.sessions.Revoke(ctx, subject, s.Handle()); err != nil {
				return err
			}
		}
	}
	if err := u.t.sessions.RevokeDevice(ctx, subject, sessionID); err != nil {
		return err
	}
	targets, err := u.t.logoutTargets(ctx, subject, []string{sessionID})
	if err != nil {
		_ = u.t.observe(OpBackchannelLogout).done(ctx, subject, err)
		return nil
	}
	return u.t.sendAdminLogouts(ctx, subject, targets)
}

// RevokeSessions ends all sessions of the user in this tenant.
func (u *Users) RevokeSessions(ctx context.Context, id string) error {
	ctx = adminOperation(ctx, "support")
	o := u.t.observe(OpRevokeUserSessions)
	subject, err := u.sessionSubject(ctx, id)
	if err == nil {
		err = u.t.revokeAll(ctx, subject)
	}
	return o.done(ctx, subject, err)
}

func (u *Users) sessionSubject(ctx context.Context, id string) (string, error) {
	user, err := u.t.a.core.Identity(ctx, u.t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return "", reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		return "", fmt.Errorf("authent: loading user: %w", err)
	default:
		return user.ID, nil
	}
}

// ImportPasswordHash sets the password of user id to an existing hash, for
// bringing users over from another system. It replaces any password the
// user has.
//
// It accepts Argon2id hashes in the PHC format (including those of
// authent), bcrypt ($2a$, $2b$ and $2y$), Werkzeug scrypt and Django
// PBKDF2-SHA256 hashes. A hash in another format, with costs above the
// limits authent verifies, or keyed with a pepper that the PasswordPolicy
// does not have fails with CodeInvalidPasswordHash. A hash other than a
// current Argon2id hash is only used to verify the password: the next
// successful sign-in replaces it.
//
// The cost limits admit the defaults of common systems: Argon2id with at
// most 1 GiB, 32 passes and 4 GiB of memory times passes; bcrypt cost 14;
// scrypt with N·r·p up to 2^22 and 256 MiB of memory; PBKDF2 with
// 2,000,000 iterations.
//
// The user must exist; otherwise it fails with CodeUserNotFound. To import
// many users in one transaction, pass a context from sqlstore.WithTx.
func (u *Users) ImportPasswordHash(ctx context.Context, id, hash string) error {
	o := u.t.observe(OpImportPasswordHash)
	err := u.importPasswordHash(ctx, id, hash)
	return o.done(ctx, id, err)
}

func (u *Users) importPasswordHash(ctx context.Context, id, hash string) error {
	a := u.t.a
	if a.hasher == nil {
		return reject(ErrInvalidInput, CodeMethodDisabled)
	}
	if _, err := a.hasher.NeedsRehash(hash); err != nil {
		return &Error{Code: CodeInvalidPasswordHash, Kind: ErrInvalidInput, Err: err}
	}
	err := a.core.SetPassword(u.t.passwordHistory(ctx, nil), u.t.id, id, hash)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		return fmt.Errorf("authent: importing password hash: %w", err)
	}
	return nil
}

// Delete removes the user, their authent credentials, and all live tuples
// that refer to them. With sqlstore.WithTx, the deletion commits with the
// application's writes. An unknown user fails with CodeUserNotFound.
func (u *Users) Delete(ctx context.Context, id string) error {
	ctx = adminOperation(ctx, "support")
	o := u.t.observe(OpDeleteUser)
	// The grants that name the relying parties go with the user.
	ctx = adminWrite(ctx, AdminDeleteUser, id)
	if p := u.t.policy.orgs; p != nil {
		ctx = membershipAudit(ctx, p.Roles, "")
	}
	writeCtx, targets, err := u.t.prepareUserDeletion(ctx, id)
	if err != nil {
		return o.done(ctx, id, err)
	}
	err = u.t.a.core.DeleteIdentity(writeCtx, u.t.id, id)
	if err == nil {
		if _, separate := u.t.a.sessionStore.(auditedSessions); separate {
			err = u.t.sessions.RevokeAll(core.WithSessionEvent(ctx, core.AccountSessionRevoked), id)
		}
		if err == nil {
			err = u.t.sendAdminLogouts(ctx, id, targets)
		}
	}
	switch {
	case errors.Is(err, core.ErrNotFound):
		err = reject(ErrNotFound, CodeUserNotFound)
	case err != nil:
		err = fmt.Errorf("authent: deleting user: %w", err)
	}
	return o.done(ctx, id, err)
}

// Get returns user id. An unknown user fails with CodeUserNotFound.
func (u *Users) Get(ctx context.Context, id string) (*User, error) {
	o := u.t.observe(OpGetUser)
	user, err := u.t.a.core.Identity(ctx, u.t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil, o.done(ctx, "", reject(ErrNotFound, CodeUserNotFound))
	case err != nil:
		return nil, o.done(ctx, "", fmt.Errorf("authent: loading user: %w", err))
	}
	out := u.t.user(user)
	return &out, o.done(ctx, user.ID, nil)
}

func (t *Tenant) user(id core.Identity) User {
	return User{Tenant: t.id, ID: id.ID, Email: id.Email, EmailVerified: id.EmailVerified, Disabled: id.Disabled}
}

// UserQuery selects a page of users for Users.List.
type UserQuery struct {
	// EmailPrefix selects the users whose email starts with it, compared
	// with the normal form of their emails, which is lowercase.
	EmailPrefix string
	// After is UserPage.Next of the previous page, or empty for the first
	// page.
	After string
	// Limit is the most users on the page: 100 if it is 0, and at most
	// 1000.
	Limit int
}

// UserPage is a page of users.
type UserPage struct {
	// Users are in byte order of their emails. A page may have fewer
	// users than the limit even if more follow.
	Users []User
	// Next is UserQuery.After for the next page, or empty if this page
	// is the last.
	Next string
}

// List returns a page of the users of the tenant. Pages see users created
// meanwhile if their emails sort after the page's.
func (u *Users) List(ctx context.Context, q UserQuery) (*UserPage, error) {
	o := u.t.observe(OpListUsers)
	out, err := u.list(ctx, q)
	return out, o.done(ctx, "", err)
}

func (u *Users) list(ctx context.Context, q UserQuery) (*UserPage, error) {
	limit := q.Limit
	switch {
	case limit == 0:
		limit = 100
	case limit < 0 || limit > 1000:
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	prefix := strings.ToLower(q.EmailPrefix)
	ids, err := u.t.a.core.ListIdentities(ctx, u.t.id, prefix, q.After, limit+1)
	if err != nil {
		return nil, fmt.Errorf("authent: listing users: %w", err)
	}
	out := &UserPage{Users: []User{}}
	if len(ids) > limit {
		ids = ids[:limit]
		out.Next = ids[limit-1].Email
	}
	for _, id := range ids {
		if strings.HasPrefix(id.Email, prefix) {
			out.Users = append(out.Users, u.t.user(id))
		}
	}
	return out, nil
}
