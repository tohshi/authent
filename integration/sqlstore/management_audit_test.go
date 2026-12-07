package sqlstore_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/samltest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/rebac"
	"github.com/tohshi/authent/sqlstore"
)

func TestManagementAuditDirectory(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s, tn, request, mail, dns := managementAuditFixture(t, e)
		orgs := tn.Organizations()
		org, err := orgs.Create(request, "Acme")
		mustAudit(t, err)
		idp, replacement := samltest.New(t), samltest.New(t)
		provider := &authent.SAMLProvider{
			EntityID: idp.EntityID, SSOURL: idp.SSOURL, SPEntityID: "https://app.example.com/saml/" + org.ID,
			ACSURL: "https://app.example.com/sso/acs", Certificates: []*x509.Certificate{idp.Cert},
		}
		orgSettings := authent.OrganizationSettings{JoinRole: "member", SAML: provider}
		mustAudit(t, orgs.UpdateSettings(request, org.ID, orgSettings))
		provider.Certificates = []*x509.Certificate{replacement.Cert}
		mustAudit(t, orgs.UpdateSettings(request, org.ID, orgSettings))
		claim, err := orgs.AddDomain(request, org.ID, "example.com")
		mustAudit(t, err)
		*dns = auditDNS(claim.RecordValue)
		_, err = orgs.VerifyDomain(request, org.ID, claim.Name)
		mustAudit(t, err)

		subject, err := tn.Users().Provision(request, authent.ProvisionUser{Email: "new-admin@example.com"})
		mustAudit(t, err)
		inv, err := orgs.Invite(request, org.ID, authent.Invite{Email: "new-admin@example.com", Role: "admin"})
		mustAudit(t, err)
		_, err = tn.AcceptInvitation(request, authent.InvitationAcceptance{Token: mail.Token})
		mustAudit(t, err)
		inviteToken := mail.Token

		settings := authent.SCIMSettings{DefaultRole: "member", GroupRoles: map[string]string{"Admins": "admin"}}
		conn, token, err := orgs.CreateSCIMConnection(request, org.ID, settings)
		mustAudit(t, err)
		rotated, err := orgs.RotateSCIMToken(request, org.ID, conn.ID)
		mustAudit(t, err)
		d, err := tn.Directory(request, rotated)
		mustAudit(t, err)
		user, err := d.CreateUser(request, authent.DirectoryUser{UserName: "managed@example.com", Active: true})
		mustAudit(t, err)
		group, err := d.CreateGroup(request, authent.DirectoryGroup{DisplayName: "Admins", Members: []string{user.ID}})
		mustAudit(t, err)

		// Fail the audit insert for a derived write. The resource update succeeds
		// and the savepoint rolls back the role removal, even if the caller commits.
		tx, err := e.db.BeginTx(ctx, nil)
		mustAudit(t, err)
		defer tx.Rollback()
		txCtx := sqlstore.WithTx(request, tx)
		sql, _ := sqlstore.ConnectionFrom(txCtx)
		denied := errors.New("membership audit unavailable")
		txCtx = sqlstore.WithConnection(txCtx, rejectManagementAudit{sql, authent.AdminChangeMembership, denied})
		user.Active = false
		if _, err := d.UpdateUser(txCtx, *user); !errors.Is(err, denied) {
			t.Fatalf("UpdateUser error = %v, want %v", err, denied)
		}
		mustAudit(t, tx.Commit())
		persisted, err := d.User(request, user.ID)
		mustAudit(t, err)
		members, err := orgs.Members(request, org.ID)
		mustAudit(t, err)
		if persisted.Active || !slices.ContainsFunc(members, func(m authent.Membership) bool { return m.User == user.ID && m.Role == "admin" }) {
			t.Fatalf("persisted active = %v, members = %+v", persisted.Active, members)
		}
		mustAudit(t, d.DeleteUser(request, user.ID))
		mustAudit(t, d.DeleteGroup(request, group.ID))
		mustAudit(t, orgs.Delete(request, org.ID))

		events, err := s.AdminAuditEvents(request, tn.ID(), "", 100)
		mustAudit(t, err)
		rotations := 0
		for _, event := range events {
			if event.Action == authent.AdminUpdateOrganizationSettings && len(event.Details.OldCertificateFingerprints) > 0 {
				rotations++
				oldHash, newHash := fmt.Sprintf("%x", sha256.Sum256(idp.Cert.Raw)), fmt.Sprintf("%x", sha256.Sum256(replacement.Cert.Raw))
				if !slices.Equal(event.Details.OldCertificateFingerprints, []string{oldHash}) ||
					!slices.Equal(event.Details.NewCertificateFingerprints, []string{newHash}) {
					t.Fatalf("certificate rotation details = %+v", event.Details)
				}
			}
		}
		if rotations != 1 {
			t.Fatalf("certificate rotations = %d", rotations)
		}
		accepted := managementEvent(t, events, authent.AdminAcceptInvitation, inv.ID)
		joined := managementRelated(t, events, accepted, authent.AdminChangeMembership, subject)
		if joined.Details.NewRole != "admin" || joined.Details.Origin != "invitation" || joined.Details.Revision == 0 {
			t.Fatalf("invitation membership details = %+v", joined.Details)
		}
		managed := managementEvent(t, events, authent.AdminCreateSCIMUser, user.ID)
		added := managementRelated(t, events, managed, authent.AdminChangeMembership, user.ID)
		promoted := managementRelated(t, events, managementEvent(t, events, authent.AdminCreateSCIMGroup, group.ID), authent.AdminChangeMembership, user.ID)
		if added.Details.NewRole != "member" || promoted.Details.OldRole != "member" || promoted.Details.NewRole != "admin" || promoted.Details.Revision <= added.Details.Revision {
			t.Fatalf("role history = %+v, %+v", added.Details, promoted.Details)
		}
		if managed.Actor != (authent.AdminActor{Kind: authent.AdminActorSCIM, ID: conn.ID}) ||
			managed.RequestID != "management-request" || managed.Target.Organization != org.ID || managed.Details.ConnectionID != conn.ID {
			t.Fatalf("SCIM attribution = %+v / %+v", managed, managed.Details)
		}
		deactivated := managementEvent(t, events, authent.AdminDeactivateSCIMUser, user.ID)
		for _, event := range events {
			if event.Action == authent.AdminChangeMembership && event.Details.OperationID == deactivated.Details.OperationID {
				t.Fatalf("rolled back membership event persisted: %+v", event)
			}
		}
		removed := managementRelated(t, events, managementEvent(t, events, authent.AdminDeleteSCIMUser, user.ID), authent.AdminChangeMembership, user.ID)
		if removed.Details.OldRole != "admin" || removed.Details.NewRole != "" {
			t.Fatalf("SCIM removal details = %+v", removed.Details)
		}
		managementRelated(t, events, managementEvent(t, events, authent.AdminDeleteOrganization, org.ID), authent.AdminChangeMembership, subject)
		for action, id := range map[authent.AdminAuditAction]string{
			authent.AdminUpdateOrganizationSettings: org.ID, authent.AdminVerifyDomain: claim.Name,
			authent.AdminRotateSCIMToken: conn.ID, authent.AdminDeleteSCIMGroup: group.ID,
		} {
			managementEvent(t, events, action, id)
		}
		noManagementSecrets(t, events, token, rotated, inviteToken, claim.RecordValue, "managed@example.com", "new-admin@example.com")
	})
}

func TestManagementAuditOAuthAndSupport(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s, tn, request, _, _ := managementAuditFixture(t, e)
		key, err := tn.Keys().Stage(request, "ES256")
		mustAudit(t, err)
		mustAudit(t, tn.Keys().Activate(request, key.ID))
		next, err := tn.Keys().Stage(request, "ES256")
		mustAudit(t, err)
		mustAudit(t, tn.Keys().Activate(request, next.ID))

		secret := strings.Repeat("credential-marker", 3)
		client := authent.OAuthClient{ID: "sample-client", Secret: secret, RedirectURIs: []string{"https://client.example/callback"}}
		mustAudit(t, tn.Clients().Set(request, client))
		client.DPoPBoundAccessTokens = true
		mustAudit(t, tn.Clients().Set(request, client))
		mustAudit(t, tn.Clients().Delete(request, client.ID))
		token, err := tn.Clients().CreateInitialAccessToken(request, time.Now().Add(time.Hour))
		mustAudit(t, err)
		registered, err := tn.RegisterClient(request, token, authent.ClientMetadata{RedirectURIs: client.RedirectURIs})
		mustAudit(t, err)

		user, err := tn.Users().Provision(request, authent.ProvisionUser{Email: "support@example.com", EmailVerified: true, Password: secret})
		mustAudit(t, err)
		signedIn, err := tn.SignInPassword(request, authent.Password{Email: "support@example.com", Password: secret}, authent.PasswordSignInOptions{})
		mustAudit(t, err)
		session, err := tn.Session(request, signedIn.Session.Token)
		mustAudit(t, err)
		mustAudit(t, tn.Users().RevokeSession(request, user, session.ID))
		signedInAgain, err := tn.SignInPassword(request, authent.Password{Email: "support@example.com", Password: secret}, authent.PasswordSignInOptions{})
		mustAudit(t, err)
		resetSession, err := tn.Session(request, signedInAgain.Session.Token)
		mustAudit(t, err)
		relyingParty := authent.OAuthClient{
			ID: "logout-client", Public: true, RedirectURIs: client.RedirectURIs,
			BackchannelLogoutURI: "https://relying-party.example/logout",
		}
		mustAudit(t, tn.Clients().Set(request, relyingParty))
		party, err := json.Marshal(map[string]string{"Client": relyingParty.ID, "SID": resetSession.ID, "Issuer": tn.Settings().Issuer})
		mustAudit(t, err)
		mustAudit(t, s.WriteOAuth(request, tn.ID(), core.OAuthRecord{
			Kind: "logout_party", Key: core.NewUUIDv7(), Subject: user, ExpiresAt: time.Now().Add(time.Hour), Data: party,
		}))
		tx, err := e.db.BeginTx(ctx, nil)
		mustAudit(t, err)
		defer tx.Rollback()
		mustAudit(t, tn.Users().RequirePasswordReset(sqlstore.WithTx(request, tx), user))
		mustAudit(t, tx.Commit())
		// The only active key is ES256. The relying party uses RS256, so the
		// attempt fails before any network request is made.
		mustAudit(t, tn.DeliverPendingLogouts(ctx, 10))
		if _, err := tn.Session(request, signedInAgain.Session.Token); err == nil {
			t.Fatal("session stayed active after forced reset")
		}
		apiKey, apiSecret, err := tn.APIKeys().Create(request, authent.NewAPIKey{
			Owner: rebac.Obj("user", user), ExpiresAt: time.Now().Add(time.Hour),
		})
		mustAudit(t, err)
		mustAudit(t, tn.APIKeys().Revoke(request, apiKey.ID))
		mustAudit(t, tn.Users().SetDisabled(request, user, true))
		target := authent.AdminAuditTarget{Tenant: tn.ID(), ResourceID: user}
		mustAudit(t, s.RecordAdminAuditRead(request, authent.AdminReadUser, target))
		mustAudit(t, s.RecordAdminAuditAttempt(request, authent.AdminReadUserSessions, target, authent.AdminAuditDenied))
		mustAudit(t, tn.Users().Delete(request, user))
		requireMFA := true
		settings := tn.Settings()
		settings.Policy = &authent.TenantPolicy{RequireMFA: &requireMFA}
		tn, err = tn.UpdateSettings(request, settings)
		mustAudit(t, err)
		enrollmentUser, err := tn.Users().Provision(request, authent.ProvisionUser{Email: "mfa-user@example.com", EmailVerified: true})
		mustAudit(t, err)
		proof, _, err := tn.Users().CreateMFAEnrollmentToken(request, enrollmentUser)
		mustAudit(t, err)

		events, err := s.AdminAuditEvents(request, tn.ID(), "", 100)
		mustAudit(t, err)
		retired := managementRelated(t, events, managementEvent(t, events, authent.AdminActivateSigningKey, next.ID), authent.AdminRetireSigningKey, key.ID)
		if retired.Details.RelatedID != next.ID {
			t.Fatalf("retired key details = %+v", retired.Details)
		}
		replacement := managementEvent(t, events, authent.AdminReplaceOAuthClient, client.ID)
		if !replacement.Details.GrantsAndConsentInvalidated || !slices.Equal(replacement.Details.ChangedPolicyFields, []string{"DPoPBoundAccessTokens"}) {
			t.Fatalf("OAuth client replacement details = %+v", replacement.Details)
		}
		issuance := managementEvent(t, events, authent.AdminIssueRegistrationToken, "")
		managementRelated(t, events, managementEvent(t, events, authent.AdminCreateOAuthClient, registered.ClientID), authent.AdminConsumeRegistrationToken, issuance.Target.ResourceID)
		single := managementEvent(t, events, authent.AdminRevokeUserSession, user)
		if single.Details.RelatedID != session.ID {
			t.Fatalf("single-session revocation = %+v", single.Details)
		}
		reset := managementEvent(t, events, authent.AdminRequirePasswordReset, user)
		revocation := managementRelated(t, events, reset, authent.AdminRevokeUserSessions, user)
		queued := managementRelated(t, events, reset, authent.AdminQueueLogout, user)
		notified := managementRelated(t, events, reset, authent.AdminNotifyLogout, user)
		if queued.Details.LogoutJobID == "" || notified.Details.LogoutJobID != queued.Details.LogoutJobID ||
			notified.Details.RelatedID != relyingParty.ID || notified.Outcome != authent.AdminAuditFailed || notified.Actor != reset.Actor {
			t.Fatalf("logout notification = %+v, details = %+v", notified, notified.Details)
		}
		if reset.Details.Origin != "support" || revocation.Details.Affected == nil || *revocation.Details.Affected != 1 {
			t.Fatalf("password reset / revocation = %+v / %+v", reset.Details, revocation.Details)
		}
		if managementEvent(t, events, authent.AdminReadUserSessions, user).Outcome != authent.AdminAuditDenied {
			t.Fatal("application denial was not recorded")
		}
		managementEvent(t, events, authent.AdminReadUser, user)
		managementEvent(t, events, authent.AdminRevokeAPIKey, apiKey.ID)
		managementEvent(t, events, authent.AdminDeleteUser, user)
		managementEvent(t, events, authent.AdminIssueMFAEnrollmentProof, enrollmentUser)
		noManagementSecrets(t, events, token, secret, apiSecret, registered.ClientSecret, proof, signedIn.Session.Token, signedInAgain.Session.Token, "support@example.com")
	})
}

func TestOAuthClientUpdateAudit(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s, tn, request, _, _ := managementAuditFixture(t, e)
		clients := tn.Clients()
		first, second := "https://app.example/callback", "https://app.example/second"
		const id = "editor"
		mustAudit(t, clients.Set(request, authent.OAuthClient{
			ID: id, Public: true, RedirectURIs: []string{first, second},
		}))
		mustAudit(t, clients.Update(request, id, authent.OAuthClientPatch{DisplayName: new("Editor")}))
		mustAudit(t, clients.Update(request, id, authent.OAuthClientPatch{DisplayName: new("Editor")}))
		mustAudit(t, clients.Update(request, id, authent.OAuthClientPatch{RedirectURIs: []string{first}}))

		tx, err := e.db.BeginTx(ctx, nil)
		mustAudit(t, err)
		defer tx.Rollback()
		txCtx := sqlstore.WithTx(request, tx)
		sql, _ := sqlstore.ConnectionFrom(txCtx)
		denied := errors.New("client update audit unavailable")
		txCtx = sqlstore.WithConnection(txCtx, rejectManagementAudit{sql, authent.AdminUpdateOAuthClient, denied})
		if err := clients.Update(txCtx, id, authent.OAuthClientPatch{DisplayName: new("Failed edit")}); !errors.Is(err, denied) {
			t.Fatalf("Update error = %v, want %v", err, denied)
		}
		mustAudit(t, tx.Commit())
		got, err := clients.List(request)
		mustAudit(t, err)
		if len(got) != 1 || got[0].ID != id || got[0].DisplayName != "Editor" || !slices.Equal(got[0].RedirectURIs, []string{first}) {
			t.Fatalf("registrations after failed edit = %+v", got)
		}

		events, err := s.AdminAuditEvents(request, tn.ID(), "", 100)
		mustAudit(t, err)
		var updateCount int
		for _, event := range events {
			if event.Action != authent.AdminUpdateOAuthClient {
				continue
			}
			updateCount++
			if event.Target.ResourceID != id || event.Actor.ID != "operator" {
				t.Fatalf("update attribution = %+v", event)
			}
			fields := event.Details.ChangedPolicyFields
			switch {
			case slices.Equal(fields, []string{"RedirectURIs"}) && event.Details.GrantsAndConsentInvalidated:
			case slices.Equal(fields, []string{"DisplayName"}) && !event.Details.GrantsAndConsentInvalidated:
			default:
				t.Fatalf("update details = %+v", event.Details)
			}
		}
		if updateCount != 2 {
			t.Fatalf("recorded updates = %d, want 2", updateCount)
		}
	})
}

func managementAuditFixture(t *testing.T, e *env) (*sqlstore.Store, *authent.Tenant, context.Context, *auditMailer, *auditDNS) {
	t.Helper()
	s := e.store(t, sqlstore.Config{})
	schema, err := rebac.ParseSchema("type user\ntype organization { relation admin: [user]\nrelation member: [user] }", nil)
	mustAudit(t, err)
	secrets, err := authent.AESGCM(authent.Key{ID: "audit", Bytes: []byte(strings.Repeat("a", 32))})
	mustAudit(t, err)
	mail, dns := &auditMailer{}, new(auditDNS)
	a, err := authent.New(authent.Config{
		Store: s, Secrets: secrets, ReBAC: schema, Organizations: &authent.OrganizationPolicy{Roles: []string{"admin", "member"}},
		Password: &authent.PasswordPolicy{Blocklist: []string{"unusable-password"}},
		APIKeys:  &authent.APIKeyPolicy{}, TOTP: &authent.TOTPPolicy{}, Mailer: mail, Resolver: dns,
	})
	mustAudit(t, err)
	tn, err := a.CreateTenant(ctx, "management-audit", authent.TenantSettings{
		Issuer: "https://issuer.example", ClientRegistration: &authent.ClientRegistrationPolicy{},
	})
	mustAudit(t, err)
	request, err := authent.WithAdminActor(ctx, authent.AdminActor{Kind: authent.AdminActorHuman, ID: "operator"}, "management-request")
	mustAudit(t, err)
	return s, tn, request, mail, dns
}

type auditMailer struct{ authent.Mail }

func (m *auditMailer) Send(_ context.Context, mail authent.Mail) error {
	m.Mail = mail
	return nil
}

type auditDNS string

func (d *auditDNS) LookupTXT(context.Context, string) ([]string, error) {
	return []string{string(*d)}, nil
}

type rejectManagementAudit struct {
	sqlstore.Connection
	action authent.AdminAuditAction
	err    error
}

func (c rejectManagementAudit) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if strings.Contains(query, "admin_audit_events") && len(args) > 4 && args[4] == string(c.action) {
		return nil, c.err
	}
	return c.Connection.ExecContext(ctx, query, args...)
}

func managementEvent(t *testing.T, events []authent.AdminAuditEvent, action authent.AdminAuditAction, target string) authent.AdminAuditEvent {
	t.Helper()
	for _, event := range events {
		if event.Action == action && (target == "" || event.Target.ResourceID == target) {
			return event
		}
	}
	t.Fatalf("missing %s event for %q", action, target)
	return authent.AdminAuditEvent{}
}

func managementRelated(t *testing.T, events []authent.AdminAuditEvent, parent authent.AdminAuditEvent, action authent.AdminAuditAction, target string) authent.AdminAuditEvent {
	t.Helper()
	if parent.Details == nil || parent.Details.OperationID == "" {
		t.Fatalf("missing operation ID on %+v", parent)
	}
	var related []authent.AdminAuditEvent
	for _, event := range events {
		if event.Details != nil && event.Details.OperationID == parent.Details.OperationID {
			related = append(related, event)
		}
	}
	return managementEvent(t, related, action, target)
}

func noManagementSecrets(t *testing.T, events []authent.AdminAuditEvent, secrets ...string) {
	t.Helper()
	raw, err := json.Marshal(events)
	mustAudit(t, err)
	for _, secret := range secrets {
		if secret == "" || strings.Contains(string(raw), secret) {
			t.Fatal("missing fixture secret or secret included in audit records")
		}
	}
}
