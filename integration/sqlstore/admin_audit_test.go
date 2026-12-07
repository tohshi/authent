package sqlstore_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/sqlstore"
)

func TestAdminAuditMutations(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s, a, tn := newAdminAuditTenant(t, e)
		user, err := s.CreateIdentity(ctx, tn.ID(), core.NewIdentity{Email: "alice@example.com"}, "password-hash-marker", core.Hooks{})
		mustAudit(t, err)
		var hash totp.RecoveryCodeHash
		copy(hash[:], "recovery-code-marker")
		mustAudit(t, s.EnrollTOTP(ctx, tn.ID(), user.ID, core.TOTP{Secret: []byte("totp-secret-marker")}, []totp.RecoveryCodeHash{hash}))

		actor := authent.AdminActor{Kind: authent.AdminActorHuman, ID: "admin-42", Tenant: "ops"}
		request, err := authent.WithAdminActor(ctx, actor, "request-42")
		mustAudit(t, err)
		settings := auditTenantSettings()
		settings.AdaptiveMFA = authent.AdaptiveMFAReportOnly
		settings.Providers = []authent.Provider{
			authent.Google("provider-id-marker", "provider-secret-marker", "https://app.example.com/callback"),
		}
		tx, err := e.db.BeginTx(ctx, nil)
		mustAudit(t, err)
		defer tx.Rollback()
		txCtx := sqlstore.WithTx(request, tx)
		_, err = tn.UpdateSettings(txCtx, settings)
		mustAudit(t, err)
		mustAudit(t, tn.Users().RemoveFactors(txCtx, user.ID))
		inside := auditEvents(t, s, txCtx, tn.ID())
		if len(inside) != 2 {
			t.Fatalf("audit rows inside transaction = %+v", inside)
		}
		mustAudit(t, tx.Rollback())
		if got := auditEvents(t, s, ctx, tn.ID()); len(got) != 0 {
			t.Fatalf("audit rows after rollback = %+v", got)
		}
		reloaded, err := a.Tenant(ctx, tn.ID())
		mustAudit(t, err)
		if got := reloaded.Settings(); got.Policy != nil || got.AdaptiveMFA != "" {
			t.Fatal("tenant settings survived rollback")
		}
		_, err = s.TOTP(ctx, tn.ID(), user.ID)
		mustAudit(t, err)

		tx, err = e.db.BeginTx(ctx, nil)
		mustAudit(t, err)
		defer tx.Rollback()
		txCtx = sqlstore.WithTx(request, tx)
		_, err = tn.UpdateSettings(txCtx, settings)
		mustAudit(t, err)
		mustAudit(t, tn.Users().RemoveFactors(txCtx, user.ID))
		mustAudit(t, tx.Commit())
		reloaded, err = a.Tenant(ctx, tn.ID())
		mustAudit(t, err)
		if got := reloaded.Settings().AdaptiveMFA; got != authent.AdaptiveMFAReportOnly {
			t.Fatalf("persisted adaptive MFA mode = %q", got)
		}

		events := auditEvents(t, s, ctx, tn.ID())
		if len(events) != 2 || events[0].ID == events[1].ID {
			t.Fatalf("committed audit rows = %+v", events)
		}
		for _, event := range events {
			if event.ID == "" || event.Version != 1 || event.OccurredAt.IsZero() ||
				event.Actor != actor || event.RequestID != "request-42" ||
				event.Target.Tenant != tn.ID() || event.Target.Organization != "" ||
				event.Outcome != authent.AdminAuditSucceeded {
				t.Errorf("audit metadata = %+v", event)
			}
			switch event.Action {
			case authent.AdminUpdateTenantSettings:
				if event.Target.ResourceID != tn.ID() || event.Details == nil ||
					!slices.Equal(event.Details.ChangedPolicyFields, []string{"social_sign_up"}) ||
					!slices.Contains(event.Details.ChangedSettingsFields, "adaptive_mfa") {
					t.Errorf("tenant audit record = %+v, details = %+v", event, event.Details)
				}
			case authent.AdminRemoveUserFactors:
				if event.Target.ResourceID != user.ID || event.Details == nil ||
					event.Details.FactorsRemoved == nil || !*event.Details.FactorsRemoved {
					t.Errorf("MFA audit record = %+v, details = %+v", event, event.Details)
				}
			default:
				t.Errorf("unexpected audit action %q", event.Action)
			}
			if event.ID == events[1].ID && event.Action == events[0].Action {
				t.Errorf("duplicate audit action %q", event.Action)
			}
		}
		raw, err := json.Marshal(events)
		mustAudit(t, err)
		for _, secret := range []string{
			"alice@example.com", "password_blocklist", "blocked-password-marker", "password-hash-marker",
			"totp-secret-marker", "recovery-code-marker", "provider-id-marker", "provider-secret-marker",
		} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("audit record contains %q", secret)
			}
		}
		page, err := s.AdminAuditEvents(ctx, tn.ID(), events[0].ID, 1)
		if err != nil || len(page) != 1 || page[0].ID != events[1].ID {
			t.Fatalf("next audit page = %+v, %v", page, err)
		}
		other, err := a.CreateTenant(ctx, "other", authent.TenantSettings{})
		mustAudit(t, err)
		if err := other.Users().RemoveFactors(request, user.ID); authent.CodeOf(err) != authent.CodeUserNotFound {
			t.Fatalf("cross-tenant MFA removal = %v", err)
		}
		for _, id := range []string{other.ID(), strings.ToUpper(tn.ID()), tn.ID() + " "} {
			if got := auditEvents(t, s, ctx, id); len(got) != 0 {
				t.Fatalf("audit rows for %q = %+v", id, got)
			}
		}

		mustAudit(t, tn.Users().RemoveFactors(ctx, user.ID))
		account, err := s.AccountEvents(ctx, tn.ID(), 20)
		mustAudit(t, err)
		var changes int
		for _, event := range account {
			if event.Type == authent.AccountFactorsChanged {
				changes++
				if event.Subject != user.ID {
					t.Errorf("account event subject = %q", event.Subject)
				}
			}
		}
		if changes != 2 { // enrollment and one removal
			t.Errorf("factor account events = %d, want 2", changes)
		}
		var noOp int
		for _, event := range auditEvents(t, s, ctx, tn.ID()) {
			if event.Actor.Kind == authent.AdminActorUnattributed && event.Details != nil &&
				event.Details.FactorsRemoved != nil && !*event.Details.FactorsRemoved {
				noOp++
			}
		}
		if noOp != 1 {
			t.Errorf("unattributed no-op audit events = %d, want 1", noOp)
		}
	})
}

func TestAdminAuditWriteFailureRollsBack(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s, a, tn := newAdminAuditTenant(t, e)
		user, err := s.CreateIdentity(ctx, tn.ID(), core.NewIdentity{Email: "alice@example.com"}, "", core.Hooks{})
		mustAudit(t, err)
		mustAudit(t, s.EnrollTOTP(ctx, tn.ID(), user.ID, core.TOTP{Secret: []byte("sealed")}, nil))
		e.exec(t, "DROP TABLE @admin_audit_events")
		wantProblem(t, s.Check(ctx), "admin_audit_events")
		if _, err := tn.UpdateSettings(ctx, auditTenantSettings()); err == nil {
			t.Fatal("standalone tenant update succeeded without an audit row")
		}
		if err := tn.Users().RemoveFactors(ctx, user.ID); err == nil {
			t.Fatal("standalone MFA removal succeeded without an audit row")
		}

		tx, err := e.db.BeginTx(ctx, nil)
		mustAudit(t, err)
		defer tx.Rollback()
		txCtx := sqlstore.WithTx(ctx, tx)
		if _, err := tn.UpdateSettings(txCtx, auditTenantSettings()); err == nil {
			t.Fatal("tenant update succeeded without an audit row")
		}
		if err := tn.Users().RemoveFactors(txCtx, user.ID); err == nil {
			t.Fatal("MFA removal succeeded without an audit row")
		}
		mustAudit(t, tx.Commit())

		reloaded, err := a.Tenant(ctx, tn.ID())
		mustAudit(t, err)
		if reloaded.Settings().Policy != nil {
			t.Fatal("tenant policy survived the audit write failure")
		}
		_, err = s.TOTP(ctx, tn.ID(), user.ID)
		mustAudit(t, err)
		account, err := s.AccountEvents(ctx, tn.ID(), 20)
		mustAudit(t, err)
		if len(account) != 2 || account[1].Type != authent.AccountFactorsChanged {
			t.Fatalf("account events after audit write failure = %+v", account)
		}
	})
}

func TestAdminAuditCanceledWriteRollsBack(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		_, a, tn := newAdminAuditTenant(t, e)
		tx, err := e.db.BeginTx(ctx, nil)
		mustAudit(t, err)
		defer tx.Rollback()
		request, cancel := context.WithCancel(ctx)
		defer cancel()
		conn, _ := sqlstore.ConnectionFrom(sqlstore.WithTx(request, tx))
		request = sqlstore.WithConnection(request, cancelAdminAuditInsert{conn, cancel})
		if _, err := tn.UpdateSettings(request, auditTenantSettings()); !errors.Is(err, context.Canceled) {
			t.Fatalf("tenant update was not canceled: %v", err)
		}
		mustAudit(t, tx.Commit())
		reloaded, err := a.Tenant(ctx, tn.ID())
		mustAudit(t, err)
		if reloaded.Settings().Policy != nil {
			t.Fatal("tenant policy survived the canceled audit write")
		}
	})
}

type cancelAdminAuditInsert struct {
	sqlstore.Connection
	cancel context.CancelFunc
}

func (c cancelAdminAuditInsert) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if strings.HasPrefix(query, "INSERT INTO ") && strings.Contains(query, "admin_audit_events") {
		c.cancel()
		return nil, ctx.Err()
	}
	return c.Connection.ExecContext(ctx, query, args...)
}

func TestAdminAuditAttempts(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s, _, tn := newAdminAuditTenant(t, e)
		target := authent.AdminAuditTarget{Tenant: tn.ID(), Organization: "org-42", ResourceID: "user-42"}
		tx, err := e.db.BeginTx(ctx, nil)
		mustAudit(t, err)
		defer tx.Rollback()
		txCtx := sqlstore.WithTx(ctx, tx)
		mustAudit(t, tx.Rollback())

		for _, attempt := range []struct {
			kind    authent.AdminActorKind
			outcome authent.AdminAuditOutcome
		}{
			{authent.AdminActorSCIM, authent.AdminAuditDenied},
			{authent.AdminActorService, authent.AdminAuditRejected},
			{authent.AdminActorSystem, authent.AdminAuditFailed},
		} {
			request, err := authent.WithAdminActor(txCtx, authent.AdminActor{Kind: attempt.kind, ID: "principal"}, "request-43")
			mustAudit(t, err)
			// Even a context carrying the finished transaction can record
			// an attempt on the base connection.
			mustAudit(t, s.RecordAdminAuditAttempt(request, authent.AdminRemoveUserFactors, target, attempt.outcome))
		}
		if err := s.RecordAdminAuditAttempt(ctx, authent.AdminRemoveUserFactors, target, authent.AdminAuditSucceeded); err == nil {
			t.Fatal("recorded success through the attempt API")
		}
		if err := s.RecordAdminAuditAttempt(ctx, "user.unknown", target, authent.AdminAuditDenied); err == nil {
			t.Fatal("recorded an attempt for an unknown action")
		}
		if err := s.RecordAdminAuditRead(ctx, authent.AdminRemoveUserFactors, target); err == nil {
			t.Fatal("recorded a mutation through the read API")
		}
		got := auditEvents(t, s, ctx, tn.ID())
		if len(got) != 3 {
			t.Fatalf("attempts = %+v", got)
		}
		want := map[authent.AdminAuditOutcome]authent.AdminActorKind{
			authent.AdminAuditDenied: authent.AdminActorSCIM, authent.AdminAuditRejected: authent.AdminActorService, authent.AdminAuditFailed: authent.AdminActorSystem,
		}
		for _, event := range got {
			if event.Target != target || event.Details != nil || event.Actor.ID != "principal" ||
				event.Actor.Kind != want[event.Outcome] || event.RequestID != "request-43" ||
				event.Action != authent.AdminRemoveUserFactors {
				t.Errorf("attempt = %+v", event)
			}
			delete(want, event.Outcome)
		}
	})
}

func TestAdminAuditActorValidation(t *testing.T) {
	for _, actor := range []authent.AdminActor{
		{Kind: authent.AdminActorHuman},
		{Kind: authent.AdminActorHuman, ID: "bad\nactor"},
		{Kind: authent.AdminActorHuman, ID: string([]byte{255})},
		{Kind: authent.AdminActorHuman, ID: strings.Repeat("a", 256)},
		{Kind: authent.AdminActorHuman, ID: "admin", Tenant: "Ops"},
		{Kind: authent.AdminActorHuman, ID: "admin", Tenant: "ops/tenant"},
		{Kind: authent.AdminActorHuman, ID: "admin", Tenant: "ops\n"},
		{Kind: authent.AdminActorHuman, ID: "admin", Tenant: strings.Repeat("a", 65)},
		{Kind: authent.AdminActorService, ID: "service", Tenant: "ops"},
		{Kind: authent.AdminActorUnattributed, ID: "unknown"},
	} {
		if _, err := authent.WithAdminActor(ctx, actor, "req"); !errors.Is(err, authent.ErrInvalidInput) {
			t.Errorf("WithAdminActor(%+v) = %v", actor, err)
		}
	}
	for _, tenant := range []string{"", authent.DefaultTenantID, "ops-" + strings.Repeat("a", 58) + "_7"} {
		actor := authent.AdminActor{Kind: authent.AdminActorHuman, ID: "admin", Tenant: tenant}
		request, err := authent.WithAdminActor(ctx, actor, "req")
		mustAudit(t, err)
		if got, id := authent.AdminActorFrom(request); got != actor || id != "req" {
			t.Errorf("AdminActorFrom = %+v, %q; want %+v, req", got, id, actor)
		}
	}
	if _, err := authent.WithAdminActor(ctx, authent.AdminActor{Kind: authent.AdminActorHuman, ID: "admin"}, strings.Repeat("a", 129)); !errors.Is(err, authent.ErrInvalidInput) {
		t.Errorf("WithAdminActor with oversized request ID = %v", err)
	}
}

func newAdminAuditTenant(t *testing.T, e *env) (*sqlstore.Store, *authent.Auth, *authent.Tenant) {
	t.Helper()
	s := e.store(t, sqlstore.Config{})
	secrets, err := authent.AESGCM(authent.Key{ID: "audit1", Bytes: bytes.Repeat([]byte{7}, 32)})
	mustAudit(t, err)
	a, err := authent.New(authent.Config{
		Store: s, Secrets: secrets,
		Password:          &authent.PasswordPolicy{Blocklist: []string{"operator-blocklist-marker"}},
		RememberDeviceKey: bytes.Repeat([]byte{8}, 32),
	})
	mustAudit(t, err)
	tn, err := a.CreateTenant(ctx, "tenant-audit", authent.TenantSettings{})
	mustAudit(t, err)
	return s, a, tn
}

func auditTenantSettings() authent.TenantSettings {
	disabled := false
	return authent.TenantSettings{Policy: &authent.TenantPolicy{
		SocialSignUp: &disabled, PasswordBlocklist: []string{"blocked-password-marker"},
	}}
}

func auditEvents(t *testing.T, s *sqlstore.Store, ctx context.Context, tenant string) []authent.AdminAuditEvent {
	t.Helper()
	events, err := s.AdminAuditEvents(ctx, tenant, "", 20)
	mustAudit(t, err)
	return events
}

func mustAudit(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
