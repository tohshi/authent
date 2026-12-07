package sqlstore_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/sqlstore"
)

func TestAdminAuditHistoryFilters(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		org, empty := "org-42", ""
		base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		const first, second, third, fourth, fifth, sixth, seventh, eighth = "01900000-0000-7000-8000-000000000001", "01900000-0000-7000-8000-000000000002",
			"01900000-0000-7000-8000-000000000003", "01900000-0000-7000-8000-000000000004",
			"01900000-0000-7000-8000-000000000005", "01900000-0000-7000-8000-000000000006",
			"01900000-0000-7000-8000-000000000007", "01900000-0000-7000-8000-000000000008"
		// Each excluded event differs by just one filter.
		for _, row := range []struct {
			id, tenant, organization, kind, actor, action, resource string
			offset                                                  time.Duration
		}{
			{first, "alpha", org, "human", "same", "user.read", "resource", -time.Second},
			{second, "alpha", org, "human", "same", "user.read", "resource", 0},
			{third, "alpha", org, "human", "same", "user.read", "resource", time.Second},
			{fourth, "alpha", "", "human", "same", "user.read", "resource", 0},
			{fifth, "alpha", org, "service", "same", "user.read", "resource", 0},
			{sixth, "alpha", org, "human", "different", "user.read", "resource", 0},
			{seventh, "alpha", org, "human", "same", "user.sessions.read", "resource", 0},
			{eighth, "alpha", org, "human", "same", "user.read", "different", 0},
			{second, "beta", org, "human", "same", "user.read", "resource", 0},
		} {
			insertLegacyAudit(t, e, row.tenant, row.id, base.Add(row.offset), row.action, row.kind, row.actor, row.organization, row.resource)
		}
		query := sqlstore.AdminAuditQuery{From: base, Before: base.Add(time.Second),
			Organization: &org, ActorKind: authent.AdminActorHuman, ActorID: "same",
			Action: authent.AdminReadUser, ResourceID: "resource", Limit: 1}
		requireAuditPage(t, s, "alpha", query, second, false, second)
		requireAuditPage(t, s, "alpha", sqlstore.AdminAuditQuery{Organization: &empty}, fourth, false, fourth)
		requireAuditPage(t, s, "beta", sqlstore.AdminAuditQuery{}, second, false, second)
		requireAuditPage(t, s, "ALPHA", sqlstore.AdminAuditQuery{}, "", false)
		other := first
		if _, err := s.QueryAdminAuditEvents(ctx, "beta", sqlstore.AdminAuditQuery{AfterID: &other}); !errors.Is(err, sqlstore.ErrInvalidAdminAuditCursor) {
			t.Fatalf("query with another tenant's cursor = %v", err)
		}
		if _, err := s.QueryAdminAuditEvents(ctx, "alpha", sqlstore.AdminAuditQuery{Limit: 1001}); err == nil {
			t.Fatal("query with excessive page limit succeeded")
		}
	})
}

func TestAdminAuditHistoryRequestID(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		s := newEnv(t, b).store(t, sqlstore.Config{})
		actor := authent.AdminActor{Kind: authent.AdminActorService, ID: "support"}
		for _, entry := range []struct{ tenant, requestID string }{
			{"acme", "req-42"},
			{"acme", "REQ-42"},
			{"acme", ""},
			{"acme", "req-42"},
			{"other", "req-42"},
		} {
			request, err := authent.WithAdminActor(ctx, actor, entry.requestID)
			mustAudit(t, err)
			mustAudit(t, s.RecordAdminAuditRead(request, authent.AdminReadUser, authent.AdminAuditTarget{
				Tenant: entry.tenant, ResourceID: "user",
			}))
		}
		events := auditEvents(t, s, ctx, "acme")
		if len(events) != 4 {
			t.Fatalf("audit events = %d, want 4", len(events))
		}
		query := sqlstore.AdminAuditQuery{RequestID: "req-42", Limit: 1}
		page := requireAuditPage(t, s, "acme", query, events[0].ID, true, events[0].ID)
		query.AfterID = &page.NextID
		requireAuditPage(t, s, "acme", query, events[3].ID, false, events[3].ID)
		requireAuditPage(t, s, "acme", sqlstore.AdminAuditQuery{RequestID: "req-4"}, "", false)
	})
}

func TestAdminAuditActorTenant(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		const legacy = "01900000-0000-7000-8000-000000000001"
		e.exec(t, "ALTER TABLE @admin_audit_events DROP COLUMN actor_tenant")
		insertLegacyAudit(t, e, "acme", legacy, time.Now(), "user.read", "human", "same", "", "legacy")
		wantProblem(t, s.Check(ctx), "actor_tenant")
		columnType := "TEXT"
		if b.dialect == sqlstore.MySQL {
			columnType = "VARBINARY(64)"
		}
		e.exec(t, "ALTER TABLE @admin_audit_events ADD COLUMN actor_tenant "+columnType+" NOT NULL DEFAULT ''")
		mustAudit(t, s.Check(ctx))

		operator := authent.AdminActor{Kind: authent.AdminActorHuman, ID: "same", Tenant: "ops"}
		request, err := authent.WithAdminActor(ctx, operator, "req")
		mustAudit(t, err)
		for _, tenant := range []string{"acme", "other"} {
			mustAudit(t, s.RecordAdminAuditRead(request, authent.AdminReadUser, authent.AdminAuditTarget{Tenant: tenant, ResourceID: "user"}))
		}
		mustAudit(t, s.RecordAdminAuditRead(ctx, authent.AdminReadUser, authent.AdminAuditTarget{Tenant: "acme", ResourceID: "user"}))
		events := auditEvents(t, s, ctx, "acme")
		if len(events) != 3 || events[0].ID != legacy || events[0].Actor.Tenant != "" || events[1].Actor != operator {
			t.Fatalf("raw audit events = %+v", events)
		}

		query := sqlstore.AdminAuditQuery{ActorID: "same", ActorTenant: "ops"}
		page := requireAuditPage(t, s, "acme", query, events[1].ID, false, events[1].ID)
		if page.Events[0].Actor != operator {
			t.Errorf("filtered actor = %+v, want %+v", page.Events[0].Actor, operator)
		}
		query.ActorTenant = "OPS"
		requireAuditPage(t, s, "acme", query, "", false)
		page = requireAuditPage(t, s, "acme", sqlstore.AdminAuditQuery{ActorTenant: "acme"}, legacy, false, legacy)
		if page.Events[0].Actor.Tenant != "" {
			t.Errorf("legacy actor = %+v", page.Events[0].Actor)
		}
	})
}

func TestAdminAuditHistoryConcurrentCommits(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s, _, tn := newAdminAuditTenant(t, e)
		tenant := tn.ID()
		// Put the legacy head in the future. The next ID must sort later even
		// when its writer's clock is behind the previous ID's clock.
		const legacy = "f0000000-0000-7fff-b000-000000000001"
		insertLegacyAudit(t, e, tenant, legacy, time.Now(), "user.read", "human", "actor", "", "legacy")
		initial := requireAuditPage(t, s, tenant, sqlstore.AdminAuditQuery{Limit: 1}, legacy, false, legacy)

		tx, err := e.db.BeginTx(ctx, nil)
		mustAudit(t, err)
		defer tx.Rollback()
		txCtx := sqlstore.WithTx(ctx, tx)
		_, err = tn.UpdateSettings(txCtx, auditTenantSettings())
		mustAudit(t, err)
		inside := auditEvents(t, s, txCtx, tenant)
		if len(inside) != 2 || inside[0].ID != legacy || inside[1].ID <= legacy {
			t.Fatalf("audit events in the writing transaction = %+v", inside)
		}
		first := inside[1].ID
		if _, err := s.QueryAdminAuditEvents(txCtx, tenant, sqlstore.AdminAuditQuery{AfterID: &initial.NextID}); err == nil {
			t.Fatal("committed history query accepted a writing transaction")
		}

		writerCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		started := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			close(started)
			done <- s.RecordAdminAuditRead(writerCtx, authent.AdminReadUser, authent.AdminAuditTarget{
				Tenant: tenant, ResourceID: "second",
			})
		}()
		<-started
		select {
		case err := <-done:
			t.Fatalf("concurrent audit writer finished before the prior transaction: %v", err)
		case <-time.After(25 * time.Millisecond):
		}
		requireAuditPage(t, s, tenant, sqlstore.AdminAuditQuery{AfterID: &initial.NextID}, legacy, false)
		mustAudit(t, tx.Commit())
		mustAudit(t, <-done)

		page := requireAuditPage(t, s, tenant, sqlstore.AdminAuditQuery{AfterID: &initial.NextID, Limit: 1}, first, true, first)
		next, err := s.QueryAdminAuditEvents(ctx, tenant, sqlstore.AdminAuditQuery{AfterID: &page.NextID, Limit: 1})
		mustAudit(t, err)
		if len(next.Events) != 1 || next.Events[0].Target.ResourceID != "second" || next.NextID <= first || next.HasMore {
			t.Fatalf("next export page = %+v", next)
		}
	})
}

func TestAdminAuditHistoryRetention(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		const first, second, third, fourth = "01900000-0000-7000-8000-000000000001", "01900000-0000-7000-8000-000000000002",
			"01900000-0000-7000-8000-000000000003", "01900000-0000-7000-8000-000000000004"
		empty := requireAuditPage(t, s, "alpha", sqlstore.AdminAuditQuery{}, "", false)
		base := time.Now().UTC().Truncate(time.Hour)
		for i, id := range []string{first, second, third, fourth} {
			at := base.Add(-time.Hour)
			if i == 2 {
				at = base // Keep both this event and the older event after it.
			}
			insertLegacyAudit(t, e, "alpha", id, at, "user.read", "human", "actor", "org", id)
		}
		insertLegacyAudit(t, e, "beta", first, base.Add(-time.Hour), "user.read", "human", "actor", "org", first)

		request := sqlstore.AdminAuditQuery{AfterID: &empty.PrunedThroughID, Limit: 2}
		delivered := requireAuditPage(t, s, "alpha", request, second, true, first, second)
		request.AfterID = &delivered.NextID // Simulate the destination's saved checkpoint.
		requireAuditPage(t, s, "alpha", request, fourth, false, third, fourth)
		requireAuditPage(t, s, "alpha", request, fourth, false, third, fourth) // Retry at the same checkpoint.
		requireAuditPage(t, s, "alpha", sqlstore.AdminAuditQuery{}, fourth, false, first, second, third, fourth)

		removed, err := s.PruneAdminAuditEvents(ctx, "alpha", base)
		mustAudit(t, err)
		if removed != 2 {
			t.Fatalf("first prune removed %d events", removed)
		}
		for _, after := range []string{empty.PrunedThroughID, first} {
			if _, err := s.QueryAdminAuditEvents(ctx, "alpha", sqlstore.AdminAuditQuery{AfterID: &after}); !errors.Is(err, sqlstore.ErrAdminAuditCursorExpired) {
				t.Fatalf("query after pruned cursor %q = %v", after, err)
			}
		}
		requireAuditPage(t, s, "alpha", request, fourth, false, third, fourth)
		requireAuditPage(t, s, "beta", sqlstore.AdminAuditQuery{}, first, false, first)

		removed, err = s.PruneAdminAuditEvents(ctx, "alpha", base.Add(time.Nanosecond))
		mustAudit(t, err)
		if removed != 2 {
			t.Fatalf("second prune removed %d events", removed)
		}
		pruned := requireAuditPage(t, s, "alpha", sqlstore.AdminAuditQuery{}, fourth, false)
		if pruned.PrunedThroughID != fourth {
			t.Fatalf("pruned-through ID = %q, want %q", pruned.PrunedThroughID, fourth)
		}
		requireAuditPage(t, s, "alpha", sqlstore.AdminAuditQuery{AfterID: &pruned.NextID}, fourth, false)
		mustAudit(t, s.RecordAdminAuditRead(ctx, authent.AdminReadUser, authent.AdminAuditTarget{Tenant: "alpha", ResourceID: "next"}))
		next, err := s.QueryAdminAuditEvents(ctx, "alpha", sqlstore.AdminAuditQuery{AfterID: &pruned.NextID})
		mustAudit(t, err)
		if len(next.Events) != 1 || next.NextID <= fourth || next.Events[0].Target.ResourceID != "next" {
			t.Fatalf("page after pruning and appending = %+v", next)
		}
	})
}

func requireAuditPage(t *testing.T, s *sqlstore.Store, tenant string, q sqlstore.AdminAuditQuery, next string, more bool, ids ...string) sqlstore.AdminAuditPage {
	t.Helper()
	page, err := s.QueryAdminAuditEvents(ctx, tenant, q)
	mustAudit(t, err)
	var got []string
	for _, event := range page.Events {
		got = append(got, event.ID)
		if event.Target.Tenant != tenant {
			t.Errorf("query for %q returned another tenant's event: %+v", tenant, event)
		}
	}
	if !slices.Equal(got, ids) || page.NextID != next || page.HasMore != more {
		t.Fatalf("page = %v, next %q, more %t; want %v, next %q, more %t", got, page.NextID, page.HasMore, ids, next, more)
	}
	return page
}

func insertLegacyAudit(t *testing.T, e *env, tenant, id string, at time.Time, action, kind, actor, org, target string) {
	t.Helper()
	e.exec(t, "INSERT INTO @admin_audit_events (tenant_id, event_id, version, occurred_at, action, actor_kind, actor_id, organization_id, resource_id, outcome, request_id, details) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, 'succeeded', '', ?)",
		tenant, id, at.UnixNano(), action, kind, actor, org, []byte(target), []byte("null"))
}
