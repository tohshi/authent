package sqlstore

import (
	"context"
	"fmt"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/session"
)

func (s *Store) accountEventSchema() []string {
	return s.createTable("account_events", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"event_id " + s.pick("TEXT", "VARBINARY(36)", "TEXT") + " NOT NULL",
		"event_type " + s.pick("TEXT", "VARBINARY(32)", "TEXT") + " NOT NULL",
		"occurred_at BIGINT NOT NULL",
		"subject " + s.pick("TEXT", "VARBINARY(255)", "TEXT") + " NOT NULL",
		"code " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"client_ip " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"user_agent " + s.pick("TEXT", "VARBINARY(512)", "TEXT") + " NOT NULL",
		"PRIMARY KEY (tenant_id, event_id)",
	}, map[string]string{"account_events_pending_idx": "tenant_id, occurred_at, event_id"})
}

func (s *Store) writeAccountEvent(ctx context.Context, tx Connection, tenant, subject string, kind core.AccountEventType, code string) error {
	c := session.ClientFrom(ctx)
	q := s.rebind("INSERT INTO " + s.table("account_events") +
		" (tenant_id, event_id, event_type, occurred_at, subject, code, client_ip, user_agent) VALUES (?,?,?,?,?,?,?,?)")
	_, err := tx.ExecContext(ctx, q, tenant, core.NewUUIDv7(), string(kind), s.now().UnixNano(), subject, code, c.IP, c.UserAgent)
	if err != nil {
		return fmt.Errorf("sqlstore: inserting account event: %w", err)
	}
	return nil
}

func (s *Store) RecordAccountEvent(ctx context.Context, tenant, subject string, kind core.AccountEventType, code string) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		return s.writeAccountEvent(ctx, tx, tenant, subject, kind, code)
	})
}

// AccountEvents reads up to limit unacknowledged events of tenant, oldest
// first by occurrence time with ID as a tie breaker. It does not claim
// them, so concurrent consumers can see the same event. Use ID for
// deduplication. A nonpositive limit returns no events.
func (s *Store) AccountEvents(ctx context.Context, tenant string, limit int) ([]authent.AccountEvent, error) {
	if limit <= 0 {
		return nil, nil
	}
	q := s.rebind("SELECT event_id, event_type, occurred_at, subject, code, client_ip, user_agent FROM " +
		s.table("account_events") + " WHERE tenant_id = ? ORDER BY occurred_at, event_id LIMIT ?")
	rows, err := s.conn(ctx).QueryContext(ctx, q, tenant, limit)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing account events: %w", err)
	}
	defer rows.Close()
	var out []authent.AccountEvent
	for rows.Next() {
		e := authent.AccountEvent{Tenant: tenant}
		var at int64
		if err := rows.Scan(&e.ID, &e.Type, &at, &e.Subject, &e.Code, &e.IP, &e.UserAgent); err != nil {
			return nil, fmt.Errorf("sqlstore: reading account event: %w", err)
		}
		e.OccurredAt = unixNano(at).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// AcknowledgeAccountEvent deletes an event after successful delivery.
// Acknowledging an unknown ID or acknowledging twice is harmless.
func (s *Store) AcknowledgeAccountEvent(ctx context.Context, tenant, id string) error {
	q := s.rebind("DELETE FROM " + s.table("account_events") + " WHERE tenant_id = ? AND event_id = ?")
	if _, err := s.conn(ctx).ExecContext(ctx, q, tenant, id); err != nil {
		return fmt.Errorf("sqlstore: acknowledging account event: %w", err)
	}
	return nil
}
