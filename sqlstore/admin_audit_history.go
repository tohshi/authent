package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tohshi/authent"
)

// ErrAdminAuditCursorExpired reports that retention removed records after a
// saved cursor. A caller must explicitly decide how to handle that gap.
var ErrAdminAuditCursorExpired = errors.New("sqlstore: admin audit cursor expired")

// ErrInvalidAdminAuditCursor reports that the supplied ID follows the
// pruning boundary but does not identify a retained event for the tenant.
var ErrInvalidAdminAuditCursor = errors.New("sqlstore: invalid admin audit cursor")

// AdminAuditQuery selects one page of tenant audit history. Use the same
// filters throughout a scan. Zero-valued filters are omitted.
type AdminAuditQuery struct {
	// AfterID points to the previous page's NextID. Nil starts at the
	// oldest retained event. A pointer to an empty ID resumes a scan that
	// started before any event or retention boundary existed.
	AfterID *string
	// Limit is the maximum number of events (1 to 1000). Zero defaults to 100.
	Limit int
	// From is inclusive and Before is exclusive. A zero time is unbounded.
	From, Before time.Time
	// Organization matches an exact organization ID. Point to an empty
	// string to select only events without an organization.
	Organization *string
	ActorKind    authent.AdminActorKind
	ActorID      string
	// ActorTenant matches the human actor's tenant. An event with no explicit
	// actor tenant matches its target tenant. An empty filter includes all actors.
	ActorTenant string
	Action      authent.AdminAuditAction
	ResourceID  string
	// RequestID matches the exact request ID supplied with authent.WithAdminActor.
	// An empty filter includes all events.
	RequestID string
}

// AdminAuditPage contains one page in increasing event ID order.
type AdminAuditPage struct {
	Events []authent.AdminAuditEvent
	// NextID is the last event ID or the supplied cursor if the page is empty.
	// A fresh, empty scan returns the pruning boundary, if one exists.
	NextID string
	// HasMore reports whether another matching event was visible at read time.
	// An export should keep polling after it reaches the end.
	HasMore bool
	// PrunedThroughID is the last ID removed by retention, or empty if no
	// events have been pruned. A new export can save it as its initial
	// checkpoint before processing any event.
	PrunedThroughID string
}

// QueryAdminAuditEvents reads one tenant's committed audit history. Call it
// outside any caller-owned transaction so an export cannot checkpoint an
// uncommitted event. Authorize the tenant and requested organization in the
// application before calling this method.
func (s *Store) QueryAdminAuditEvents(ctx context.Context, tenant string, query AdminAuditQuery) (AdminAuditPage, error) {
	if s.InTransaction(ctx) {
		return AdminAuditPage{}, fmt.Errorf("sqlstore: query admin audit history outside the caller transaction")
	}
	if !validAuditTargetID(tenant, 64) {
		return AdminAuditPage{}, fmt.Errorf("sqlstore: invalid admin audit tenant")
	}
	limit := query.Limit
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 1000 {
		return AdminAuditPage{}, fmt.Errorf("sqlstore: invalid admin audit page limit")
	}
	if !validAuditTime(query.From) || !validAuditTime(query.Before) ||
		!query.From.IsZero() && !query.Before.IsZero() && query.Before.Before(query.From) {
		return AdminAuditPage{}, fmt.Errorf("sqlstore: invalid admin audit time range")
	}
	var afterID string
	if query.AfterID != nil {
		afterID = *query.AfterID
	}
	events := s.table("admin_audit_events")
	eventID := s.auditIDOrder("e.event_id")
	// Retention metadata and the page must come from the same SQL snapshot.
	// The left joins also return a row with the boundary for an empty page.
	q := "SELECT COALESCE(r.pruned_through_id, ''), COALESCE(c.event_id, '')," +
		" COALESCE(e.tenant_id, ''), COALESCE(e.event_id, ''), COALESCE(e.version, 0), COALESCE(e.occurred_at, 0)," +
		" COALESCE(e.action, ''), COALESCE(e.actor_kind, ''), COALESCE(e.actor_id, '')," +
		" COALESCE(e.actor_tenant, ''), COALESCE(e.organization_id, '')," +
		" e.resource_id, COALESCE(e.outcome, ''), COALESCE(e.request_id, ''), e.details" +
		" FROM (SELECT 1) AS seed LEFT JOIN " + s.table("admin_audit_state") + " AS r ON r.tenant_id = ?" +
		" LEFT JOIN " + events + " AS c ON c.tenant_id = ? AND c.event_id = ?" +
		" LEFT JOIN " + events + " AS e ON e.tenant_id = ? AND " + eventID + " > ?"
	args := []any{tenant, tenant, afterID, tenant, afterID}
	if !query.From.IsZero() {
		q += " AND e.occurred_at >= ?"
		args = append(args, query.From.UnixNano())
	}
	if !query.Before.IsZero() {
		q += " AND e.occurred_at < ?"
		args = append(args, query.Before.UnixNano())
	}
	if query.Organization != nil {
		q += " AND e.organization_id = ?"
		args = append(args, *query.Organization)
	}
	if query.ActorKind != "" {
		q += " AND e.actor_kind = ?"
		args = append(args, string(query.ActorKind))
	}
	if query.ActorID != "" {
		q += " AND e.actor_id = ?"
		args = append(args, query.ActorID)
	}
	if query.ActorTenant != "" {
		q += " AND e.actor_kind = 'human' AND COALESCE(NULLIF(e.actor_tenant, ''), e.tenant_id) = ?"
		args = append(args, query.ActorTenant)
	}
	if query.Action != "" {
		q += " AND e.action = ?"
		args = append(args, string(query.Action))
	}
	if query.ResourceID != "" {
		q += " AND e.resource_id = ?"
		args = append(args, []byte(query.ResourceID))
	}
	if query.RequestID != "" {
		q += " AND e.request_id = ?"
		args = append(args, query.RequestID)
	}
	q += " ORDER BY " + eventID + " LIMIT ?"
	rows, err := s.db.QueryContext(ctx, s.rebind(q), append(args, limit+1)...)
	if err != nil {
		return AdminAuditPage{}, fmt.Errorf("sqlstore: querying admin audit events: %w", err)
	}
	defer rows.Close()

	page := AdminAuditPage{NextID: afterID}
	for rows.Next() {
		var pruned, found string
		e, err := scanAdminAuditEvent(rows, &pruned, &found)
		if err != nil {
			return AdminAuditPage{}, err
		}
		if query.AfterID != nil {
			if afterID < pruned {
				return AdminAuditPage{}, ErrAdminAuditCursorExpired
			}
			if found != afterID && afterID != pruned {
				return AdminAuditPage{}, ErrInvalidAdminAuditCursor
			}
		}
		page.PrunedThroughID = pruned
		if e.ID == "" {
			page.NextID = max(page.NextID, pruned)
			break
		}
		if len(page.Events) == limit {
			page.HasMore = true
			break
		}
		page.Events = append(page.Events, e)
		page.NextID = e.ID
	}
	if err := rows.Err(); err != nil {
		return AdminAuditPage{}, fmt.Errorf("sqlstore: reading admin audit history: %w", err)
	}
	return page, nil
}

// PruneAdminAuditEvents removes the oldest contiguous prefix of a tenant's
// audit history whose occurrence times are strictly before cutoff. It stops
// at the first event at or after cutoff, so an out-of-order timestamp can
// retain some older events longer. Schedule pruning independently of export
// progress. A zero cutoff is invalid. Pruning joins the transaction in ctx.
func (s *Store) PruneAdminAuditEvents(ctx context.Context, tenant string, cutoff time.Time) (int64, error) {
	if !validAuditTargetID(tenant, 64) || cutoff.IsZero() || !validAuditTime(cutoff) {
		return 0, fmt.Errorf("sqlstore: invalid admin audit retention parameters")
	}
	var removed int64
	err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		state, err := s.lockAdminAuditState(ctx, tx, tenant)
		if err != nil || state.last == state.pruned {
			return err
		}
		events := s.table("admin_audit_events")
		id := s.auditIDOrder("event_id")
		first := "SELECT event_id FROM " + events + " WHERE tenant_id = ? AND occurred_at >= ? ORDER BY " + id + " LIMIT 1"
		var retain string
		err = tx.QueryRowContext(ctx, s.rebind(first+s.auditCurrentRead()), tenant, cutoff.UnixNano()).Scan(&retain)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			state.pruned = state.last
		case err != nil:
			return fmt.Errorf("sqlstore: finding admin audit retention boundary: %w", err)
		default:
			lastExpired := "SELECT event_id FROM " + events + " WHERE tenant_id = ? AND " + id + " < ? ORDER BY " + id + " DESC LIMIT 1"
			if err := tx.QueryRowContext(ctx, s.rebind(lastExpired+s.auditCurrentRead()), tenant, retain).Scan(&state.pruned); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return nil
				}
				return fmt.Errorf("sqlstore: finding last expired admin audit event: %w", err)
			}
		}
		q := "DELETE FROM " + events + " WHERE tenant_id = ? AND " + id + " <= ?"
		res, err := tx.ExecContext(ctx, s.rebind(q), tenant, state.pruned)
		if err != nil {
			return fmt.Errorf("sqlstore: pruning admin audit events: %w", err)
		}
		removed, err = res.RowsAffected()
		if err != nil {
			return fmt.Errorf("sqlstore: counting pruned admin audit events: %w", err)
		}
		return s.saveAdminAuditState(ctx, tx, tenant, state)
	})
	if err != nil {
		return 0, err
	}
	return removed, nil
}

func validAuditTime(t time.Time) bool {
	return t.IsZero() || unixNano(t.UnixNano()).Equal(t)
}

func (s *Store) auditIDOrder(col string) string {
	return col + s.pick(` COLLATE "C"`, "", "")
}

func (s *Store) auditCurrentRead() string {
	// A MySQL REPEATABLE READ snapshot may predate acquiring the writer lock.
	return s.pick("", " FOR UPDATE", "")
}

type adminAuditState struct {
	last, pruned string
}

// Entries allocate IDs while holding the tenant row until commit. This runs in
// the same transaction as the event, so a later ID cannot become visible first.
func (s *Store) lockAdminAuditState(ctx context.Context, tx Connection, tenant string) (adminAuditState, error) {
	table := s.table("admin_audit_state")
	seed := "INSERT INTO " + table + " (tenant_id, last_id, pruned_through_id) VALUES (?, '', '')"
	seed += s.pick(" ON CONFLICT DO NOTHING", " ON DUPLICATE KEY UPDATE tenant_id = tenant_id", " ON CONFLICT DO NOTHING")
	var state adminAuditState
	if _, err := tx.ExecContext(ctx, s.rebind(seed), tenant); err != nil {
		return state, fmt.Errorf("sqlstore: initializing admin audit state: %w", err)
	}
	head := "SELECT last_id, pruned_through_id FROM " + table + " WHERE tenant_id = ?" +
		s.pick(" FOR UPDATE", " FOR UPDATE", "")
	if err := tx.QueryRowContext(ctx, s.rebind(head), tenant).Scan(&state.last, &state.pruned); err != nil {
		return state, fmt.Errorf("sqlstore: locking admin audit state: %w", err)
	}
	if state.last == "" {
		// A tenant may already have events written before state tracking was
		// introduced. Start the new stream after those original IDs.
		legacy := "SELECT event_id FROM " + s.table("admin_audit_events") + " WHERE tenant_id = ? ORDER BY " +
			s.auditIDOrder("event_id") + " DESC LIMIT 1"
		if err := tx.QueryRowContext(ctx, s.rebind(legacy), tenant).Scan(&state.last); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return state, fmt.Errorf("sqlstore: reading legacy admin audit head: %w", err)
		}
	}
	return state, nil
}

func (s *Store) saveAdminAuditState(ctx context.Context, tx Connection, tenant string, state adminAuditState) error {
	q := "UPDATE " + s.table("admin_audit_state") + " SET last_id = ?, pruned_through_id = ? WHERE tenant_id = ?"
	if _, err := tx.ExecContext(ctx, s.rebind(q), state.last, state.pruned, tenant); err != nil {
		return fmt.Errorf("sqlstore: updating admin audit state: %w", err)
	}
	return nil
}

// nextAdminAuditID keeps the random low 62 bits of a UUIDv7. If its timestamp
// and rand_a prefix cannot advance the stream, increment the last rand_a,
// carrying into the logical timestamp when necessary.
func nextAdminAuditID(last, candidate string) (string, error) {
	const prefixLen = 18
	if last == "" {
		return candidate, nil
	}
	if len(last) != 36 {
		return "", fmt.Errorf("sqlstore: invalid last admin audit ID")
	}
	if candidate > last {
		return candidate, nil
	}
	prefix, err := strconv.ParseUint(strings.ReplaceAll(last[:prefixLen], "-", ""), 16, 64)
	if err != nil || prefix>>16 == 1<<48-1 && prefix&0xfff == 0xfff {
		return "", fmt.Errorf("sqlstore: cannot advance admin audit ID")
	}
	timestamp, counter := prefix>>16, prefix&0xfff
	counter++
	timestamp += counter >> 12
	return fmt.Sprintf("%08x-%04x-7%03x%s", timestamp>>16, timestamp&0xffff, counter&0xfff, candidate[prefixLen:]), nil
}
