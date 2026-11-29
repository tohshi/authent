package sqlstore_test

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/session"
	"github.com/tohshi/authent/sqlstore"
)

// TestPostgresDeleteSessionsRacingRotate checks that signing a user out
// everywhere cannot miss a session that is being rotated at the same
// time: in PostgreSQL, the DELETE alone would not see a row inserted after
// it took its snapshot.
func TestPostgresDeleteSessionsRacingRotate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b := backends[0]
	e := newEnv(t, b)
	st := e.store(t, sqlstore.Config{})
	table := e.prefix + "sessions"
	fn := e.prefix + "block_subject_delete"
	m, err := session.NewManager(session.Scoped(st, "t"))
	if err != nil {
		t.Fatal(err)
	}
	oldToken, _, err := m.Create(ctx, authn.Principal{Subject: "alice", Method: authn.MethodPassword})
	if err != nil {
		t.Fatal(err)
	}

	lockID := time.Now().UnixNano()
	blocker, err := e.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	if _, err := blocker.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockID); err != nil {
		t.Fatal(err)
	}
	locked := true
	defer func() {
		if locked {
			blocker.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", lockID)
		}
	}()

	// Hold the subject's DELETE after it has taken its locks.
	createFn := fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF strpos(current_query(), 'AND subject = ') > 0 THEN
    PERFORM pg_advisory_xact_lock(%d);
  END IF;
  RETURN NULL;
END $$`, fn, lockID)
	if _, err := e.db.ExecContext(ctx, createFn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.db.Exec("DROP FUNCTION " + fn + "() CASCADE") })
	if _, err := e.db.ExecContext(ctx, "CREATE TRIGGER block_subject_delete BEFORE DELETE ON "+table+" FOR EACH STATEMENT EXECUTE FUNCTION "+fn+"()"); err != nil {
		t.Fatal(err)
	}

	revokeDone := make(chan error, 1)
	go func() { revokeDone <- m.RevokeAll(ctx, "alice") }()
	waitForLock(t, ctx, e.db, table, "DELETE", "advisory")

	type rotation struct {
		token string
		err   error
	}
	rotateDone := make(chan rotation, 1)
	go func() {
		token, _, err := m.Rotate(ctx, oldToken)
		rotateDone <- rotation{token, err}
	}()
	// Without the table lock, rotation completes while RevokeAll is held;
	// with it, the rotation's first write waits until revocation ends.
	deadline := time.Now().Add(5 * time.Second)
wait:
	for time.Now().Before(deadline) {
		select {
		case result := <-rotateDone:
			rotateDone <- result
			break wait
		default:
		}
		if lockWaiting(t, ctx, e.db, table, "", "relation") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := blocker.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", lockID); err != nil {
		t.Fatal(err)
	}
	locked = false
	if err := <-revokeDone; err != nil {
		t.Fatal(err)
	}
	result := <-rotateDone
	if result.err != nil && result.token != "" {
		t.Fatalf("Rotate returned a token with an error: %v", result.err)
	}
	if sessions, err := m.List(ctx, "alice"); err != nil || len(sessions) != 0 {
		t.Fatalf("RevokeAll left %d sessions after racing Rotate: %v", len(sessions), err)
	}
}

func waitForLock(t *testing.T, ctx context.Context, db *sql.DB, table, verb, event string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if lockWaiting(t, ctx, db, table, verb, event) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s on %s did not wait for a %s lock", verb, table, event)
}

func lockWaiting(t *testing.T, ctx context.Context, db *sql.DB, table, verb, event string) bool {
	t.Helper()
	var waiting bool
	pattern := verb + `% "` + strings.ReplaceAll(table, "_", `\_`) + `"%`
	err := db.QueryRowContext(ctx, `SELECT EXISTS (
    SELECT 1 FROM pg_stat_activity
    WHERE wait_event_type = 'Lock' AND wait_event = $1 AND query LIKE $2
)`, event, pattern).Scan(&waiting)
	if err != nil {
		t.Fatal(err)
	}
	return waiting
}
