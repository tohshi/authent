package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"iter"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/rebac"
)

const liveTuple = int64(math.MaxInt64)

var tupleColumns = []string{"object_type", "object_id", "relation", "subject_type", "subject_id", "subject_relation"}

func (s *Store) relationshipSchema() []string {
	out := s.createTable("rebac_revisions", []string{
		"tenant_id " + s.tenantType() + " NOT NULL PRIMARY KEY",
		"rev BIGINT NOT NULL",
		"pruned_rev BIGINT NOT NULL",
	}, nil)
	text := s.pick(`TEXT COLLATE "C"`, "VARBINARY(64)", "TEXT")
	id := s.pick(`TEXT COLLATE "C"`, "VARBINARY("+strconv.Itoa(rebac.MaxIDLength)+")", "TEXT")
	caveat := s.pick(`TEXT COLLATE "C"`, "VARBINARY("+strconv.Itoa(rebac.MaxCaveatContextLength)+")", "TEXT")
	return append(out, s.createTable("rebac_tuples", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"object_type " + text + " NOT NULL",
		"object_id " + id + " NOT NULL",
		"relation " + text + " NOT NULL",
		"subject_type " + text + " NOT NULL",
		"subject_id " + id + " NOT NULL",
		"subject_relation " + text + " NOT NULL",
		"caveat_name " + text + " NOT NULL",
		"caveat_context " + caveat + " NOT NULL",
		"created_rev BIGINT NOT NULL",
		"deleted_rev BIGINT NOT NULL",
		"PRIMARY KEY (tenant_id, " + strings.Join(tupleColumns, ", ") + ", deleted_rev)",
	}, map[string]string{
		"rebac_subject_idx": "tenant_id, subject_type, subject_id, subject_relation",
		"rebac_created_idx": "tenant_id, created_rev",
		"rebac_deleted_idx": "tenant_id, deleted_rev",
	})...)
}

type relationshipStatements struct {
	seed, bump, head, horizon string
	insert, delete, replace   string
	deleteReference, prune    string
	selectTuples              string
}

func (s *Store) buildRelationshipStatements() relationshipStatements {
	revisions, tuples := s.table("rebac_revisions"), s.table("rebac_tuples")
	seed := "INSERT INTO " + revisions + " (tenant_id, rev, pruned_rev) VALUES (?, 0, 0)"
	insert := "INSERT INTO " + tuples + " (tenant_id, " + strings.Join(tupleColumns, ", ") +
		", caveat_name, caveat_context, created_rev, deleted_rev) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
	if s.dialect == MySQL {
		seed += " ON DUPLICATE KEY UPDATE tenant_id = tenant_id"
		insert += " ON DUPLICATE KEY UPDATE object_type = object_type"
	} else {
		seed += " ON CONFLICT DO NOTHING"
		insert += " ON CONFLICT DO NOTHING"
	}
	end := "UPDATE " + tuples + " SET deleted_rev = ? WHERE tenant_id = ? AND deleted_rev = ?"
	del := end + " AND " + strings.Join(tupleColumns, " = ? AND ") + " = ?"
	return relationshipStatements{
		seed:            s.rebind(seed),
		bump:            s.rebind("UPDATE " + revisions + " SET rev = rev + 1 WHERE tenant_id = ? AND rev < ?"),
		head:            s.rebind("SELECT rev FROM " + revisions + " WHERE tenant_id = ?"),
		horizon:         s.rebind("UPDATE " + revisions + " SET pruned_rev = ? WHERE tenant_id = ? AND pruned_rev < ?"),
		insert:          s.rebind(insert),
		delete:          s.rebind(del),
		replace:         s.rebind(del + " AND (caveat_name <> ? OR caveat_context <> ?)"),
		deleteReference: s.rebind(end + " AND ((object_type = ? AND object_id = ?) OR (subject_type = ? AND subject_id = ?))"),
		prune:           s.rebind("DELETE FROM " + tuples + " WHERE tenant_id = ? AND deleted_rev <= ?"),
		// Return one row even for a tenant that has never written anything.
		// The head, pruning horizon and tuple versions share one snapshot.
		selectTuples: "SELECT COALESCE(r.rev, 0), COALESCE(r.pruned_rev, 0), t." +
			strings.Join(tupleColumns, ", t.") + ", t.caveat_name, t.caveat_context, t.created_rev, t.deleted_rev" +
			" FROM (SELECT 1) AS seed LEFT JOIN " + revisions + " AS r ON r.tenant_id = ?" +
			" LEFT JOIN " + tuples + " AS t ON t.tenant_id = r.tenant_id AND ",
	}
}

type relationships struct {
	s      *Store
	tenant string
}

func (s *Store) Relationships(tenant string) core.RelationshipStore {
	return relationships{s, tenant}
}

func (r relationships) Revision(ctx context.Context) (rebac.Revision, error) {
	var rev rebac.Revision
	err := r.s.conn(ctx).QueryRowContext(ctx, r.currentRead(ctx, r.s.rebac.head), r.tenant).Scan(&rev)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("sqlstore: reading relationship revision: %w", err)
	default:
		return rev, nil
	}
}

// Under MySQL REPEATABLE READ, an application transaction can see its
// own new head through a snapshot that still hides earlier tuple writes.
// Use current reads together for the head and the tuple versions.
func (r relationships) currentRead(ctx context.Context, q string) string {
	if r.s.dialect == MySQL && txFrom(ctx) != nil {
		return q + " FOR SHARE"
	}
	return q
}

func (r relationships) seed(ctx context.Context, tx Connection) error {
	if _, err := tx.ExecContext(ctx, r.s.rebac.seed, r.tenant); err != nil {
		return fmt.Errorf("sqlstore: initializing relationship revision: %w", err)
	}
	return nil
}

// advance takes the tenant's revision lock for the rest of the
// transaction. Serialize all changes, including user cleanup, at this row.
func (r relationships) advance(ctx context.Context, tx Connection) (rebac.Revision, error) {
	if err := r.seed(ctx, tx); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, r.s.rebac.bump, r.tenant, liveTuple-1)
	if err != nil {
		return 0, fmt.Errorf("sqlstore: advancing relationship revision: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return 0, fmt.Errorf("sqlstore: could not advance relationship revision (%d rows, %v)", n, err)
	}
	return r.Revision(ctx)
}

func (r relationships) Write(ctx context.Context, writes, deletes []rebac.Tuple) (rebac.Revision, error) {
	if len(writes) == 0 && len(deletes) == 0 {
		return r.Revision(ctx)
	}
	for _, t := range writes {
		if err := t.Validate(); err != nil {
			return 0, err
		}
	}
	var rev rebac.Revision
	err := r.s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		// SQLite has no row locks. Take its write lock before reading users.
		if r.s.dialect == SQLite {
			if err := r.seed(ctx, tx); err != nil {
				return err
			}
		}
		for _, id := range core.RelationshipUsers(writes) {
			u, err := r.s.lockIdentity(ctx, tx, r.tenant, id)
			if err != nil {
				return err
			}
			// Some ID columns accept aliases (for example, uppercase
			// PostgreSQL UUIDs). Tuples use the ID returned by Identity.
			if u.ID != id {
				return core.ErrNotFound
			}
		}
		var err error
		rev, err = r.advance(ctx, tx)
		if err != nil {
			return err
		}
		op := core.AdminOperationFrom(ctx)
		var before []rebac.Tuple
		org := ""
		if op.MembershipUser != "" && len(writes) == 1 && writes[0].Object.Type == core.OrganizationType {
			org = writes[0].Object.ID
			before, err = r.memberTuples(ctx, tx, org, op.MembershipUser)
			if err != nil {
				return err
			}
		}
		if err := r.write(ctx, tx, rev, writes, deletes); err != nil {
			return err
		}
		if org != "" {
			after, err := r.memberTuples(ctx, tx, org, op.MembershipUser)
			if err != nil {
				return err
			}
			return r.s.auditMembership(ctx, tx, r.tenant, org, op.MembershipUser, before, after, rev)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return rev, nil
}

type relationshipKey struct {
	object   rebac.Object
	relation string
	subject  rebac.Subject
}

func keyOf(t rebac.Tuple) relationshipKey {
	return relationshipKey{t.Object, t.Relation, t.Subject}
}

func tupleValues(t rebac.Tuple) []any {
	return []any{t.Object.Type, t.Object.ID, t.Relation, t.Subject.Object.Type, t.Subject.Object.ID, t.Subject.Relation}
}

func (r relationships) write(ctx context.Context, tx Connection, rev rebac.Revision, writes, deletes []rebac.Tuple) error {
	// Only the last write to each key takes effect. In particular a
	// delete and re-add of an unchanged tuple produces no change.
	adds := make(map[relationshipKey]rebac.Tuple, len(writes))
	for _, t := range writes {
		adds[keyOf(t)] = t
	}
	st := r.s.rebac
	for _, t := range deletes {
		if _, readded := adds[keyOf(t)]; readded {
			continue
		}
		args := append([]any{rev, r.tenant, liveTuple}, tupleValues(t)...)
		if _, err := tx.ExecContext(ctx, st.delete, args...); err != nil {
			return fmt.Errorf("sqlstore: deleting relationship: %w", err)
		}
	}
	for _, t := range adds {
		args := append([]any{rev, r.tenant, liveTuple}, tupleValues(t)...)
		if _, err := tx.ExecContext(ctx, st.replace, append(args, t.Caveat.Name, t.Caveat.Context)...); err != nil {
			return fmt.Errorf("sqlstore: replacing relationship: %w", err)
		}
		values := append([]any{r.tenant}, tupleValues(t)...)
		if _, err := tx.ExecContext(ctx, st.insert, append(values, t.Caveat.Name, t.Caveat.Context, rev, liveTuple)...); err != nil {
			return fmt.Errorf("sqlstore: writing relationship: %w", err)
		}
	}
	return nil
}

// lockRevision takes the tenant's revision lock without advancing the
// revision, so that a read that decides a write sees every write before
// it.
func (r relationships) lockRevision(ctx context.Context, tx Connection) error {
	if err := r.seed(ctx, tx); err != nil {
		return err
	}
	if r.s.dialect == SQLite {
		return nil
	}
	var rev int64
	if err := tx.QueryRowContext(ctx, r.s.rebind("SELECT rev FROM "+r.s.table("rebac_revisions")+" WHERE tenant_id = ? FOR UPDATE"), r.tenant).Scan(&rev); err != nil {
		return fmt.Errorf("sqlstore: locking relationship revision: %w", err)
	}
	return nil
}

// memberTuples returns the live tuples that relate user directly to
// organization org. Call it with the revision lock held.
func (r relationships) memberTuples(ctx context.Context, tx Connection, org, user string) ([]rebac.Tuple, error) {
	q := "SELECT relation, caveat_name, caveat_context FROM " + r.s.table("rebac_tuples") +
		" WHERE tenant_id = ? AND object_type = ? AND object_id = ? AND subject_type = ? AND subject_id = ? AND subject_relation = ? AND deleted_rev = ?"
	if r.s.dialect == MySQL {
		// See the latest rows, not the transaction's snapshot.
		q += " FOR SHARE"
	}
	rows, err := tx.QueryContext(ctx, r.s.rebind(q), r.tenant, core.OrganizationType, org, core.UserType, user, "", liveTuple)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: reading memberships: %w", err)
	}
	defer rows.Close()
	var out []rebac.Tuple
	for rows.Next() {
		t := rebac.Tuple{Object: rebac.Obj(core.OrganizationType, org), Subject: rebac.Sub(core.UserType, user)}
		if err := rows.Scan(&t.Relation, &t.Caveat.Name, &t.Caveat.Context); err != nil {
			return nil, fmt.Errorf("sqlstore: reading memberships: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: reading memberships: %w", err)
	}
	return out, nil
}

// deleteReference ends the live tuples that refer to the object typ:id
// as their object or subject.
func (r relationships) deleteReference(ctx context.Context, tx Connection, typ, id string) error {
	rev, err := r.advance(ctx, tx)
	if err != nil {
		return err
	}
	if err := r.auditRemovedMemberships(ctx, tx, typ, id, rev); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, r.s.rebac.deleteReference, rev, r.tenant, liveTuple, typ, id, typ, id); err != nil {
		return fmt.Errorf("sqlstore: removing %s relationships: %w", typ, err)
	}
	return nil
}

type tupleVersion struct {
	tuple   rebac.Tuple
	created rebac.Revision
	deleted rebac.Revision
}

func (r relationships) Read(ctx context.Context, rev rebac.Revision, f rebac.Filter) iter.Seq2[rebac.Tuple, error] {
	return func(yield func(rebac.Tuple, error) bool) {
		conditions := []string{"t.created_rev <= ?", "t.deleted_rev > ?"}
		args := []any{r.tenant, rev, rev}
		if f.ObjectType != "" {
			conditions, args = append(conditions, "t.object_type = ?"), append(args, f.ObjectType)
		}
		if f.ObjectID != "" {
			conditions, args = append(conditions, "t.object_id = ?"), append(args, f.ObjectID)
		}
		if f.Relation != "" {
			conditions, args = append(conditions, "t.relation = ?"), append(args, f.Relation)
		}
		if f.Subject != nil {
			conditions = append(conditions, "t.subject_type = ?", "t.subject_id = ?", "t.subject_relation = ?")
			args = append(args, f.Subject.Object.Type, f.Subject.Object.ID, f.Subject.Relation)
		}
		versions, err := r.query(ctx, rev, strings.Join(conditions, " AND "), args)
		if err != nil {
			yield(rebac.Tuple{}, err)
			return
		}
		for _, v := range versions {
			if !yield(v.tuple, nil) {
				return
			}
		}
	}
}

// query buffers rows before yielding them so recursive checks need only
// one connection and also work inside an application transaction.
func (r relationships) query(ctx context.Context, rev rebac.Revision, condition string, args []any) ([]tupleVersion, error) {
	if rev >= rebac.Revision(liveTuple) {
		return nil, rebac.ErrFutureRevision
	}
	q := r.s.rebind(r.s.rebac.selectTuples + condition)
	rows, err := r.s.conn(ctx).QueryContext(ctx, r.currentRead(ctx, q), args...)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: querying relationships: %w", err)
	}
	defer rows.Close()
	var out []tupleVersion
	for rows.Next() {
		var head, horizon rebac.Revision
		var c [8]sql.NullString
		var created, deleted sql.NullInt64
		if err := rows.Scan(&head, &horizon, &c[0], &c[1], &c[2], &c[3], &c[4], &c[5], &c[6], &c[7], &created, &deleted); err != nil {
			return nil, fmt.Errorf("sqlstore: scanning relationships: %w", err)
		}
		if rev > head {
			return nil, rebac.ErrFutureRevision
		}
		if rev < horizon {
			return nil, rebac.ErrRevisionExpired
		}
		if !c[0].Valid {
			continue
		}
		t := rebac.Tuple{
			Object:   rebac.Obj(c[0].String, c[1].String),
			Relation: c[2].String,
			Subject:  rebac.Subject{Object: rebac.Obj(c[3].String, c[4].String), Relation: c[5].String},
			Caveat:   rebac.TupleCaveat{Name: c[6].String, Context: c[7].String},
		}
		if err := t.Validate(); err != nil {
			return nil, fmt.Errorf("sqlstore: invalid stored relationship: %w", err)
		}
		out = append(out, tupleVersion{t, rebac.Revision(created.Int64), rebac.Revision(deleted.Int64)})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: reading relationships: %w", err)
	}
	return out, nil
}

func (r relationships) Changes(ctx context.Context, after rebac.Revision) iter.Seq2[rebac.Change, error] {
	return func(yield func(rebac.Change, error) bool) {
		versions, err := r.query(ctx, after, "(t.created_rev > ? OR (t.deleted_rev > ? AND t.deleted_rev < ?))",
			[]any{r.tenant, after, after, liveTuple})
		if err != nil {
			yield(rebac.Change{}, err)
			return
		}
		var out []rebac.Change
		for _, v := range versions {
			if v.created > after {
				out = append(out, rebac.Change{Revision: v.created, Op: rebac.ChangeWrite, Tuple: v.tuple})
			}
			if v.deleted < rebac.Revision(liveTuple) && v.deleted > after {
				out = append(out, rebac.Change{Revision: v.deleted, Op: rebac.ChangeDelete, Tuple: v.tuple})
			}
		}
		slices.SortFunc(out, rebac.CompareChanges)
		for _, c := range out {
			if !yield(c, nil) {
				return
			}
		}
	}
}

func (r relationships) Prune(ctx context.Context, before rebac.Revision) error {
	if before >= rebac.Revision(liveTuple) {
		return rebac.ErrFutureRevision
	}
	return r.s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		if err := r.seed(ctx, tx); err != nil {
			return err
		}
		// UPDATE takes the revision row lock even if the new horizon
		// equals the old one. Roll back the update on a future revision.
		if _, err := tx.ExecContext(ctx, r.s.rebac.horizon, before, r.tenant, before); err != nil {
			return fmt.Errorf("sqlstore: updating relationship pruning horizon: %w", err)
		}
		head, err := r.Revision(ctx)
		if err != nil {
			return err
		}
		if before > head {
			return rebac.ErrFutureRevision
		}
		if _, err := tx.ExecContext(ctx, r.s.rebac.prune, r.tenant, before); err != nil {
			return fmt.Errorf("sqlstore: pruning relationships: %w", err)
		}
		return nil
	})
}

func (r relationships) auditRemovedMemberships(ctx context.Context, tx Connection, typ, id string, rev rebac.Revision) error {
	op := core.AdminOperationFrom(ctx)
	if op.ID == "" || typ == core.UserType && op.Action != string(authent.AdminDeleteUser) {
		return nil
	}
	condition := "t.object_id = ?"
	if typ == core.UserType {
		condition = "t.subject_id = ?"
	}
	versions, err := r.query(ctx, rev, "t.deleted_rev = ? AND t.object_type = ? AND t.subject_type = ? AND t.subject_relation = '' AND "+condition,
		[]any{r.tenant, liveTuple, core.OrganizationType, core.UserType, id})
	if err != nil {
		return err
	}

	type membership struct{ org, user string }
	members := make(map[membership][]rebac.Tuple)
	var keys []membership
	for _, v := range versions {
		t := v.tuple
		k := membership{t.Object.ID, t.Subject.Object.ID}
		if _, exists := members[k]; !exists {
			keys = append(keys, k)
		}
		members[k] = append(members[k], t)
	}
	for _, k := range keys {
		if err := r.s.auditMembership(ctx, tx, r.tenant, k.org, k.user, members[k], nil, rev); err != nil {
			return err
		}
	}
	return nil
}
