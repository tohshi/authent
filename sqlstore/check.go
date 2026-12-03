package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"

	"github.com/tohshi/authent"
)

// CheckError reports what Check found wrong.
type CheckError struct {
	// Problems describes each problem.
	Problems []string
	// NonNormalEmails is the number of users whose email is not in normal
	// form (see authent.NormalizeEmail), including those whose email is
	// not a valid address. authent cannot find them by email.
	NonNormalEmails int
	// EmailCollisions is the number of pairs of users in the same tenant
	// whose emails become equal once normalized. The application must
	// decide which to keep before normalizing them.
	EmailCollisions int
}

func (e *CheckError) Error() string {
	return "sqlstore: schema check failed: " + strings.Join(e.Problems, "; ")
}

// Check verifies that the database matches what s expects, and returns a
// *CheckError if it does not. Call it at startup, after migrating, so that
// a mismatch fails early instead of on a user's request.
//
// It checks that authent's tables have the expected columns, that the
// users table has the mapped columns with suitable types and a unique
// index on exactly the tenant and email columns, and that every email is
// in normal form. The last check reads the email column of every user.
func (s *Store) Check(ctx context.Context) error {
	e := &CheckError{}
	db := s.conn(ctx)
	for _, t := range []struct{ name, cols string }{
		{"tenants", "tenant_id, domain, disabled, settings, updated_at"},
		{"passwords", "tenant_id, user_id, hash, updated_at"},
		{"password_history", "tenant_id, user_id, hashes"},
		{"totp", "tenant_id, user_id, secret, last_counter"},
		{"recovery_codes", "tenant_id, user_id, hash"},
		{"attempts", "tenant_id, counter_key, window_id, attempts, expires_at"},
		{"pending", "tenant_id, token_hash, kind, subject, data, expires_at"},
		{"flow_tokens", "tenant_id, token_hash, user_id, kind, password_hash, expires_at"},
		{"passkeys", "tenant_id, credential_id, user_id, sign_count, data"},
		{"links", "tenant_id, issuer, subject, user_id, created_at"},
		{"oauth", "tenant_id, kind, record_key, subject, version, expires_at, data"},
		{"account_events", "tenant_id, event_id, event_type, occurred_at, subject, code, client_ip, user_agent"},
		{"admin_audit_events", adminAuditCols},
		{"admin_audit_state", "tenant_id, last_id, pruned_through_id"},
		{"sessions", "tenant_id, token_hash, subject, version, expires_at, data"},
		{"organizations", "tenant_id, org_id, name, settings, created_at"},
		{"invitations", "tenant_id, invitation_id, org_id, email, role, inviter, token_hash, created_at, expires_at"},
		{"organization_domains", "tenant_id, org_id, domain, token, created_at, verified_at, verified_domain"},
		{"scim_connections", "tenant_id, conn_id, org_id, token_hash, settings, created_at"},
		{"scim_resources", "tenant_id, conn_id, resource_type, resource_id, external_id, name, data, version, created_at, updated_at"},
		{"api_keys", "tenant_id, key_id, owner_type, owner_id, secret_hash, data, created_at, expires_at, revoked_at"},
		{"rebac_revisions", "tenant_id, rev, pruned_rev"},
		{"rebac_tuples", "tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation, caveat_name, caveat_context, created_rev, deleted_rev"},
	} {
		if err := probe(ctx, db, "SELECT "+t.cols+" FROM "+s.table(t.name)+" WHERE 1 = 0"); err != nil {
			e.Problems = append(e.Problems, fmt.Sprintf("table %s: %v", s.prefix+t.name, err))
		}
	}
	u := s.users
	cols := []string{u.tenant, u.id, u.email, u.verified.Column}
	if u.disabled.Column != "" {
		cols = append(cols, u.disabled.Column)
	}
	quoted := make([]string, len(cols))
	for i, c := range cols {
		quoted[i] = s.quote(c)
	}
	if err := probe(ctx, db, "SELECT "+strings.Join(quoted, ", ")+" FROM "+s.usersTable()+" WHERE 1 = 0"); err != nil {
		e.Problems = append(e.Problems, fmt.Sprintf("users table %s: %v", s.usersName(), err))
		return e
	}
	if err := s.checkUserColumns(ctx, db, e); err != nil {
		return err
	}
	if err := s.checkEmailIndex(ctx, db, e); err != nil {
		return err
	}
	if err := s.checkEmails(ctx, db, e); err != nil {
		return err
	}
	if len(e.Problems) > 0 {
		return e
	}
	return nil
}

func probe(ctx context.Context, db Connection, q string) error {
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	return rows.Close()
}

func (s *Store) usersName() string {
	if s.users.schema != "" {
		return s.users.schema + "." + s.users.table
	}
	return s.users.table
}

// columnKind is what a column must be able to hold.
type columnKind int

const (
	kindText columnKind = iota
	kindUUID
	kindInt
	kindBool
	kindTime
)

func (k columnKind) String() string {
	return [...]string{"a text", "a UUID", "an integer", "a boolean", "a timestamp"}[k]
}

func (s *Store) checkUserColumns(ctx context.Context, db Connection, e *CheckError) error {
	types, err := s.columnTypes(ctx, db)
	if err != nil {
		return err
	}
	u := s.users
	idKind := map[IDType]columnKind{UUID: kindUUID, BigInt: kindInt, Text: kindText}[u.idType]
	flagKind := func(f Flag) columnKind {
		if f.Time {
			return kindTime
		}
		return kindBool
	}
	want := []struct {
		col  string
		kind columnKind
	}{
		{u.tenant, kindText}, {u.id, idKind}, {u.email, kindText}, {u.verified.Column, flagKind(u.verified)},
	}
	if u.disabled.Column != "" {
		want = append(want, struct {
			col  string
			kind columnKind
		}{u.disabled.Column, flagKind(u.disabled)})
	}
	for _, w := range want {
		typ, ok := types[strings.ToLower(w.col)]
		if !ok {
			// The probe found the column, so only the catalog query
			// misses it, as with a table behind a view.
			continue
		}
		if !s.accepts(w.kind, typ) {
			e.Problems = append(e.Problems, fmt.Sprintf("users column %s has type %s, want %s column", w.col, typ, w.kind))
		}
	}
	return nil
}

// columnTypes returns the declared types of the users table's columns by
// lowercase name.
func (s *Store) columnTypes(ctx context.Context, db Connection) (map[string]string, error) {
	var q string
	var args []any
	switch s.dialect {
	case Postgres:
		// Read the columns of the table that queries use, which the
		// search path finds, not of the one in current_schema().
		q = "SELECT c.column_name, c.data_type FROM information_schema.columns c " +
			"JOIN pg_class t ON t.oid = to_regclass($1) JOIN pg_namespace n ON n.oid = t.relnamespace " +
			"WHERE c.table_schema = n.nspname AND c.table_name = t.relname"
		args = []any{s.usersTable()}
	case MySQL:
		q = "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = COALESCE(NULLIF(?, ''), DATABASE()) AND table_name = ?"
		args = []any{s.users.schema, s.users.table}
	case SQLite:
		q = "SELECT name, type FROM pragma_table_info(?, ?)"
		args = []any{s.users.table, s.sqliteSchema()}
	}
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: reading columns of %s: %w", s.usersName(), err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, typ string
		if err := rows.Scan(&name, &typ); err != nil {
			return nil, fmt.Errorf("sqlstore: reading columns of %s: %w", s.usersName(), err)
		}
		out[strings.ToLower(name)] = strings.ToLower(typ)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: reading columns of %s: %w", s.usersName(), err)
	}
	return out, nil
}

func (s *Store) sqliteSchema() string {
	if s.users.schema == "" {
		return "main"
	}
	return s.users.schema
}

// accepts reports whether a column of the declared type typ can hold
// values of kind k.
func (s *Store) accepts(k columnKind, typ string) bool {
	switch s.dialect {
	case Postgres:
		switch k {
		case kindText:
			// Not character: it reads back padded with spaces.
			return typ == "text" || typ == "character varying"
		case kindUUID:
			return typ == "uuid"
		case kindInt:
			return typ == "bigint" || typ == "integer"
		case kindBool:
			return typ == "boolean"
		case kindTime:
			return strings.HasPrefix(typ, "timestamp")
		}
	case MySQL:
		switch k {
		case kindText, kindUUID:
			// Not binary: it reads back padded with zero bytes.
			return slices.Contains([]string{"varchar", "char", "varbinary", "text", "tinytext", "mediumtext", "longtext"}, typ)
		case kindInt:
			return typ == "bigint" || typ == "int"
		case kindBool:
			return typ == "tinyint"
		case kindTime:
			return typ == "datetime" || typ == "timestamp"
		}
	case SQLite:
		// SQLite stores any value in any column; check the affinity that
		// its declared type gives, as the SQLite documentation defines it.
		switch k {
		case kindText, kindUUID:
			return typ == "" || strings.Contains(typ, "char") || strings.Contains(typ, "clob") || strings.Contains(typ, "text")
		case kindInt:
			return strings.Contains(typ, "int")
		case kindBool, kindTime:
			return true
		}
	}
	return false
}

// checkEmailIndex looks for a unique index on exactly the tenant and email
// columns, which keeps two users of a tenant from sharing an email even if
// writes race.
func (s *Store) checkEmailIndex(ctx context.Context, db Connection, e *CheckError) error {
	want := []string{strings.ToLower(s.users.email), strings.ToLower(s.users.tenant)}
	slices.Sort(want)
	indexes, err := s.uniqueIndexes(ctx, db)
	if err != nil {
		return err
	}
	for _, cols := range indexes {
		slices.Sort(cols)
		if slices.Equal(cols, want) {
			return nil
		}
	}
	e.Problems = append(e.Problems, fmt.Sprintf("users table %s has no unique index on exactly (%s, %s)", s.usersName(), s.users.tenant, s.users.email))
	return nil
}

// uniqueIndexes returns the lowercase column names of each unique index
// of the users table that has no predicate. A column that is an
// expression or a prefix is "\x00".
func (s *Store) uniqueIndexes(ctx context.Context, db Connection) ([][]string, error) {
	fail := func(err error) ([][]string, error) {
		return nil, fmt.Errorf("sqlstore: reading indexes of %s: %w", s.usersName(), err)
	}
	var q string
	var args []any
	switch s.dialect {
	case Postgres:
		// ON CONFLICT can use only the key columns of a valid index that
		// is checked immediately, not INCLUDE columns or a deferrable
		// constraint.
		q = "SELECT i.indexrelid::text, a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid " +
			"AND a.attnum = ANY((i.indkey::int2[])[0:i.indnkeyatts - 1]) " +
			"WHERE i.indrelid = to_regclass($1) AND i.indisunique AND i.indimmediate AND i.indisvalid AND i.indpred IS NULL AND i.indexprs IS NULL"
		args = []any{s.usersTable()}
	case MySQL:
		// A prefix of a column does not make the whole column unique, so
		// such a column reads as an expression.
		q = "SELECT index_name, CASE WHEN sub_part IS NULL THEN column_name END FROM information_schema.statistics " +
			"WHERE table_schema = COALESCE(NULLIF(?, ''), DATABASE()) AND table_name = ? AND non_unique = 0"
		args = []any{s.users.schema, s.users.table}
	case SQLite:
		q = "SELECT l.name, i.name FROM pragma_index_list(?, ?) AS l, pragma_index_info(l.name, ?) AS i WHERE l.\"unique\" = 1 AND l.partial = 0"
		args = []any{s.users.table, s.sqliteSchema(), s.sqliteSchema()}
	}
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return fail(err)
	}
	defer rows.Close()
	byIndex := map[string][]string{}
	var order []string
	for rows.Next() {
		var index string
		var col sql.NullString
		if err := rows.Scan(&index, &col); err != nil {
			return fail(err)
		}
		if _, ok := byIndex[index]; !ok {
			order = append(order, index)
		}
		// An expression has no column name; it makes the index unusable.
		name := "\x00"
		if col.Valid {
			name = strings.ToLower(col.String)
		}
		byIndex[index] = append(byIndex[index], name)
	}
	if err := rows.Err(); err != nil {
		return fail(err)
	}
	out := make([][]string, 0, len(order))
	for _, idx := range order {
		out = append(out, byIndex[idx])
	}
	return out, nil
}

// checkEmails counts emails that are not in normal form, and the pairs of
// users that would share an email once they are.
func (s *Store) checkEmails(ctx context.Context, db Connection, e *CheckError) error {
	u := s.users
	rows, err := db.QueryContext(ctx, "SELECT "+s.quote(u.tenant)+", "+s.quote(u.email)+" FROM "+s.usersTable())
	if err != nil {
		return fmt.Errorf("sqlstore: reading emails: %w", err)
	}
	type key struct{ tenant, email string }
	var odd []key // normal forms of emails that are not in normal form
	invalid := 0
	for rows.Next() {
		var tenant string
		var email sql.NullString
		if err := rows.Scan(&tenant, &email); err != nil {
			rows.Close()
			return fmt.Errorf("sqlstore: reading emails: %w", err)
		}
		normal, err := authent.NormalizeEmail(email.String)
		switch {
		case err != nil || !email.Valid:
			invalid++
		case normal != email.String:
			odd = append(odd, key{tenant, normal})
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return fmt.Errorf("sqlstore: reading emails: %w", err)
	}

	// A collision is a normal form shared by two or more users: each
	// further user with it adds a pair.
	seen := map[key]int{}
	for _, k := range odd {
		if _, ok := seen[k]; !ok {
			taken, err := s.emailTaken(ctx, db, k.tenant, k.email)
			if err != nil {
				return err
			}
			if taken {
				seen[k] = 1
			}
		}
		if seen[k] > 0 {
			e.EmailCollisions++
		}
		seen[k]++
	}
	e.NonNormalEmails = len(odd) + invalid
	if e.NonNormalEmails > 0 {
		msg := fmt.Sprintf("%d users have an email that is not in normal form", e.NonNormalEmails)
		if invalid > 0 {
			msg += fmt.Sprintf(", %d of them not a valid address", invalid)
		}
		e.Problems = append(e.Problems, msg+"; normalize them with authent.NormalizeEmail")
	}
	if e.EmailCollisions > 0 {
		e.Problems = append(e.Problems, fmt.Sprintf("%d pairs of users would share an email once normalized", e.EmailCollisions))
	}
	return nil
}
