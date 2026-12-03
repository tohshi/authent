package sqlstore

import (
	"maps"
	"slices"
	"strings"
)

// Schema returns the statements that create authent's tables, and the
// users table when authent keeps its own, for the dialect and mapping of
// s. Add them to your migrations; authent never runs them itself. They use
// IF NOT EXISTS, so running them again is harmless.
//
// They describe the current schema only. A version of authent that
// changes the schema says so in its release notes; to upgrade, drop
// authent's tables and create them again, which signs every user out and
// loses the passwords authent keeps.
func (s *Store) Schema() []string {
	var out []string
	if s.users.managed {
		out = append(out, s.createUsers()...)
	}
	out = append(out, s.createTable("tenants", []string{
		"tenant_id " + s.tenantType() + " NOT NULL PRIMARY KEY",
		"domain " + s.pick("TEXT", "VARBINARY(253)", "TEXT") + " NULL",
		"disabled BOOLEAN NOT NULL",
		"settings " + s.pick("BYTEA", "LONGBLOB", "BLOB") + " NOT NULL",
		"updated_at BIGINT NOT NULL",
		"UNIQUE (domain)",
	}, nil)...)
	out = append(out, s.createTable("passwords",
		[]string{
			"tenant_id " + s.tenantType() + " NOT NULL",
			"user_id " + s.idRefType() + " NOT NULL",
			"hash " + s.pick("TEXT", "VARBINARY(4096)", "TEXT") + " NOT NULL",
			"updated_at " + s.pick("BIGINT", "BIGINT", "INTEGER") + " NOT NULL",
			"PRIMARY KEY (tenant_id, user_id)",
		}, nil)...)
	out = append(out, s.createTable("password_history", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"user_id " + s.idRefType() + " NOT NULL",
		"hashes " + s.pick("BYTEA", "BLOB", "BLOB") + " NOT NULL",
		"PRIMARY KEY (tenant_id, user_id)",
	}, nil)...)
	out = append(out, s.createTable("totp", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"user_id " + s.idRefType() + " NOT NULL",
		"secret " + s.pick("BYTEA", "LONGBLOB", "BLOB") + " NOT NULL",
		"last_counter BIGINT NOT NULL",
		"PRIMARY KEY (tenant_id, user_id)",
	}, nil)...)
	out = append(out, s.createTable("recovery_codes", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"user_id " + s.idRefType() + " NOT NULL",
		"hash " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"PRIMARY KEY (tenant_id, user_id, hash)",
	}, nil)...)
	out = append(out, s.createTable("pending", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"token_hash " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"kind " + s.pick("TEXT", "VARBINARY(32)", "TEXT") + " NOT NULL",
		"subject " + s.pick("TEXT", "VARBINARY(255)", "TEXT") + " NOT NULL",
		"data " + s.pick("BYTEA", "LONGBLOB", "BLOB") + " NOT NULL",
		"expires_at BIGINT NOT NULL",
		"PRIMARY KEY (tenant_id, token_hash)",
	}, map[string]string{"pending_expires_idx": "expires_at"})...)
	out = append(out, s.createTable("attempts", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"counter_key " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"window_id " + s.pick("TEXT", "VARBINARY(36)", "TEXT") + " NOT NULL",
		"attempts BIGINT NOT NULL",
		"expires_at BIGINT NOT NULL",
		"PRIMARY KEY (tenant_id, counter_key)",
	}, map[string]string{"attempts_expires_idx": "expires_at"})...)
	out = append(out, s.createTable("flow_tokens", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"token_hash " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"user_id " + s.idRefType() + " NOT NULL",
		"kind " + s.pick("TEXT", "VARBINARY(32)", "TEXT") + " NOT NULL",
		"password_hash " + s.pick("TEXT", "VARBINARY(4096)", "TEXT") + " NOT NULL",
		"expires_at BIGINT NOT NULL",
		"PRIMARY KEY (tenant_id, token_hash)",
	}, map[string]string{"flow_tokens_expires_idx": "expires_at"})...)
	out = append(out, s.createTable("passkeys", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"credential_id " + s.pick("TEXT", "VARBINARY(2048)", "TEXT") + " NOT NULL",
		"user_id " + s.idRefType() + " NOT NULL",
		"sign_count BIGINT NOT NULL",
		"data " + s.pick("BYTEA", "LONGBLOB", "BLOB") + " NOT NULL",
		"PRIMARY KEY (tenant_id, credential_id)",
	}, map[string]string{"passkeys_user_idx": "tenant_id, user_id"})...)
	out = append(out, s.createTable("links", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"issuer " + s.pick("TEXT", "VARBINARY(512)", "TEXT") + " NOT NULL",
		"subject " + s.pick("TEXT", "VARBINARY(255)", "TEXT") + " NOT NULL",
		"user_id " + s.idRefType() + " NOT NULL",
		"created_at BIGINT NOT NULL",
		"PRIMARY KEY (tenant_id, issuer, subject)",
	}, map[string]string{"links_user_idx": "tenant_id, user_id"})...)
	out = append(out, s.createTable("sessions",
		[]string{
			"tenant_id " + s.tenantType() + " NOT NULL",
			"token_hash " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
			"subject " + s.pick("TEXT", "VARBINARY(255)", "TEXT") + " NOT NULL",
			"version " + s.pick("BIGINT", "BIGINT", "INTEGER") + " NOT NULL",
			"expires_at " + s.pick("BIGINT", "BIGINT", "INTEGER") + " NOT NULL",
			"data " + s.pick("BYTEA", "LONGBLOB", "BLOB") + " NOT NULL",
			"PRIMARY KEY (tenant_id, token_hash)",
		}, map[string]string{
			"sessions_subject_idx": "tenant_id, subject",
			"sessions_expires_idx": "expires_at",
		})...)
	out = append(out, s.oauthSchema()...)
	out = append(out, s.accountEventSchema()...)
	out = append(out, s.adminAuditSchema()...)
	out = append(out, s.organizationSchema()...)
	out = append(out, s.domainSchema()...)
	out = append(out, s.scimSchema()...)
	out = append(out, s.apiKeySchema()...)
	return append(out, s.relationshipSchema()...)
}

// pick returns the alternative for the dialect of s.
func (s *Store) pick(postgres, mysql, sqlite string) string {
	switch s.dialect {
	case Postgres:
		return postgres
	case MySQL:
		return mysql
	}
	return sqlite
}

// Byte-wise comparisons in MySQL need binary columns; PostgreSQL and
// SQLite compare TEXT byte by byte for equality.
func (s *Store) tenantType() string { return s.pick("TEXT", "VARBINARY(64)", "TEXT") }

// idRefType is the type of columns that refer to a user ID.
func (s *Store) idRefType() string {
	switch s.users.idType {
	case BigInt:
		return s.pick("BIGINT", "BIGINT", "INTEGER")
	case Text:
		return s.pick("TEXT", "VARBINARY(255)", "TEXT")
	}
	return s.pick("UUID", "VARBINARY(36)", "TEXT")
}

func (s *Store) createUsers() []string {
	u := s.users
	id := s.idRefType() + " PRIMARY KEY"
	if u.idType == BigInt && u.databaseID {
		// Generated IDs are never reused, not even those of deleted rows:
		// in SQLite only AUTOINCREMENT guarantees it.
		id = s.pick("BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY", "BIGINT AUTO_INCREMENT PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT")
	}
	return s.createTable("users", []string{
		s.quote(u.tenant) + " " + s.tenantType() + " NOT NULL",
		s.quote(u.id) + " " + id,
		s.quote(u.email) + " " + s.pick("TEXT", "VARBINARY(254)", "TEXT") + " NOT NULL",
		s.quote(u.verified.Column) + " BOOLEAN NOT NULL DEFAULT FALSE",
		s.quote(u.disabled.Column) + " BOOLEAN NOT NULL DEFAULT FALSE",
		"UNIQUE (" + s.quote(u.tenant) + ", " + s.quote(u.email) + ")",
	}, nil)
}

// createTable returns the statements that create one of authent's tables
// and its indexes.
func (s *Store) createTable(name string, cols []string, indexes map[string]string) []string {
	names := slices.Sorted(maps.Keys(indexes))
	if s.dialect == MySQL {
		// MySQL has no CREATE INDEX IF NOT EXISTS.
		for _, idx := range names {
			cols = append(cols, "INDEX "+s.quote(s.prefix+idx)+" ("+indexes[idx]+")")
		}
	}
	stmts := []string{"CREATE TABLE IF NOT EXISTS " + s.table(name) + " (\n\t" + strings.Join(cols, ",\n\t") + "\n)"}
	if s.dialect != MySQL {
		for _, idx := range names {
			stmts = append(stmts, "CREATE INDEX IF NOT EXISTS "+s.quote(s.prefix+idx)+" ON "+s.table(name)+" ("+indexes[idx]+")")
		}
	}
	return stmts
}

// statements are the SQL statements of a Store, built once by New.
type statements struct {
	userByEmail, userByID       string
	listUsers                   string
	deleteUser                  string
	emailTaken                  string
	emailTakenLatest            string
	insertUser                  string
	insertUserReturns           bool
	passwordOf                  string
	insertPassword, setPassword string
	replacePassword             string

	insertSession, updateSession string
	loadSession, loadAnySession  string
	listSessions                 string
	deleteSession, deleteVersion string
	deleteSubject, deleteExpired string
	deleteExpiredKey             string
}

func (s *Store) buildStatements() statements {
	u := s.users
	q := s.quote
	users := s.usersTable()
	flag := func(f Flag) string {
		if f.Time {
			return "(" + q(f.Column) + " IS NOT NULL)"
		}
		return "COALESCE(" + q(f.Column) + ", FALSE)"
	}
	disabled := "FALSE"
	if u.disabled.Column != "" {
		disabled = flag(u.disabled)
	}
	selectUser := "SELECT " + q(u.tenant) + ", " + q(u.id) + ", " + q(u.email) + ", " + flag(u.verified) + ", " + disabled +
		" FROM " + users + " WHERE " + q(u.tenant) + " = ? AND "

	var st statements
	st.userByEmail = selectUser + q(u.email) + " = ?"
	st.userByID = selectUser + q(u.id) + " = ?"
	// Compare and sort emails by their bytes, whatever the collation of
	// the column.
	email := s.pick(q(u.email)+` COLLATE "C"`, "CAST("+q(u.email)+" AS BINARY)", q(u.email)+" COLLATE BINARY")
	st.listUsers = selectUser + email + " LIKE ? ESCAPE '!' AND " + email + " > ? ORDER BY " + email
	st.deleteUser = "DELETE FROM " + users + " WHERE " + q(u.tenant) + " = ? AND " + q(u.id) + " = ?"
	st.emailTaken = "SELECT " + q(u.tenant) + ", " + q(u.email) + " FROM " + users + " WHERE " + q(u.tenant) + " = ? AND " + q(u.email) + " = ?"
	// A locking read sees rows committed after the transaction's
	// snapshot, such as the row that made an insert fail.
	st.emailTakenLatest = st.emailTaken
	if s.dialect != SQLite {
		st.emailTakenLatest += " FOR SHARE"
	}

	cols := []string{q(u.tenant)}
	if !u.databaseID {
		cols = append(cols, q(u.id))
	}
	cols = append(cols, q(u.email), q(u.verified.Column))
	if u.disabled.Column != "" {
		cols = append(cols, q(u.disabled.Column))
	}
	st.insertUser = "INSERT INTO " + users + " (" + strings.Join(cols, ", ") + ") VALUES (?" + strings.Repeat(", ?", len(cols)-1) + ")"
	if s.dialect != MySQL {
		st.insertUser += " ON CONFLICT (" + q(u.tenant) + ", " + q(u.email) + ") DO NOTHING RETURNING " + q(u.id)
		st.insertUserReturns = true
	}

	pw := s.table("passwords")
	st.passwordOf = "SELECT hash FROM " + pw + " WHERE tenant_id = ? AND user_id = ?"
	st.insertPassword = "INSERT INTO " + pw + " (tenant_id, user_id, hash, updated_at) VALUES (?, ?, ?, ?)"
	if s.dialect == MySQL {
		st.setPassword = st.insertPassword + " ON DUPLICATE KEY UPDATE hash = VALUES(hash), updated_at = VALUES(updated_at)"
	} else {
		st.setPassword = st.insertPassword + " ON CONFLICT (tenant_id, user_id) DO UPDATE SET hash = excluded.hash, updated_at = excluded.updated_at"
	}
	st.replacePassword = "UPDATE " + pw + " SET hash = ?, updated_at = ? WHERE tenant_id = ? AND user_id = ? AND hash = ?"

	ss := s.table("sessions")
	const sessionCols = "token_hash, subject, version, expires_at, data"
	st.insertSession = "INSERT INTO " + ss + " (tenant_id, " + sessionCols + ") VALUES (?, ?, ?, ?, ?, ?)"
	if s.dialect != MySQL {
		st.insertSession += " ON CONFLICT (tenant_id, token_hash) DO NOTHING"
	}
	st.updateSession = "UPDATE " + ss + " SET version = ?, expires_at = ?, data = ?" +
		" WHERE tenant_id = ? AND token_hash = ? AND version = ? AND expires_at > ?"
	selectSession := "SELECT tenant_id, " + sessionCols + " FROM " + ss + " WHERE tenant_id = ? AND "
	st.loadSession = selectSession + "token_hash = ? AND expires_at > ?"
	st.loadAnySession = selectSession + "token_hash = ?"
	st.listSessions = selectSession + "subject = ? AND expires_at > ?"
	del := "DELETE FROM " + ss + " WHERE "
	st.deleteSession = del + "tenant_id = ? AND token_hash = ?"
	st.deleteVersion = del + "tenant_id = ? AND token_hash = ? AND version = ? AND expires_at > ?"
	st.deleteSubject = del + "tenant_id = ? AND subject = ?"
	st.deleteExpired = del + "expires_at <= ?"
	st.deleteExpiredKey = del + "tenant_id = ? AND token_hash = ? AND expires_at <= ?"

	for _, p := range []*string{
		&st.userByEmail, &st.userByID, &st.listUsers, &st.deleteUser, &st.emailTaken, &st.emailTakenLatest, &st.insertUser,
		&st.passwordOf, &st.insertPassword, &st.setPassword, &st.replacePassword,
		&st.insertSession, &st.updateSession, &st.loadSession, &st.loadAnySession, &st.listSessions,
		&st.deleteSession, &st.deleteVersion, &st.deleteSubject, &st.deleteExpired, &st.deleteExpiredKey,
	} {
		*p = s.rebind(*p)
	}
	return st
}
