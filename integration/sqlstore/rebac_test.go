package sqlstore_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/integration/testenv"
	"github.com/tohshi/authent/internal/core"
	internalrebac "github.com/tohshi/authent/internal/rebac"
	"github.com/tohshi/authent/internal/rebactest"
	"github.com/tohshi/authent/rebac"
	"github.com/tohshi/authent/sqlstore"
)

func TestRelationshipStore(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		rebactest.TestTupleStore(t, func(t *testing.T) internalrebac.TupleStore {
			return newEnv(t, b).store(t, sqlstore.Config{}).Relationships("tenant-a")
		})
	})
}

func TestRelationshipsWithTx(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{Users: e.appUsers(t)})
		e.exec(t, "CREATE TABLE @profiles (id INTEGER PRIMARY KEY, rev BIGINT NOT NULL)")
		schema, err := rebac.ParseSchema("type user\ntype doc { relation viewer: [user] }", nil)
		if err != nil {
			t.Fatal(err)
		}
		a, err := authent.New(authent.Config{Store: s, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, ReBAC: schema})
		if err != nil {
			t.Fatal(err)
		}
		tenant := a.Default()
		if _, err := tenant.Users().CreatePassword(ctx, authent.SignUp{Email: "alice@example.com", Password: pw}); err != nil {
			t.Fatal(err)
		}
		session := signIn(t, tenant, "alice@example.com", pw)
		object := rebac.Obj("doc", "readme")
		tuple := rebac.Tuple{Object: object, Relation: "viewer", Subject: rebac.Sub("user", session.Subject)}
		write := func(commit bool) {
			t.Helper()
			tx, err := e.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			txctx := sqlstore.WithTx(ctx, tx)
			rev, err := tenant.Relationships().Write(txctx, []rebac.Tuple{tuple}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, e.sql("INSERT INTO "+e.prefix+"profiles (id, rev) VALUES (?, ?)"), 1, rev); err != nil {
				t.Fatal(err)
			}
			if ok, err := tenant.Check(txctx, session, "viewer", object, rebac.AtLeast(rev)); !ok || err != nil {
				t.Fatalf("check inside transaction = %v, %v", ok, err)
			}
			if commit {
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
			}
		}
		write(false)
		if ok, err := tenant.Check(ctx, session, "viewer", object); ok || err != nil {
			t.Fatalf("check after write rollback = %v, %v", ok, err)
		}
		write(true) // the same application insert also succeeds after rollback
		var rev rebac.Revision
		if err := e.db.QueryRowContext(ctx, "SELECT rev FROM "+e.prefix+"profiles WHERE id = 1").Scan(&rev); err != nil {
			t.Fatal(err)
		}
		if ok, err := tenant.Check(ctx, session, "viewer", object, rebac.AtLeast(rev)); !ok || err != nil {
			t.Fatalf("check after commit = %v, %v", ok, err)
		}

		tx, err := e.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		txctx := sqlstore.WithTx(ctx, tx)
		if err := tenant.Users().Delete(txctx, session.Subject); err != nil {
			t.Fatal(err)
		}
		if ok, err := tenant.Check(txctx, session, "viewer", object); ok || !errors.Is(err, authent.ErrUnauthenticated) {
			t.Fatalf("check after uncommitted delete = %v, %v", ok, err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if ok, err := tenant.Check(ctx, session, "viewer", object); !ok || err != nil {
			t.Fatalf("check after delete rollback = %v, %v", ok, err)
		}
		if err := tenant.Users().Delete(ctx, session.Subject); err != nil {
			t.Fatal(err)
		}
		if _, err := tenant.SignIn(ctx, authent.Password{Email: "alice@example.com", Password: pw}); !errors.Is(err, authent.ErrUnauthenticated) {
			t.Fatalf("sign-in as deleted user = %v", err)
		}
	})
}

func TestUserCreatedRelationshipRollback(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		schema, err := rebac.ParseSchema("type user\ntype doc { relation viewer: [user] }", nil)
		if err != nil {
			t.Fatal(err)
		}
		hookErr := errors.New("creation rejected")
		var a *authent.Auth
		a, err = authent.New(authent.Config{
			Store: s, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, ReBAC: schema,
			Hooks: authent.Hooks{UserCreated: func(ctx context.Context, _ authent.DBTX, u authent.User) error {
				tuple := rebac.Tuple{Object: rebac.Obj("doc", "welcome"), Relation: "viewer", Subject: rebac.Sub("user", u.ID)}
				if _, err := a.Default().Relationships().Write(ctx, []rebac.Tuple{tuple}, nil); err != nil {
					t.Errorf("writing in UserCreated: %v", err)
					return err
				}
				return hookErr
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		tx, err := e.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		txctx := sqlstore.WithTx(ctx, tx)
		_, err = a.Default().Users().CreatePassword(txctx, authent.SignUp{Email: "alice@example.com", Password: pw})
		if !errors.Is(err, hookErr) {
			t.Fatalf("user provisioning = %v, want hook error", err)
		}
		if got, err := a.Default().Relationships().Revision(txctx); err != nil || got != 0 {
			t.Fatalf("revision after hook error = %d, %v, want 0", got, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Default().SignIn(ctx, authent.Password{Email: "alice@example.com", Password: pw}); !errors.Is(err, authent.ErrUnauthenticated) {
			t.Fatalf("sign-in after hook error and commit = %v", err)
		}
	})
}

func TestRelationshipDeletionRollbackOnUserTableError(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		st := e.store(t, sqlstore.Config{})
		identity, err := st.CreateIdentity(ctx, "tenant-a", core.NewIdentity{Email: "alice@example.com"}, "hash", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		r := st.Relationships("tenant-a")
		grant := rebac.MustParseTuple("doc:readme#viewer@user:" + identity.ID)
		before, err := r.Write(ctx, []rebac.Tuple{grant}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// An application deletion trigger fails after authent has
		// tentatively deleted the grants and credentials.
		switch b.dialect {
		case sqlstore.Postgres:
			e.exec(t, "CREATE FUNCTION @refuse_delete() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''user still referenced''; END;'")
			t.Cleanup(func() { e.db.ExecContext(ctx, "DROP FUNCTION "+e.prefix+"refuse_delete() CASCADE") })
			e.exec(t, "CREATE TRIGGER refuse_delete BEFORE DELETE ON @users FOR EACH ROW EXECUTE FUNCTION @refuse_delete()")
		case sqlstore.MySQL:
			e.exec(t, "CREATE TRIGGER @refuse_delete BEFORE DELETE ON @users FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'user still referenced'")
		case sqlstore.SQLite:
			e.exec(t, "CREATE TRIGGER @refuse_delete BEFORE DELETE ON @users BEGIN SELECT RAISE(ABORT, 'user still referenced'); END")
		}
		tx, err := e.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		txctx := sqlstore.WithTx(ctx, tx)
		if err := st.DeleteIdentity(txctx, "tenant-a", identity.ID); err == nil {
			t.Fatal("DeleteIdentity succeeded even though the application rejected it")
		}
		if got, err := r.Revision(txctx); err != nil || got != before {
			t.Fatalf("revision after failed deletion = %v, %v, want %v", got, err, before)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if _, hash, err := st.PasswordByEmail(ctx, "tenant-a", identity.Email); err != nil || hash != "hash" {
			t.Fatalf("password after failed deletion = %q, %v", hash, err)
		}
		want := []rebac.Tuple{grant}
		for got, err := range r.Read(ctx, before, internalrebac.Filter{}) {
			if err != nil || len(want) == 0 || got != want[0] {
				t.Fatalf("tuple after failed deletion = %v, %v", got, err)
			}
			want = want[1:]
		}
		if len(want) > 0 {
			t.Fatalf("tuple missing after failed deletion: %v", want)
		}
	})
}

func TestMySQLRelationshipsAfterEarlierSnapshot(t *testing.T) {
	e := newEnv(t, backend{"MySQL", sqlstore.MySQL, testenv.MySQL})
	s := e.store(t, sqlstore.Config{})
	u, err := s.CreateIdentity(ctx, "tenant-a", core.NewIdentity{Email: "alice@example.com"}, "hash", core.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	r := s.Relationships("tenant-a")
	grant := rebac.MustParseTuple("doc:before#viewer@user:" + u.ID)
	tx, err := e.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	txctx := sqlstore.WithTx(ctx, tx)
	// Establish a snapshot in the application transaction before a grant
	// is committed by a different connection.
	if _, err := s.Identity(txctx, "tenant-a", u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Write(ctx, []rebac.Tuple{grant}, nil); err != nil {
		t.Fatal(err)
	}
	rev, err := r.Write(txctx, []rebac.Tuple{rebac.MustParseTuple("doc:after#viewer@user:" + u.ID)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for got, err := range r.Read(txctx, rev, internalrebac.Filter{ObjectType: "doc", ObjectID: "before"}) {
		if err != nil || got != grant {
			t.Fatalf("grant at the new revision = %v, %v", got, err)
		}
		return
	}
	t.Fatal("earlier committed grant missing at the new revision")
}

func TestRelationshipCleanupWithTenantLocalUserIDs(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		e.exec(t, "CREATE TABLE @app_users (tenant_id VARCHAR(64) NOT NULL, id VARCHAR(64) NOT NULL, "+
			"email VARCHAR(254) NOT NULL, email_verified BOOLEAN NOT NULL, "+
			"PRIMARY KEY (tenant_id, id), UNIQUE (tenant_id, email))")
		st := e.store(t, sqlstore.Config{Users: sqlstore.Users{Table: e.prefix + "app_users", IDType: sqlstore.Text}})
		grant := rebac.MustParseTuple("doc:readme#viewer@user:alice")
		for _, id := range []string{"tenant-a", "tenant-b"} {
			e.exec(t, "INSERT INTO @app_users (tenant_id, id, email, email_verified) VALUES (?, ?, ?, ?)", id, "alice", "alice@example.com", true)
			if _, err := st.Relationships(id).Write(ctx, []rebac.Tuple{grant}, nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.DeleteIdentity(ctx, "tenant-a", "alice"); err != nil {
			t.Fatal(err)
		}
		r := st.Relationships("tenant-b")
		rev, err := r.Revision(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for got, err := range r.Read(ctx, rev, internalrebac.Filter{}) {
			if err != nil || got != grant {
				t.Fatalf("tenant B's grant after deleting tenant A's user = %v, %v", got, err)
			}
			return
		}
		t.Fatal("tenant B lost its identical grant")
	})
}
