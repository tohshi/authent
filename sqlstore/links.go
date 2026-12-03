package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/tohshi/authent/internal/core"
)

// linkedUser returns the ID of the user linked to the account subject at
// issuer. Rows that differ from the lookup, as a case-insensitive
// collation could return, do not count.
func (s *Store) linkedUser(ctx context.Context, db Connection, tenant, issuer, subject string) (string, error) {
	return s.lookUpLink(ctx, db, tenant, issuer, subject, false)
}

// lookUpLink is linkedUser that, with lock, locks the row in a
// transaction.
func (s *Store) lookUpLink(ctx context.Context, db Connection, tenant, issuer, subject string, lock bool) (string, error) {
	q := "SELECT tenant_id, issuer, subject, user_id FROM " + s.table("links") + " WHERE tenant_id = ? AND issuer = ? AND subject = ?"
	if lock && s.dialect != SQLite {
		q += " FOR UPDATE"
	}
	q = s.rebind(q)
	var gotTenant, gotIssuer, gotSubject, id string
	err := db.QueryRowContext(ctx, q, tenant, issuer, subject).Scan(&gotTenant, &gotIssuer, &gotSubject, &id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", core.ErrNotFound
	case err != nil:
		return "", fmt.Errorf("sqlstore: reading link: %w", err)
	}
	if gotTenant != tenant || gotIssuer != issuer || gotSubject != subject {
		return "", core.ErrNotFound
	}
	return id, nil
}

func (s *Store) IdentityByLink(ctx context.Context, tenant, issuer, subject string) (core.Identity, error) {
	id, err := s.linkedUser(ctx, s.conn(ctx), tenant, issuer, subject)
	if err != nil {
		return core.Identity{}, err
	}
	return s.Identity(ctx, tenant, id)
}

func (s *Store) AddLink(ctx context.Context, tenant, id string, l core.Link) error {
	arg, err := s.idArg(id)
	if err != nil {
		return core.ErrNotFound
	}
	err = s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		if _, err := scanUser(tx.QueryRowContext(ctx, s.stmt.userByID, tenant, arg), tenant, s.hasID(id)); err != nil {
			return err
		}
		if err := s.insertLink(ctx, tx, tenant, arg, l); err != nil {
			return err
		}
		return s.writeAccountEvent(ctx, tx, tenant, id, core.AccountFactorsChanged, "")
	})
	if err != nil && !errors.Is(err, core.ErrExists) && !errors.Is(err, core.ErrNotFound) {
		return s.linkTaken(ctx, tenant, l, err)
	}
	return err
}

// insertLink links the account of l to the user with the ID argument arg.
func (s *Store) insertLink(ctx context.Context, tx Connection, tenant string, arg any, l core.Link) error {
	// Look first, so that a taken account is reported cleanly, before
	// PostgreSQL would abort the transaction on a unique violation. The
	// read takes no lock: in MySQL, locking a missing row takes a gap
	// lock, on which concurrent inserts deadlock. A racing insert fails
	// on the primary key instead.
	switch owner, err := s.linkedUser(ctx, tx, tenant, l.Issuer, l.Subject); {
	case err == nil:
		switch _, err := s.Identity(WithConnection(ctx, tx), tenant, owner); {
		case err == nil:
			return core.ErrExists
		case !errors.Is(err, core.ErrNotFound):
			return err
		}
		// The user was deleted; IDs are never reused, so the link is
		// stale.
		if err := s.deleteLink(ctx, tx, tenant, l.Issuer, l.Subject); err != nil {
			return err
		}
	case !errors.Is(err, core.ErrNotFound):
		return err
	}
	q := s.rebind("INSERT INTO " + s.table("links") + " (tenant_id, issuer, subject, user_id, created_at) VALUES (?, ?, ?, ?, ?)")
	if _, err := tx.ExecContext(ctx, q, tenant, l.Issuer, l.Subject, arg, l.CreatedAt.UnixNano()); err != nil {
		return fmt.Errorf("sqlstore: inserting link: %w", err)
	}
	return nil
}

// linkTaken returns core.ErrExists if the account of l is linked, as
// after an insert that a racing one made fail with a unique violation,
// which drivers report differently; otherwise it returns err.
func (s *Store) linkTaken(ctx context.Context, tenant string, l core.Link, err error) error {
	if _, lookErr := s.linkedUser(ctx, s.conn(ctx), tenant, l.Issuer, l.Subject); lookErr == nil {
		return core.ErrExists
	}
	return err
}

func (s *Store) Links(ctx context.Context, tenant, id string) ([]core.Link, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return nil, nil
	}
	q := s.rebind("SELECT tenant_id, issuer, subject, created_at FROM " + s.table("links") +
		" WHERE tenant_id = ? AND user_id = ? ORDER BY created_at, issuer, subject")
	rows, err := s.conn(ctx).QueryContext(ctx, q, tenant, arg)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing links: %w", err)
	}
	defer rows.Close()
	var out []core.Link
	for rows.Next() {
		var gotTenant string
		var l core.Link
		var created int64
		if err := rows.Scan(&gotTenant, &l.Issuer, &l.Subject, &created); err != nil {
			return nil, fmt.Errorf("sqlstore: listing links: %w", err)
		}
		if gotTenant != tenant {
			continue
		}
		l.CreatedAt = unixNano(created)
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: listing links: %w", err)
	}
	return out, nil
}

func (s *Store) RemoveLink(ctx context.Context, tenant, id, issuer, subject string) error {
	if _, err := s.idArg(id); err != nil {
		return core.ErrNotFound
	}
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		got, err := s.lookUpLink(ctx, tx, tenant, issuer, subject, true)
		if err != nil {
			return err
		}
		// Exactly the stored ID, as the memory store compares it; a
		// UUID in another case matches nothing.
		if got != id {
			return core.ErrNotFound
		}
		if err := s.deleteLink(ctx, tx, tenant, issuer, subject); err != nil {
			return err
		}
		key := core.ProviderTokenLinkKey(id, issuer, subject)
		q := s.rebind("DELETE FROM " + s.table("oauth") + " WHERE tenant_id = ? AND kind = ? AND subject = ? AND (record_key = ? OR record_key LIKE ?)")
		if _, err := tx.ExecContext(ctx, q, tenant, core.ProviderTokenKind, id, key, key+".%"); err != nil {
			return fmt.Errorf("sqlstore: removing linked provider tokens: %w", err)
		}
		return s.writeAccountEvent(ctx, tx, tenant, id, core.AccountFactorsChanged, "")
	})
}

// deleteLink deletes the link of the account subject at issuer.
func (s *Store) deleteLink(ctx context.Context, tx Connection, tenant, issuer, subject string) error {
	q := s.rebind("DELETE FROM " + s.table("links") + " WHERE tenant_id = ? AND issuer = ? AND subject = ?")
	if _, err := tx.ExecContext(ctx, q, tenant, issuer, subject); err != nil {
		return fmt.Errorf("sqlstore: removing link: %w", err)
	}
	return nil
}

// removeLinks deletes every link of the user with the ID argument arg.
func (s *Store) removeLinks(ctx context.Context, tx Connection, tenant, id string, arg any) error {
	q := s.rebind("DELETE FROM " + s.table("links") + " WHERE tenant_id = ? AND user_id = ?")
	if _, err := tx.ExecContext(ctx, q, tenant, arg); err != nil {
		return fmt.Errorf("sqlstore: removing links: %w", err)
	}
	q = s.rebind("DELETE FROM " + s.table("oauth") + " WHERE tenant_id = ? AND kind = ? AND subject = ?")
	if _, err := tx.ExecContext(ctx, q, tenant, core.ProviderTokenKind, id); err != nil {
		return fmt.Errorf("sqlstore: removing provider tokens: %w", err)
	}
	return nil
}
