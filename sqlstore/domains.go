package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
)

func (s *Store) domainSchema() []string {
	id := s.pick(`TEXT COLLATE "C"`, "VARBINARY(64)", "TEXT")
	domain := s.pick(`TEXT COLLATE "C"`, "VARBINARY(253)", "TEXT")
	// verified_domain repeats domain once it is verified, so that a
	// unique index allows one verified claim per domain; NULLs do not
	// collide.
	return s.createTable("organization_domains", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"org_id " + id + " NOT NULL",
		"domain " + domain + " NOT NULL",
		"token " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"created_at BIGINT NOT NULL",
		"verified_at BIGINT NOT NULL",
		"verified_domain " + domain + " NULL",
		"PRIMARY KEY (tenant_id, org_id, domain)",
		"UNIQUE (tenant_id, verified_domain)",
	}, nil)
}

const domainCols = "org_id, domain, token, created_at, verified_at"

func scanDomain(row Row) (core.Domain, error) {
	var d core.Domain
	var created, verified int64
	err := row.Scan(&d.Organization, &d.Domain, &d.Token, &created, &verified)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return core.Domain{}, core.ErrNotFound
	case err != nil:
		return core.Domain{}, fmt.Errorf("sqlstore: reading domain: %w", err)
	}
	d.CreatedAt = unixNano(created)
	if verified != 0 {
		d.VerifiedAt = unixNano(verified)
	}
	return d, nil
}

func (s *Store) AddDomain(ctx context.Context, tenant string, d core.Domain) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		if _, err := s.lockOrganization(ctx, tx, tenant, d.Organization, false); err != nil {
			return err
		}
		switch _, err := s.domainClaim(ctx, tx, tenant, d.Organization, d.Domain, true); {
		case err == nil:
			return core.ErrExists
		case !errors.Is(err, core.ErrNotFound):
			return err
		}
		q := s.rebind("INSERT INTO " + s.table("organization_domains") + " (tenant_id, " + domainCols + ", verified_domain) VALUES (?, ?, ?, ?, ?, 0, NULL)")
		if _, err := tx.ExecContext(ctx, q, tenant, d.Organization, d.Domain, d.Token, d.CreatedAt.UnixNano()); err != nil {
			return fmt.Errorf("sqlstore: adding domain: %w", err)
		}
		return s.auditChange(ctx, tx, authent.AdminAddDomain, tenant, d.Organization, d.Domain, authent.AdminAuditDetails{})
	})
}

// domainClaim reads the claim of org to domain, locking it with lock.
func (s *Store) domainClaim(ctx context.Context, tx Connection, tenant, org, domain string, lock bool) (core.Domain, error) {
	q := "SELECT " + domainCols + " FROM " + s.table("organization_domains") + " WHERE tenant_id = ? AND org_id = ? AND domain = ?"
	if lock && s.dialect != SQLite {
		q += " FOR UPDATE"
	}
	d, err := scanDomain(tx.QueryRowContext(ctx, s.rebind(q), tenant, org, domain))
	if err == nil && (d.Organization != org || d.Domain != domain) {
		return core.Domain{}, core.ErrNotFound
	}
	return d, err
}

func (s *Store) Domains(ctx context.Context, tenant, org string) ([]core.Domain, error) {
	q := s.rebind("SELECT " + domainCols + " FROM " + s.table("organization_domains") + " WHERE tenant_id = ? AND org_id = ? ORDER BY domain")
	rows, err := s.conn(ctx).QueryContext(ctx, q, tenant, org)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing domains: %w", err)
	}
	defer rows.Close()
	var out []core.Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		if d.Organization == org {
			out = append(out, d)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: listing domains: %w", err)
	}
	return out, nil
}

func (s *Store) VerifyDomain(ctx context.Context, tenant, org, domain string, at time.Time) error {
	for attempt := 0; ; attempt++ {
		err := s.verifyDomain(ctx, tenant, org, domain, at)
		if err == nil || errors.Is(err, core.ErrExists) || errors.Is(err, core.ErrNotFound) {
			return err
		}
		// A racing verification makes the update fail with a unique
		// violation, or a deadlock in MySQL, which drivers report
		// differently. Once the failed work is rolled back, a fresh read
		// tells.
		if taken, lookErr := s.domainVerifiedElsewhere(ctx, s.conn(ctx), tenant, org, domain); lookErr == nil && taken {
			return core.ErrExists
		}
		// A deadlock may roll this verification back before the other
		// commits. Once more, the update waits for it on the unique
		// index.
		if attempt == 1 {
			return err
		}
	}
}

func (s *Store) verifyDomain(ctx context.Context, tenant, org, domain string, at time.Time) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		d, err := s.domainClaim(ctx, tx, tenant, org, domain, true)
		if err != nil {
			return err
		}
		if !d.VerifiedAt.IsZero() {
			return nil
		}
		// Look first, so that a domain verified by another organization
		// is reported cleanly, before PostgreSQL would abort the
		// transaction on a unique violation. The read takes no lock: in
		// MySQL, locking a missing row takes a gap lock, on which
		// concurrent verifications deadlock. A racing verification
		// fails on the unique index instead.
		taken, err := s.domainVerifiedElsewhere(ctx, tx, tenant, org, domain)
		if err != nil {
			return err
		}
		if taken {
			return core.ErrExists
		}
		q := s.rebind("UPDATE " + s.table("organization_domains") + " SET verified_at = ?, verified_domain = ? WHERE tenant_id = ? AND org_id = ? AND domain = ?")
		if _, err := tx.ExecContext(ctx, q, at.UnixNano(), domain, tenant, org, domain); err != nil {
			return fmt.Errorf("sqlstore: verifying domain: %w", err)
		}
		return s.auditChange(ctx, tx, authent.AdminVerifyDomain, tenant, org, domain, authent.AdminAuditDetails{})
	})
}

func (s *Store) domainVerifiedElsewhere(ctx context.Context, tx Connection, tenant, org, domain string) (bool, error) {
	q := "SELECT org_id FROM " + s.table("organization_domains") + " WHERE tenant_id = ? AND verified_domain = ?"
	var other string
	switch err := tx.QueryRowContext(ctx, s.rebind(q), tenant, domain).Scan(&other); {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("sqlstore: looking up domain: %w", err)
	}
	return other != org, nil
}

func (s *Store) RemoveDomain(ctx context.Context, tenant, org, domain string) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		if _, err := s.domainClaim(ctx, tx, tenant, org, domain, true); err != nil {
			return err
		}
		q := s.rebind("DELETE FROM " + s.table("organization_domains") + " WHERE tenant_id = ? AND org_id = ? AND domain = ?")
		if _, err := tx.ExecContext(ctx, q, tenant, org, domain); err != nil {
			return fmt.Errorf("sqlstore: removing domain: %w", err)
		}
		return s.auditChange(ctx, tx, authent.AdminRemoveDomain, tenant, org, domain, authent.AdminAuditDetails{})
	})
}

func (s *Store) OrganizationByDomain(ctx context.Context, tenant, domain string) (core.Organization, error) {
	q := s.rebind("SELECT o.org_id, o.name, o.settings, o.created_at, d.verified_domain FROM " + s.table("organization_domains") + " AS d JOIN " +
		s.table("organizations") + " AS o ON o.tenant_id = d.tenant_id AND o.org_id = d.org_id WHERE d.tenant_id = ? AND d.verified_domain = ?")
	var o core.Organization
	var created int64
	var verified string
	err := s.conn(ctx).QueryRowContext(ctx, q, tenant, domain).Scan(&o.ID, &o.Name, &o.Settings, &created, &verified)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return core.Organization{}, core.ErrNotFound
	case err != nil:
		return core.Organization{}, fmt.Errorf("sqlstore: looking up domain: %w", err)
	case verified != domain:
		return core.Organization{}, core.ErrNotFound
	}
	o.CreatedAt = unixNano(created)
	return o, nil
}
