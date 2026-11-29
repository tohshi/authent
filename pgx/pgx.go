// Package pgx connects authent's PostgreSQL store to native pgx pools
// and transactions.
package pgx

import (
	"context"
	"database/sql"
	"errors"

	pg "github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tohshi/authent/sqlstore"
)

// New returns a PostgreSQL store backed by pool. The caller owns the pool.
func New(pool *pgxpool.Pool, cfg sqlstore.Config) (*sqlstore.Store, error) {
	if pool == nil {
		return nil, errors.New("authent/pgx: nil pool")
	}
	if cfg.Dialect != 0 && cfg.Dialect != sqlstore.Postgres {
		return nil, errors.New("authent/pgx: PostgreSQL dialect required")
	}
	cfg.Dialect = sqlstore.Postgres
	return sqlstore.NewDriver(driver{connection{pool}, pool}, cfg)
}

// WithTx makes authent join an application-owned pgx transaction.
func WithTx(ctx context.Context, tx pg.Tx) context.Context {
	if tx == nil {
		return sqlstore.WithConnection(ctx, nil)
	}
	return sqlstore.WithConnection(ctx, transaction{connection{tx}, tx})
}

// TxFrom returns the native transaction of an authent hook or WithTx.
func TxFrom(ctx context.Context) (pg.Tx, bool) {
	c, _ := sqlstore.ConnectionFrom(ctx)
	tx, ok := c.(transaction)
	return tx.tx, ok
}

type queryer interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pg.Rows, error)
	QueryRow(context.Context, string, ...any) pg.Row
}

type connection struct{ q queryer }

func (c connection) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	tag, err := c.q.Exec(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return result(tag.RowsAffected()), nil
}

func (c connection) QueryContext(ctx context.Context, query string, args ...any) (sqlstore.Rows, error) {
	r, err := c.q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return rows{r}, nil
}

func (c connection) QueryRowContext(ctx context.Context, query string, args ...any) sqlstore.Row {
	return c.q.QueryRow(ctx, query, args...)
}

type result int64

func (result) LastInsertId() (int64, error) {
	return 0, errors.New("authent/pgx: use INSERT RETURNING for generated IDs")
}

func (r result) RowsAffected() (int64, error) { return int64(r), nil }

type rows struct{ pg.Rows }

func (r rows) Close() error {
	r.Rows.Close()
	return r.Err()
}

type driver struct {
	connection
	pool *pgxpool.Pool
}

func (d driver) BeginTx(ctx context.Context, options *sql.TxOptions) (sqlstore.Transaction, error) {
	var opts pg.TxOptions
	if options != nil {
		switch options.Isolation {
		case sql.LevelDefault:
		case sql.LevelReadCommitted:
			opts.IsoLevel = pg.ReadCommitted
		default:
			return nil, errors.New("authent/pgx: unsupported isolation level")
		}
		if options.ReadOnly {
			opts.AccessMode = pg.ReadOnly
		}
	}
	tx, err := d.pool.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return transaction{connection{tx}, tx}, nil
}

type transaction struct {
	connection
	tx pg.Tx
}

func (t transaction) Commit(ctx context.Context) error   { return t.tx.Commit(ctx) }
func (t transaction) Rollback(ctx context.Context) error { return t.tx.Rollback(ctx) }
