package sqlstore

import (
	"context"
	"database/sql"
	"time"

	"github.com/tohshi/authent/internal/core"
)

// DBTX is the part of *sql.DB and *sql.Tx used by the database/sql adapter.
type DBTX = core.SQLDBTX

// Connection, Row and Rows are the SQL execution interface for native
// drivers. A missing row must satisfy errors.Is(err, sql.ErrNoRows).
type Connection = core.Connection
type Row = core.Row
type Rows = core.Rows

// Driver opens transactions and executes statements outside transactions.
type Driver interface {
	Connection
	BeginTx(ctx context.Context, options *sql.TxOptions) (Transaction, error)
}

// Transaction is a Connection with transaction lifecycle operations.
type Transaction interface {
	Connection
	Commit(context.Context) error
	Rollback(context.Context) error
}

type sqlDriver struct {
	core.SQLConnection
	db *sql.DB
}

func (d sqlDriver) BeginTx(ctx context.Context, options *sql.TxOptions) (Transaction, error) {
	tx, err := d.db.BeginTx(ctx, options)
	if err != nil {
		return nil, err
	}
	return sqlTransaction{SQLConnection: core.SQLConnection{SQLDBTX: tx}, tx: tx}, nil
}

type sqlTransaction struct {
	core.SQLConnection
	tx *sql.Tx
}

func (t sqlTransaction) Commit(context.Context) error   { return t.tx.Commit() }
func (t sqlTransaction) Rollback(context.Context) error { return t.tx.Rollback() }

type txKey struct{}

// WithTx lets authent join an application's database/sql transaction.
// Without it, the Store opens its own transaction when it needs one.
func WithTx(ctx context.Context, tx DBTX) context.Context {
	if tx == nil {
		return WithConnection(ctx, nil)
	}
	return WithConnection(ctx, core.SQLConnection{SQLDBTX: tx})
}

// WithConnection makes the Store use a native adapter for the caller's
// transaction. The Store neither commits nor rolls back that transaction.
func WithConnection(ctx context.Context, tx Connection) context.Context {
	return context.WithValue(ctx, txKey{}, tx)
}

// ConnectionFrom returns the transaction carried by ctx, when present.
func ConnectionFrom(ctx context.Context) (Connection, bool) {
	tx, ok := ctx.Value(txKey{}).(Connection)
	return tx, ok
}

func txFrom(ctx context.Context) Connection {
	tx, _ := ConnectionFrom(ctx)
	return tx
}

func hookTransaction(tx Connection) any {
	switch t := tx.(type) {
	case core.SQLConnection:
		return t.SQLDBTX
	case sqlTransaction:
		return t.tx
	default:
		return t
	}
}

func rollback(ctx context.Context, tx Transaction) {
	// A pgx transaction stays open after its request is canceled.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = tx.Rollback(cleanup)
}

// InTransaction reports whether ctx carries a transaction used by the store.
func (s *Store) InTransaction(ctx context.Context) bool {
	return txFrom(ctx) != nil
}
