package core

import (
	"context"
	"database/sql"
)

// SQLDBTX is implemented directly by database/sql pools and transactions.
type SQLDBTX interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Row scans the result of a query for one row.
type Row interface {
	Scan(...any) error
}

// Rows iterates and scans the results of a query.
type Rows interface {
	Row
	Next() bool
	Err() error
	Close() error
}

// Connection executes SQL through database/sql or a native adapter.
type Connection interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (Rows, error)
	QueryRowContext(context.Context, string, ...any) Row
}

type SQLConnection struct{ SQLDBTX }

func (c SQLConnection) QueryContext(ctx context.Context, q string, args ...any) (Rows, error) {
	return c.SQLDBTX.QueryContext(ctx, q, args...) //nolint:rowserrcheck // The caller owns iteration and checks its error.
}

func (c SQLConnection) QueryRowContext(ctx context.Context, q string, args ...any) Row {
	return c.SQLDBTX.QueryRowContext(ctx, q, args...)
}
