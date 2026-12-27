// Package postgres registers PostgreSQL as the sql source's "postgres"
// driver, through pgx. The DSN is a postgres:// URL or a key=value
// connection string, and its sslmode, sslrootcert, sslcert and sslkey
// settings configure TLS.
package postgres

import (
	"context"
	"database/sql"
	"strconv"

	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver
)

// Name is the engine's --driver value.
const Name = "postgres"

func init() {
	sqlsource.Register(sqlsource.Engine{
		Name: Name,
		Open: func(dsn string) (*sql.DB, error) { return sql.Open("pgx", dsn) },
		Begin: func(ctx context.Context, conn *sql.Conn) (*sql.Tx, error) {
			return conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		},
		Binary:      func(typeName string) bool { return typeName == "BYTEA" },
		Placeholder: func(n int) string { return "$" + strconv.Itoa(n) },
	})
}
