// Package mysql registers MySQL and MariaDB as the sql source's "mysql"
// driver, through go-sql-driver/mysql. The DSN is that driver's
// user:password@tcp(host:port)/database form, whose tls parameter configures
// TLS.
package mysql

import (
	"context"
	"database/sql"

	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	_ "github.com/go-sql-driver/mysql" // registers the "mysql" database/sql driver
)

// Name is the engine's --driver value.
const Name = "mysql"

func init() {
	sqlsource.Register(sqlsource.Engine{
		Name:  Name,
		Open:  func(dsn string) (*sql.DB, error) { return sql.Open("mysql", dsn) },
		Begin: begin,
		Binary: func(typeName string) bool {
			switch typeName {
			case "BINARY", "VARBINARY", "TINYBLOB", "BLOB", "MEDIUMBLOB", "LONGBLOB":
				return true
			}
			return false
		},
		Value: value,
	})
}

func begin(ctx context.Context, conn *sql.Conn) (*sql.Tx, error) {
	for _, s := range []string{
		"SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ",
		// Rows are read as the export writes them: don't have the server
		// give up on a slow one.
		"SET SESSION net_write_timeout = 600",
	} {
		if _, err := conn.ExecContext(ctx, s); err != nil {
			return nil, err
		}
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	// database/sql can't ask for a consistent snapshot: start over with one,
	// which the returned Tx then ends.
	if _, err := tx.ExecContext(ctx, "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY"); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return tx, nil
}

// value turns a BIT column's bytes, the usual type of a boolean flag, into
// the number they are.
func value(typeName string, v any) any {
	b, ok := v.([]byte)
	if !ok || typeName != "BIT" {
		return v
	}
	var n uint64
	for _, c := range b {
		n = n<<8 | uint64(c)
	}
	return n
}
