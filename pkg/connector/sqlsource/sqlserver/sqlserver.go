// Package sqlserver registers Microsoft SQL Server and Azure SQL as the sql
// source's "sqlserver" driver, through go-mssqldb. The DSN is that driver's
// sqlserver:// URL or key=value form: its encrypt, TrustServerCertificate
// and certificate settings configure TLS, and its fedauth one Microsoft
// Entra authentication.
package sqlserver

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"unicode"

	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/azuread" // registers the "azuresql" database/sql driver
	"github.com/microsoft/go-mssqldb/msdsn"
)

// Name is the engine's --driver value.
const Name = "sqlserver"

func init() {
	sqlsource.Register(sqlsource.Engine{
		Name:  Name,
		Open:  open,
		Begin: begin,
		Binary: func(typeName string) bool {
			switch typeName {
			case "BINARY", "VARBINARY", "IMAGE":
				return true
			}
			return false
		},
		Value:       value,
		Placeholder: func(n int) string { return "@p" + strconv.Itoa(n) },
		Arg:         arg,
	})
}

// open goes through the driver that does Microsoft Entra authentication when
// the DSN has a fedauth setting, and plain SQL logins when it has none.
func open(dsn string) (*sql.DB, error) {
	config, err := msdsn.Parse(dsn)
	if err != nil {
		return nil, err
	}
	if config.Encoding.GuidConversion {
		return nil, errors.New(`drop "guid conversion" from the DSN: uniqueidentifier columns are converted already`)
	}
	return sql.Open(azuread.DriverName, dsn)
}

// arg sends text for a varchar column as varchar: compared with the nvarchar
// the driver sends otherwise, the column is converted, and its index unused.
// What isn't ASCII depends on the column's code page, and is left to the
// server.
func arg(typeName string, v any) any {
	s, ok := v.(string)
	if !ok || (typeName != "VARCHAR" && typeName != "CHAR") || strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) {
		return v
	}
	return mssql.VarChar(s)
}

// begin reads through one snapshot of the database when it has snapshot
// isolation turned on (ALLOW_SNAPSHOT_ISOLATION), at the default isolation
// level otherwise. SQL Server has no read-only transaction: the sql source
// only ever rolls its own back.
func begin(ctx context.Context, conn *sql.Conn) (*sql.Tx, error) {
	var state int
	err := conn.QueryRowContext(ctx, "SELECT snapshot_isolation_state FROM sys.databases WHERE database_id = DB_ID()").Scan(&state)
	if err != nil {
		return nil, err
	}
	var opts *sql.TxOptions
	if state == 1 {
		opts = &sql.TxOptions{Isolation: sql.LevelSnapshot}
	}
	return conn.BeginTx(ctx, opts)
}

// value renders a uniqueidentifier, whose bytes SQL Server orders its own
// way, as a lower-case UUID.
func value(typeName string, v any) any {
	b, ok := v.([]byte)
	if !ok || typeName != "UNIQUEIDENTIFIER" {
		return v
	}
	var id mssql.UniqueIdentifier
	if err := id.Scan(b); err != nil {
		return v
	}
	return strings.ToLower(id.String())
}
