package sqlserver

import (
	"testing"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/stretchr/testify/require"
)

func TestOpen(t *testing.T) {
	for _, dsn := range []string{
		"sqlserver://app:pw@db:1433?database=app",
		"server=db;database=app;fedauth=ActiveDirectoryDefault",
	} {
		db, err := open(dsn)
		require.NoError(t, err, dsn)
		require.NoError(t, db.Close())
	}
	_, err := open("sqlserver://app:pw@db?guid+conversion=true")
	require.ErrorContains(t, err, "guid conversion")
}

func TestValue(t *testing.T) {
	wire := []byte{0x1e, 0x7c, 0x6f, 0x0b, 0x57, 0x4a, 0x35, 0x4a, 0x9d, 0x3c, 0x6a, 0x3d, 0x9a, 0x4a, 0x7c, 0x11}
	require.Equal(t, "0b6f7c1e-4a57-4a35-9d3c-6a3d9a4a7c11", value("UNIQUEIDENTIFIER", wire))
	require.Equal(t, wire, value("VARBINARY", wire))
}

// TestArg checks text is sent as the type its column has, for SQL Server to
// use the column's index.
func TestArg(t *testing.T) {
	require.Equal(t, mssql.VarChar("jane@example.com"), arg("VARCHAR", "jane@example.com"))
	require.Equal(t, "jos\u00e9@example.com", arg("VARCHAR", "jos\u00e9@example.com"))
	require.Equal(t, "jane@example.com", arg("NVARCHAR", "jane@example.com"))
	require.Equal(t, 5, arg("VARCHAR", 5))
}
