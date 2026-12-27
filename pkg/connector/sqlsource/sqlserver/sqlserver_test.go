package sqlserver

import (
	"testing"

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
