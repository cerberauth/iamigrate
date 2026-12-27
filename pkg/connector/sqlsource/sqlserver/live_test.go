package sqlserver_test

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"net/url"
	"os"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource/sqlserver"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

const database = "iamigrate_test"

// liveDB creates a database, with snapshot isolation turned on or off, and
// returns a connection to it and its DSN.
func liveDB(t *testing.T, snapshot bool, statements ...string) (*sql.DB, string) {
	t.Helper()
	serverDSN := os.Getenv("SQLSERVER_DSN")
	if serverDSN == "" {
		t.Skip("skipping live SQL Server test: SQLSERVER_DSN not set")
	}
	master, err := sql.Open("sqlserver", serverDSN)
	require.NoError(t, err)
	t.Cleanup(func() { _ = master.Close() })
	drop := "IF DB_ID('" + database + "') IS NOT NULL BEGIN ALTER DATABASE " + database +
		" SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE " + database + " END"
	for _, s := range []string{drop, "CREATE DATABASE " + database} {
		_, err := master.Exec(s)
		require.NoError(t, err, s)
	}
	t.Cleanup(func() { _, _ = master.Exec(drop) })
	if snapshot {
		_, err := master.Exec("ALTER DATABASE " + database + " SET ALLOW_SNAPSHOT_ISOLATION ON")
		require.NoError(t, err)
	}

	u, err := url.Parse(serverDSN)
	require.NoError(t, err)
	q := u.Query()
	q.Set("database", database)
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlserver", u.String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	for _, s := range statements {
		_, err := db.Exec(s)
		require.NoError(t, err, s)
	}
	return db, u.String()
}

func export(t *testing.T, opts sqlsource.ExportOptions) []cmf.User {
	t.Helper()
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	m, err := sqlsource.New().Export(context.Background(), w, opts)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	var users []cmf.User
	for {
		u, err := r.ReadUser()
		if err == io.EOF {
			require.Equal(t, len(users), m.RecordCount, m.SkippedRecords)
			return users
		}
		require.NoError(t, err)
		users = append(users, u)
	}
}

func TestLiveSQLServerExport(t *testing.T) {
	_, dsn := liveDB(t, false,
		`CREATE TABLE accounts (
			id uniqueidentifier PRIMARY KEY, mail nvarchar(255), blocked bit, pw_hash varbinary(64), pw_salt varbinary(16), created_at datetime2)`,
		`INSERT INTO accounts VALUES
			('0B6F7C1E-4A57-4A35-9D3C-6A3D9A4A7C11', N'jane@example.com', 0,
			 0xc3d1f0e8ea1e9ec8d2ca1d10a4fdb7ee8e7cf88d38b42bc7e3b33e8e1fc2a3d5, 0x0011223344, '2024-01-02T03:04:05'),
			('1B6F7C1E-4A57-4A35-9D3C-6A3D9A4A7C11', N'john@example.com', 1, NULL, NULL, NULL)`,
	)
	users := export(t, sqlsource.ExportOptions{
		Driver: sqlserver.Name, DSN: dsn,
		Query: "SELECT id, mail, blocked, pw_hash, pw_salt, created_at FROM accounts ORDER BY mail",
		Mapping: mapping.Mapping{Fields: []mapping.FieldMapping{
			{Source: "id", CMF: "source_id"},
			{Source: "mail", CMF: "email"},
			{Source: "blocked", CMF: "blocked"},
			{Source: "pw_hash", CMF: "password"},
			{CMF: "password_algorithm", Default: "sha256"},
			{CMF: "password_encoding", Default: "hex"},
			{Source: "pw_salt", CMF: "password_salt"},
			{CMF: "password_salt_encoding", Default: "hex"},
			{CMF: "password_salt_position", Default: "prefix"},
		}},
	})
	require.Len(t, users, 2)
	require.Equal(t, "0b6f7c1e-4a57-4a35-9d3c-6a3d9a4a7c11", users[0].SourceID)
	require.False(t, users[0].Blocked)
	require.True(t, users[1].Blocked)
	require.NotNil(t, users[0].Password)
	require.Equal(t, "c3d1f0e8ea1e9ec8d2ca1d10a4fdb7ee8e7cf88d38b42bc7e3b33e8e1fc2a3d5", users[0].Password.Hash.Value)
	require.Equal(t, "ABEiM0Q=", users[0].Password.Salt.Value)
	require.Nil(t, users[1].Password)
}

func TestLiveSQLServerTransaction(t *testing.T) {
	for name, c := range map[string]struct {
		snapshot bool
		level    string
	}{
		"snapshot isolation on":  {true, "5"},
		"snapshot isolation off": {false, "2"},
	} {
		t.Run(name, func(t *testing.T) {
			_, dsn := liveDB(t, c.snapshot, "CREATE TABLE u (id varchar(8))", "INSERT INTO u VALUES ('u1')")
			users := export(t, sqlsource.ExportOptions{
				Driver: sqlserver.Name, DSN: dsn,
				Query: "SELECT CAST(transaction_isolation_level AS varchar) AS source_id FROM sys.dm_exec_sessions WHERE session_id = @@SPID",
			})
			require.Equal(t, c.level, users[0].SourceID)

			// There is no read-only transaction, but the export's is rolled back.
			export(t, sqlsource.ExportOptions{Driver: sqlserver.Name, DSN: dsn, Query: "DELETE FROM u OUTPUT deleted.id AS source_id"})
			require.Len(t, export(t, sqlsource.ExportOptions{Driver: sqlserver.Name, DSN: dsn, Query: "SELECT id AS source_id FROM u"}), 1)
		})
	}
}

// TLS is configured by the DSN alone: the server's certificate is
// self-signed, so verifying it fails, without the password in the error.
func TestLiveSQLServerTLSFromDSN(t *testing.T) {
	liveDB(t, false)
	_, err := sqlsource.New().Export(context.Background(), cmf.NewPlainWriter(io.Discard), sqlsource.ExportOptions{
		Driver: sqlserver.Name, DSN: "sqlserver://sa:s3cretpassword@127.0.0.1:1433?encrypt=true&TrustServerCertificate=false", Query: "SELECT 1",
	})
	require.ErrorContains(t, err, "certificate")
	require.NotContains(t, err.Error(), "s3cretpassword")
}
