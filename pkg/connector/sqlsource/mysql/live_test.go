package mysql_test

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"os"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource/mysql"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

func liveDB(t *testing.T, statements ...string) (*sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("MYSQL_DSN")
	if dsn == "" {
		t.Skip("skipping live MySQL test: MYSQL_DSN not set")
	}
	db, err := sql.Open("mysql", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	for _, s := range statements {
		_, err := db.Exec(s)
		require.NoError(t, err, s)
	}
	return db, dsn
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

func TestLiveMySQLExport(t *testing.T) {
	db, dsn := liveDB(t,
		"DROP TABLE IF EXISTS iamigrate_accounts",
		`CREATE TABLE iamigrate_accounts (
			id INT PRIMARY KEY, mail VARCHAR(255), blocked BIT(1), pw_hash VARBINARY(64), pw_salt BLOB,
			name VARCHAR(64) COLLATE utf8mb4_bin, bio TEXT, created_at DATETIME)`,
		`INSERT INTO iamigrate_accounts VALUES
			(1, 'jane@example.com', b'0',
			 X'c3d1f0e8ea1e9ec8d2ca1d10a4fdb7ee8e7cf88d38b42bc7e3b33e8e1fc2a3d5', X'0011223344',
			 'Jané', 'hi', '2024-01-02 03:04:05'),
			(2, 'john@example.com', b'1', NULL, NULL, NULL, NULL, NULL)`,
	)
	t.Cleanup(func() { _, _ = db.Exec("DROP TABLE IF EXISTS iamigrate_accounts") })

	users := export(t, sqlsource.ExportOptions{
		Driver: mysql.Name, DSN: dsn,
		Query: "SELECT id, mail, blocked, pw_hash, pw_salt, name, bio, created_at FROM iamigrate_accounts ORDER BY id",
		Mapping: mapping.Mapping{Fields: []mapping.FieldMapping{
			{Source: "id", CMF: "source_id"},
			{Source: "mail", CMF: "email"},
			{Source: "blocked", CMF: "blocked"},
			{Source: "name", CMF: "given_name"},
			{Source: "pw_hash", CMF: "password"},
			{CMF: "password_algorithm", Default: "sha256"},
			{CMF: "password_encoding", Default: "hex"},
			{Source: "pw_salt", CMF: "password_salt"},
			{CMF: "password_salt_encoding", Default: "hex"},
			{CMF: "password_salt_position", Default: "prefix"},
		}},
	})
	require.Len(t, users, 2)
	require.False(t, users[0].Blocked)
	require.True(t, users[1].Blocked)
	require.Equal(t, "Jané", users[0].Profile.GivenName, "a binary collation is still text")
	require.NotNil(t, users[0].Password)
	require.Equal(t, "c3d1f0e8ea1e9ec8d2ca1d10a4fdb7ee8e7cf88d38b42bc7e3b33e8e1fc2a3d5", users[0].Password.Hash.Value)
	require.Equal(t, "ABEiM0Q=", users[0].Password.Salt.Value)
	require.Nil(t, users[1].Password)
}

func TestLiveMySQLTransaction(t *testing.T) {
	db, dsn := liveDB(t, "DROP TABLE IF EXISTS iamigrate_ro", "CREATE TABLE iamigrate_ro (id VARCHAR(8)) ENGINE=InnoDB", "INSERT INTO iamigrate_ro VALUES ('u1')")
	t.Cleanup(func() { _, _ = db.Exec("DROP TABLE IF EXISTS iamigrate_ro") })
	ctx := context.Background()

	engine, err := sqlsource.Lookup(mysql.Name)
	require.NoError(t, err)
	conn, err := db.Conn(ctx)
	require.NoError(t, err)
	defer conn.Close()
	tx, err := engine.Begin(ctx, conn)
	require.NoError(t, err)

	// Written after the transaction started, before its first read.
	_, err = db.Exec("INSERT INTO iamigrate_ro VALUES ('u2')")
	require.NoError(t, err)
	var n int
	require.NoError(t, tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM iamigrate_ro").Scan(&n))
	require.Equal(t, 1, n, "a consistent snapshot")
	_, err = tx.ExecContext(ctx, "DELETE FROM iamigrate_ro")
	require.ErrorContains(t, err, "READ ONLY")
	require.NoError(t, tx.Rollback())

	require.Len(t, export(t, sqlsource.ExportOptions{Driver: mysql.Name, DSN: dsn, Query: "SELECT id AS source_id FROM iamigrate_ro"}), 2)
}

// TLS is configured by the DSN alone: the handshake it asks for is checked
// against the system's roots, which don't know the server's own certificate.
func TestLiveMySQLTLSFromDSN(t *testing.T) {
	liveDB(t)
	_, err := sqlsource.New().Export(context.Background(), cmf.NewPlainWriter(io.Discard), sqlsource.ExportOptions{
		Driver: mysql.Name, DSN: "iamigrate:s3cretpassword@tcp(127.0.0.1:3306)/iamigrate?tls=true", Query: "SELECT 1",
	})
	require.Error(t, err)
	require.Regexp(t, "TLS|tls|certificate", err.Error())
	require.NotContains(t, err.Error(), "s3cretpassword")
}
