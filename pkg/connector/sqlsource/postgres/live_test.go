package postgres_test

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"os"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource/postgres"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

func liveDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("POSTGRES_DSN")
	if dsn == "" {
		t.Skip("skipping live PostgreSQL test: POSTGRES_DSN not set")
	}
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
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

func TestLivePostgresExport(t *testing.T) {
	db, dsn := liveDB(t)
	for _, s := range []string{
		"DROP TABLE IF EXISTS iamigrate_accounts",
		`CREATE TABLE iamigrate_accounts (
			id uuid PRIMARY KEY, mail text, active boolean, pw_hash bytea, pw_salt bytea, created_at timestamptz)`,
		`INSERT INTO iamigrate_accounts VALUES
			('0b6f7c1e-4a57-4a35-9d3c-6a3d9a4a7c11', 'jane@example.com', true,
			 '\xc3d1f0e8ea1e9ec8d2ca1d10a4fdb7ee8e7cf88d38b42bc7e3b33e8e1fc2a3d5', '\x0011223344', '2024-01-02T03:04:05Z'),
			('1b6f7c1e-4a57-4a35-9d3c-6a3d9a4a7c11', 'john@example.com', false, NULL, NULL, NULL)`,
	} {
		_, err := db.Exec(s)
		require.NoError(t, err, s)
	}
	t.Cleanup(func() { _, _ = db.Exec("DROP TABLE IF EXISTS iamigrate_accounts") })

	users := export(t, sqlsource.ExportOptions{
		Driver: postgres.Name, DSN: dsn,
		Query: "SELECT id, mail, active, pw_hash, pw_salt, created_at FROM iamigrate_accounts ORDER BY id",
		Mapping: mapping.Mapping{Fields: []mapping.FieldMapping{
			{Source: "id", CMF: "source_id"},
			{Source: "mail", CMF: "email"},
			{Source: "active", CMF: "blocked", Transform: "not"},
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

func TestLivePostgresTransactionIsReadOnlyAndRepeatableRead(t *testing.T) {
	db, dsn := liveDB(t)
	_, err := db.Exec("DROP TABLE IF EXISTS iamigrate_ro; CREATE TABLE iamigrate_ro (id text); INSERT INTO iamigrate_ro VALUES ('u1')")
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.Exec("DROP TABLE IF EXISTS iamigrate_ro") })

	_, err = sqlsource.New().Export(context.Background(), cmf.NewPlainWriter(io.Discard), sqlsource.ExportOptions{
		Driver: postgres.Name, DSN: dsn, Query: "DELETE FROM iamigrate_ro RETURNING id AS source_id",
	})
	require.ErrorContains(t, err, "read-only transaction")

	users := export(t, sqlsource.ExportOptions{
		Driver: postgres.Name, DSN: dsn,
		Query: "SELECT current_setting('transaction_isolation') AS source_id",
	})
	require.Equal(t, "repeatable read", users[0].SourceID)
}

// TLS is configured by the DSN alone: the test server has none, so asking
// for it fails, without the password in the error.
func TestLivePostgresTLSFromDSN(t *testing.T) {
	liveDB(t)
	_, err := sqlsource.New().Export(context.Background(), cmf.NewPlainWriter(io.Discard), sqlsource.ExportOptions{
		Driver: postgres.Name, DSN: "postgres://iamigrate:s3cretpassword@127.0.0.1:5432/iamigrate?sslmode=require", Query: "SELECT 1",
	})
	require.ErrorContains(t, err, "TLS")
	require.NotContains(t, err.Error(), "s3cretpassword")
}
