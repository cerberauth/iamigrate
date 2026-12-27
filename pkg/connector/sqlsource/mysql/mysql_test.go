package mysql

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	"github.com/stretchr/testify/require"
)

// fakeServer is a database/sql driver recording what it is sent, failing the
// statement fail.
type fakeServer struct {
	sent []string
	fail string
}

func (f *fakeServer) Connect(context.Context) (driver.Conn, error) { return f, nil }
func (f *fakeServer) Driver() driver.Driver                        { return nil }
func (f *fakeServer) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("not prepared") }
func (f *fakeServer) Close() error                                 { return nil }
func (f *fakeServer) Begin() (driver.Tx, error)                    { return nil, errors.New("not used") }

func (f *fakeServer) send(s string) error {
	f.sent = append(f.sent, s)
	if s == f.fail {
		return errors.New("refused")
	}
	return nil
}

func (f *fakeServer) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if !opts.ReadOnly {
		return nil, errors.New("not read-only")
	}
	return f, f.send("begin")
}

func (f *fakeServer) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	return driver.ResultNoRows, f.send(q)
}
func (f *fakeServer) Commit() error   { return f.send("commit") }
func (f *fakeServer) Rollback() error { return f.send("rollback") }

const (
	isolation = "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ"
	timeout   = "SET SESSION net_write_timeout = 600"
	snapshot  = "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY"
)

func TestBegin(t *testing.T) {
	engine, err := sqlsource.Lookup(Name)
	require.NoError(t, err)
	for name, c := range map[string]struct {
		fail string
		sent []string
	}{
		"a consistent snapshot": {"", []string{isolation, timeout, "begin", snapshot, "rollback"}},
		"settings refused":      {isolation, []string{isolation}},
		"transaction refused":   {"begin", []string{isolation, timeout, "begin"}},
		"snapshot refused":      {snapshot, []string{isolation, timeout, "begin", snapshot, "rollback"}},
	} {
		t.Run(name, func(t *testing.T) {
			server := &fakeServer{fail: c.fail}
			db := sql.OpenDB(server)
			defer db.Close()
			conn, err := db.Conn(t.Context())
			require.NoError(t, err)
			defer conn.Close()
			tx, err := engine.Begin(t.Context(), conn)
			if c.fail == "" {
				require.NoError(t, err)
				require.NoError(t, tx.Rollback())
			} else {
				require.ErrorContains(t, err, "refused")
			}
			require.Equal(t, c.sent, server.sent)
		})
	}
}

func TestColumns(t *testing.T) {
	engine, err := sqlsource.Lookup(Name)
	require.NoError(t, err)
	for _, typeName := range []string{"BINARY", "VARBINARY", "TINYBLOB", "BLOB", "MEDIUMBLOB", "LONGBLOB"} {
		require.True(t, engine.Binary(typeName), typeName)
	}
	require.False(t, engine.Binary("TEXT"))

	require.Equal(t, uint64(1), engine.Value("BIT", []byte{1}))
	require.Equal(t, uint64(0x0102), engine.Value("BIT", []byte{1, 2}))
	require.Equal(t, []byte{1}, engine.Value("BLOB", []byte{1}))
	require.Nil(t, engine.Value("BIT", nil))
}

func TestOpen(t *testing.T) {
	engine, err := sqlsource.Lookup(Name)
	require.NoError(t, err)
	db, err := engine.Open("app:pw@tcp(127.0.0.1:3306)/app?tls=true")
	require.NoError(t, err)
	require.NoError(t, db.Close())
}
