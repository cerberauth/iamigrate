package sqlserver

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	"github.com/stretchr/testify/require"
)

// fakeServer is a database/sql driver answering the snapshot isolation state
// of its database, or err, and recording the isolation level asked for.
type fakeServer struct {
	state     int64
	err       error
	isolation sql.IsolationLevel
}

func (f *fakeServer) Connect(context.Context) (driver.Conn, error) { return f, nil }
func (f *fakeServer) Driver() driver.Driver                        { return nil }
func (f *fakeServer) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("not prepared") }
func (f *fakeServer) Close() error                                 { return nil }
func (f *fakeServer) Begin() (driver.Tx, error)                    { return nil, errors.New("not used") }
func (f *fakeServer) Commit() error                                { return nil }
func (f *fakeServer) Rollback() error                              { return nil }

func (f *fakeServer) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	f.isolation = sql.IsolationLevel(opts.Isolation)
	return f, nil
}

func (f *fakeServer) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &stateRow{state: f.state}, f.err
}

type stateRow struct {
	state int64
	read  bool
}

func (*stateRow) Columns() []string { return []string{"snapshot_isolation_state"} }
func (*stateRow) Close() error      { return nil }
func (r *stateRow) Next(dest []driver.Value) error {
	if r.read {
		return io.EOF
	}
	r.read, dest[0] = true, r.state
	return nil
}

func TestBegin(t *testing.T) {
	refused := errors.New("refused")
	for name, c := range map[string]struct {
		server fakeServer
		want   sql.IsolationLevel
	}{
		"snapshot isolation on":         {fakeServer{state: 1}, sql.LevelSnapshot},
		"snapshot isolation off":        {fakeServer{state: 0}, sql.LevelDefault},
		"snapshot isolation in transit": {fakeServer{state: 3}, sql.LevelDefault},
		"state refused":                 {fakeServer{err: refused}, sql.LevelDefault},
	} {
		t.Run(name, func(t *testing.T) {
			db := sql.OpenDB(&c.server)
			defer db.Close()
			conn, err := db.Conn(t.Context())
			require.NoError(t, err)
			defer conn.Close()
			tx, err := begin(t.Context(), conn)
			if c.server.err != nil {
				require.ErrorIs(t, err, refused)
				return
			}
			require.NoError(t, err)
			require.NoError(t, tx.Rollback())
			require.Equal(t, c.want, c.server.isolation)
		})
	}
}

func TestBinaryColumns(t *testing.T) {
	engine, err := sqlsource.Lookup(Name)
	require.NoError(t, err)
	for _, typeName := range []string{"BINARY", "VARBINARY", "IMAGE"} {
		require.True(t, engine.Binary(typeName), typeName)
	}
	require.False(t, engine.Binary("NVARCHAR"))
}
