package appsource_test

import (
	"context"
	"database/sql"
	"os"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	_ "github.com/cerberauth/iamigrate/pkg/connector/sqlsource/mysql"
	_ "github.com/cerberauth/iamigrate/pkg/connector/sqlsource/postgres"
	_ "github.com/cerberauth/iamigrate/pkg/connector/sqlsource/sqlserver"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// liveApps are the tables of each application as its own migrations create
// them on an engine, in the order they are dropped.
var liveApps = map[string]struct {
	drop    []string
	engines map[string][]string
}{
	"devise": {[]string{"users"}, map[string][]string{
		"postgres": {`CREATE TABLE users (id bigserial PRIMARY KEY, email varchar NOT NULL DEFAULT '', encrypted_password varchar NOT NULL DEFAULT '',
			confirmed_at timestamp(6), locked_at timestamp(6), created_at timestamp(6) NOT NULL, updated_at timestamp(6) NOT NULL)`,
			`CREATE UNIQUE INDEX ON users (email)`},
		"mysql": {`CREATE TABLE users (id bigint NOT NULL AUTO_INCREMENT PRIMARY KEY, email varchar(255) NOT NULL DEFAULT '' UNIQUE,
			encrypted_password varchar(255) NOT NULL DEFAULT '', confirmed_at datetime(6), locked_at datetime(6),
			created_at datetime(6) NOT NULL, updated_at datetime(6) NOT NULL)`},
	}},
	"laravel": {[]string{"users"}, map[string][]string{
		"postgres": {`CREATE TABLE users (id bigserial PRIMARY KEY, name varchar(255) NOT NULL, email varchar(255) NOT NULL UNIQUE,
			email_verified_at timestamp(0), password varchar(255) NOT NULL, remember_token varchar(100), created_at timestamp(0),
			updated_at timestamp(0), deleted_at timestamp(0))`},
		"mysql": {`CREATE TABLE users (id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, name varchar(255) NOT NULL,
			email varchar(255) NOT NULL UNIQUE, email_verified_at timestamp NULL, password varchar(255) NOT NULL,
			remember_token varchar(100), created_at timestamp NULL, updated_at timestamp NULL, deleted_at timestamp NULL)`},
		"sqlserver": {`CREATE TABLE users (id bigint IDENTITY PRIMARY KEY, name nvarchar(255) NOT NULL, email nvarchar(255) NOT NULL UNIQUE,
			email_verified_at datetime, password nvarchar(255) NOT NULL, remember_token nvarchar(100), created_at datetime,
			updated_at datetime, deleted_at datetime)`},
	}},
}

func testLiveTargets(t *testing.T, engine, driver, env string) {
	dsn := os.Getenv(env)
	if dsn == "" {
		t.Skipf("skipping live %s test: %s not set", engine, env)
	}
	db, err := sql.Open(driver, dsn)
	require.NoError(t, err)
	defer db.Close()
	was := testDriver
	testDriver = engine
	defer func() { testDriver = was }()
	t.Run("edges", func(t *testing.T) { testLiveEdges(t, engine, dsn, db) })
	for app, tables := range liveApps {
		if tables.engines[engine] == nil {
			continue
		}
		t.Run(app, func(t *testing.T) {
			drop := func() {
				for _, table := range tables.drop {
					_, err := db.Exec("DROP TABLE IF EXISTS " + appsource.Dialect{Driver: engine}.Table(table))
					require.NoError(t, err)
				}
			}
			drop()
			defer drop()
			for _, s := range tables.engines[engine] {
				_, err := db.Exec(s)
				require.NoError(t, err, s)
			}
			liveRoundTrip(t, app, dsn)
		})
	}
}

// liveEdgeTable is a users table holding short passwords or not, as each
// engine wants it.
func liveEdgeTable(engine, password string) string {
	id := map[string]string{"postgres": "bigserial PRIMARY KEY", "mysql": "bigint NOT NULL AUTO_INCREMENT PRIMARY KEY", "sqlserver": "bigint IDENTITY PRIMARY KEY"}[engine]
	return "CREATE TABLE users (id " + id + ", email varchar(255) NOT NULL UNIQUE, encrypted_password " + password + " NOT NULL, plan_name varchar(20))"
}

// testLiveEdges checks what depends on how each engine compares and stores
// values.
func testLiveEdges(t *testing.T, engine, dsn string, db *sql.DB) {
	exec := func(statements ...string) {
		for _, s := range statements {
			_, err := db.Exec(s)
			require.NoError(t, err, s)
		}
	}
	read := func(query string) (v string) {
		require.NoError(t, db.QueryRow(query).Scan(&v), query)
		return v
	}
	exec("DROP TABLE IF EXISTS users", liveEdgeTable(engine, "varchar(255)"),
		"INSERT INTO users (email, encrypted_password) VALUES ('jos\u00e9@example.com', 'his')",
		"INSERT INTO users (email, encrypted_password) VALUES ('Case@Example.com', 'hers')")
	defer exec("DROP TABLE users")

	// MySQL holds "e" and "\u00e9" to be equal: they are two people's emails.
	jose := person("1", "jose@example.com", hashed(t, bcryptPassword), func(u *cmf.User) { u.AppMetadata = map[string]any{"plan": 5} })
	m := mapping.Mapping{TargetFields: []mapping.TargetField{{CMF: "app_metadata.plan", Target: "columns.plan_name"}}}
	report := importInto(t, "devise", dsn, m, true, jose)
	assert.Empty(t, report.Upserted)
	assert.Equal(t, "his", read("SELECT encrypted_password FROM users WHERE id = 1"))
	if engine == "mysql" {
		require.Len(t, report.Failed, 1)
		assert.Equal(t, []string{"1"}, rollback(t, "devise", dsn, false, connector.DeleteRequest{User: jose}).NotFound)
	} else {
		require.Empty(t, report.Failed)
		assert.Equal(t, "5", read("SELECT plan_name FROM users WHERE email = 'jose@example.com'"))
	}

	report = importInto(t, "devise", dsn, mapping.Mapping{}, false, person("2", "case@example.com"))
	require.Len(t, report.Failed, 1)
	assert.Equal(t, appsource.UserExistsCode, report.Failed[0].Code)

	// A hash its column has no room for is refused, and not quoted.
	exec("DROP TABLE users", liveEdgeTable(engine, "varchar(40)"))
	if engine == "mysql" {
		dsn += "?sql_mode=''"
	}
	report = importInto(t, "devise", dsn, mapping.Mapping{}, false, jose)
	require.Len(t, report.Failed, 1)
	assert.NotContains(t, report.Failed[0].Message, bcryptPassword[:12])
	assert.Equal(t, "0", read("SELECT COUNT(*) FROM users"))
}

// liveRoundTrip imports users, updates and reads them back, and deletes them.
func liveRoundTrip(t *testing.T, app, dsn string) {
	authorities := func(u *cmf.User) { u.AppMetadata = map[string]any{"authorities": "ROLE_USER"} }
	all := []cmf.User{
		person("0b6f7c1e-4a57-4a35-9d3c-6a3d9a4a7c11", "jane@example.com", hashed(t, bcryptPassword), linked("google", "42"), authorities),
		person("1b6f7c1e-4a57-4a35-9d3c-6a3d9a4a7c11", "john@example.com", blocked, authorities),
	}
	m := mapping.Mapping{Providers: map[string]string{"google": "google"}}
	report := importInto(t, app, dsn, m, false, all...)
	require.Empty(t, report.Failed)
	assert.Equal(t, []string{all[1].SourceID}, report.RequiresPasswordReset)
	again := importInto(t, app, dsn, m, false, all...)
	require.Len(t, again.Failed, 2)
	assert.Equal(t, appsource.UserExistsCode, again.Failed[0].Code)
	again = importInto(t, app, dsn, m, true, all...)
	require.Empty(t, again.Failed)
	assert.Equal(t, report.TargetIDs, again.TargetIDs)

	diff, err := target(t, app, dsn).Verify(context.Background(), users(t, all...))
	require.NoError(t, err)
	assert.Equal(t, 2, diff.TargetCount)
	assert.Empty(t, diff.AttributeDrift)

	if _, err := appsource.New(app); err == nil {
		_, exported := export(t, app, dsn, appsource.ExportOptions{})
		require.Len(t, exported, 2)
		assertPassword(t, exported[report.TargetIDs[all[0].SourceID]], "password")
	}
	reqs := make([]connector.DeleteRequest, len(all))
	for i, u := range all {
		reqs[i] = connector.DeleteRequest{User: u, TargetID: report.TargetIDs[u.SourceID]}
	}
	done := rollback(t, app, dsn, false, reqs...)
	assert.Empty(t, done.Failed)
	assert.Len(t, done.Deleted, 2)
}

func TestLiveTargetPostgres(t *testing.T) { testLiveTargets(t, "postgres", "pgx", "POSTGRES_DSN") }

func TestLiveTargetMySQL(t *testing.T) { testLiveTargets(t, "mysql", "mysql", "MYSQL_DSN") }

func TestLiveTargetSQLServer(t *testing.T) {
	testLiveTargets(t, "sqlserver", "sqlserver", "SQLSERVER_DSN")
}
