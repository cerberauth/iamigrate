package appsource_test

import (
	"context"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/internal/hookstest"
	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/reconcile"
	"github.com/cerberauth/iamigrate/pkg/strategy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const djangoTable = `CREATE TABLE auth_user (id INTEGER PRIMARY KEY, password TEXT NOT NULL, last_login TEXT, is_superuser BOOLEAN NOT NULL,
	username TEXT NOT NULL UNIQUE, first_name TEXT NOT NULL, last_name TEXT NOT NULL, email TEXT NOT NULL, is_staff BOOLEAN NOT NULL,
	is_active BOOLEAN NOT NULL, date_joined TEXT NOT NULL)`

func named(username string, emails ...string) func(*cmf.User) {
	return func(u *cmf.User) {
		u.Username, u.Emails = username, nil
		for _, e := range emails {
			u.Emails = append(u.Emails, cmf.Contact{Value: e})
		}
	}
}

func aspnetRow(id, name, email, rest string) string {
	return `INSERT INTO "AspNetUsers" ("Id", "UserName", "NormalizedUserName", "Email", "NormalizedEmail", "PasswordHash", "PhoneNumber",
		"EmailConfirmed", "PhoneNumberConfirmed", "LockoutEnd", "LockoutEnabled", "TwoFactorEnabled", "AccessFailedCount")
		VALUES ('` + id + `', '` + name + `', '` + strings.ToUpper(name) + `', '` + email + `', '` + strings.ToUpper(email) + `', 'hers', '+33612345678', ` + rest + `, 1, 0, 0)`
}

func TestASPNETIdentityUpsert(t *testing.T) {
	path := newDB(t, aspnetTables, aspnetRow("j", "jane", "jane@example.com", `1, 1, '9999-12-31 00:00:00+00:00'`))
	report := importInto(t, "aspnet-identity", path, mapping.Mapping{}, true, person("1", "", named("jane")))
	require.Empty(t, report.Failed)
	assert.Equal(t, "jane@example.com|JANE@EXAMPLE.COM|+33612345678|1|1|9999-12-31 00:00:00+00:00|hers", value(t, path,
		`SELECT "Email" || '|' || "NormalizedEmail" || '|' || "PhoneNumber" || '|' || "EmailConfirmed" || '|' || "PhoneNumberConfirmed" || '|' || "LockoutEnd" || '|' || "PasswordHash" FROM "AspNetUsers"`))

	// A new number isn't confirmed because the former one was.
	importInto(t, "aspnet-identity", path, mapping.Mapping{}, true, person("1", "", named("jane"), func(u *cmf.User) {
		u.Phones = []cmf.Contact{{Value: "+33687654321"}}
	}))
	assert.Equal(t, "+33687654321|0", value(t, path, `SELECT "PhoneNumber" || '|' || "PhoneNumberConfirmed" FROM "AspNetUsers"`))
}

// UserManager.FindByEmailAsync throws when two users have the same email:
// neither could reset their password.
func TestASPNETIdentityEmailOfSomeoneElse(t *testing.T) {
	path := newDB(t, aspnetTables, aspnetRow("j", "jane", "jane@example.com", "1, 1, NULL"))
	report := importInto(t, "aspnet-identity", path, mapping.Mapping{}, false, person("1", "", named("other", "Jane@example.com")))
	assert.Contains(t, failure(t, report).Message, "that of the user j")
	assert.Equal(t, "1", value(t, path, `SELECT COUNT(*) FROM "AspNetUsers"`))
}

// ToUpperInvariant leaves the dotless i as it is: "admın" isn't "admin".
func TestASPNETIdentityDotlessI(t *testing.T) {
	path := newDB(t, aspnetTables, aspnetRow("a", "admin", "admin@example.com", "1, 1, NULL"))
	report := importInto(t, "aspnet-identity", path, mapping.Mapping{}, true, person("1", "", named("admın"), hashed(t, pbkdf2Hash())))
	assert.Empty(t, report.Upserted)
	assert.Equal(t, "hers", value(t, path, `SELECT "PasswordHash" FROM "AspNetUsers" WHERE "Id" = 'a'`))
	assert.Equal(t, "ADMıN", value(t, path, `SELECT "NormalizedUserName" FROM "AspNetUsers" WHERE "Id" = '1'`))
}

func TestFrameworksVerifyLookupIdentifier(t *testing.T) {
	d, _ := hookstest.Dispatcher(t, 10, func(_, key string, _ map[string]any) any { return map[string]any{"identifier": key} }, "")
	m := mapping.Mapping{Strategies: map[string]mapping.StrategyRef{strategy.VerifyLookup: {Handler: "h"}}}
	ctx := reconcile.WithOptions(hooks.WithDispatcher(context.Background(), d), reconcile.Options{Mapping: m})
	path := newDB(t, aspnetTables, aspnetRow("j", "jane", "jane@example.com", "1, 1, NULL"))
	diff, err := target(t, "aspnet-identity", path).Verify(ctx, users(t, person("jane", "jane@example.com"), person("nobody", "jane@example.com")))
	require.NoError(t, err)
	assert.Equal(t, []string{"nobody"}, diff.MissingInTarget)
	assert.Empty(t, diff.AttributeDrift)
}

func TestDjangoUpsert(t *testing.T) {
	path := newDB(t, djangoTable, `INSERT INTO auth_user VALUES (1, 'hers', NULL, FALSE, 'jane', 'Jane', 'Doe', 'jane@example.com', FALSE, FALSE, '2020-01-01')`)
	report := importInto(t, "django", path, mapping.Mapping{}, true, person("a", "", named("jane")))
	require.Empty(t, report.Failed)
	assert.Equal(t, "hers|Jane|Doe|jane@example.com|0", value(t, path,
		"SELECT password || '|' || first_name || '|' || last_name || '|' || email || '|' || is_active FROM auth_user"))
}

// Django's sign-in form normalizes usernames, and its password column holds
// 128 characters.
func TestDjangoLimits(t *testing.T) {
	path := newDB(t, djangoTable)
	require.Empty(t, importInto(t, "django", path, mapping.Mapping{}, false, person("a", "", named("ﬁona"))).Failed)
	assert.Equal(t, "fiona", value(t, path, "SELECT username FROM auth_user"))
	refused(t, "django", path, func(*cmf.User) {}, scryptPHC(t, strings.Repeat("s", 64), 64))
}

func TestSpringSecurityUpsert(t *testing.T) {
	path := newDB(t, `CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT NOT NULL, enabled BOOLEAN NOT NULL)`,
		`CREATE TABLE authorities (username TEXT NOT NULL, authority TEXT NOT NULL)`,
		`INSERT INTO users VALUES ('jane', '{bcrypt}!', FALSE)`)
	report := importInto(t, "spring-security", path, mapping.Mapping{}, true, person("a", "", named("jane"), authorities("ROLE_USER")))
	require.Empty(t, report.Failed)
	assert.Equal(t, "0", value(t, path, "SELECT enabled FROM users"))
	assert.Equal(t, []string{"a"}, report.RequiresPasswordReset)

	// SCryptPasswordEncoder takes no cost of 1.
	refused(t, "spring-security", path, authorities("ROLE_USER"), strings.Replace(scryptPHC(t, "salt", 32), "ln=10", "ln=0", 1))
}

// Whoever took someone's email for a username isn't that person.
func TestUsernameThatIsSomeoneElsesEmail(t *testing.T) {
	path := newDB(t, djangoTable, `INSERT INTO auth_user VALUES (1, 'hers', NULL, FALSE, 'jane@example.com', '', '', 'jane@example.com', FALSE, TRUE, '2020-01-01')`)
	thief := person("a", "", named("jane@example.com", "thief@example.com"), hashed(t, bcryptPassword))
	assert.Contains(t, failure(t, importInto(t, "django", path, mapping.Mapping{}, true, thief)).Message, "not theirs")
	assert.Equal(t, "hers", value(t, path, "SELECT password FROM auth_user"))
	jane := person("b", "", named("jane@example.com"), hashed(t, bcryptPassword))
	assert.Empty(t, importInto(t, "django", path, mapping.Mapping{}, true, jane).Failed)
}
