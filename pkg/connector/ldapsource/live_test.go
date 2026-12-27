package ldapsource_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/ldapsource"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// liveOptions reads the seeded directory of .docker/openldap, or skips.
func liveOptions(t *testing.T) ldapsource.ExportOptions {
	t.Helper()
	url, ca := os.Getenv("LDAPS_URL"), os.Getenv("LDAP_CA_FILE")
	if url == "" || ca == "" {
		t.Skip("skipping live LDAP test: LDAPS_URL/LDAP_CA_FILE not set")
	}
	return ldapsource.ExportOptions{
		URL: url, CAFile: ca, BindDN: "cn=reader,dc=example,dc=org", Password: "secretpw",
		BaseDN: "dc=example,dc=org", GroupsAs: ldapsource.GroupsAsOrganizations,
	}
}

func export(t *testing.T, opts ldapsource.ExportOptions) (map[string]cmf.User, *ldapsource.Connector) {
	t.Helper()
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	c := ldapsource.New()
	m, err := c.Export(context.Background(), w, opts)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	users := map[string]cmf.User{}
	for {
		u, err := r.ReadUser()
		if err == io.EOF {
			require.Equal(t, len(users), m.RecordCount, m.SkippedRecords)
			return users, c
		}
		require.NoError(t, err)
		users[u.Username] = u
	}
}

func TestLiveLDAPExport(t *testing.T) {
	users, c := export(t, liveOptions(t))
	require.Len(t, users, 605, "every page")

	ssha := users["ssha"]
	require.Regexp(t, "^[0-9a-f-]{36}$", ssha.SourceID, "the entryUUID")
	require.Equal(t, "ssha@example.org", ssha.Emails[0].Value)
	require.Equal(t, "ssha User", ssha.Profile.Name)
	require.Empty(t, ssha.AppMetadata)
	require.Equal(t, cmf.AlgLDAP, ssha.Password.Algorithm)
	require.Equal(t, cmf.AlgPBKDF2, users["pbkdf2"].Password.Algorithm)
	require.Equal(t, cmf.AlgArgon2, users["argon"].Password.Algorithm)
	require.False(t, users["crypt"].Password.Portable, "SHA-512 crypt can't be imported")
	require.Nil(t, users["nopassword"].Password)

	dir := c.Directory()
	names := map[string]string{}
	for _, o := range dir.Organizations {
		names[o.SourceID] = o.Name
	}
	groups := func(u string) []string {
		var out []string
		for _, m := range users[u].Memberships {
			out = append(out, names[m.Organization])
		}
		return out
	}
	require.Equal(t, []string{"staff"}, groups("ssha"))
	require.Equal(t, []string{"staff"}, groups("pbkdf2"), "DNs compare as the directory does")
	require.Equal(t, []string{"devs"}, groups("argon"))
}

func TestLiveLDAPRolesMappingAndStartTLS(t *testing.T) {
	opts := liveOptions(t)
	plain := os.Getenv("LDAP_URL")
	if plain == "" {
		t.Skip("LDAP_URL not set")
	}
	opts.URL, opts.StartTLS, opts.GroupsAs = plain, true, ldapsource.GroupsAsRoles
	opts.BaseDN, opts.GroupBaseDN = "ou=people,dc=example,dc=org", "ou=groups,dc=example,dc=org"
	opts.Filter = "(uid=ssha)"
	opts.Mapping = mapping.Mapping{Fields: []mapping.FieldMapping{
		{Source: "dn", CMF: "source_id"},
		{Source: "cn", CMF: "app_metadata.common_name"},
	}}
	users, c := export(t, opts)
	require.Len(t, users, 1)
	u := users["ssha"]
	require.Equal(t, "uid=ssha,ou=people,dc=example,dc=org", u.SourceID)
	require.Equal(t, map[string]any{"common_name": "ssha User"}, u.AppMetadata)
	require.Len(t, u.GlobalRoles, 1)
	require.Len(t, c.Directory().Roles, 2)
}

// The server's certificate is checked, and a wrong password is not echoed.
func TestLiveLDAPRefusals(t *testing.T) {
	opts := liveOptions(t)
	untrusted := opts
	untrusted.CAFile = ""
	_, err := ldapsource.New().Export(context.Background(), cmf.NewPlainWriter(io.Discard), untrusted)
	require.ErrorContains(t, err, "certificate")

	opts.Password = "not-the-password"
	_, err = ldapsource.New().Export(context.Background(), cmf.NewPlainWriter(io.Discard), opts)
	require.ErrorContains(t, err, "Invalid Credentials")
	require.NotContains(t, err.Error(), "not-the-password")
}
