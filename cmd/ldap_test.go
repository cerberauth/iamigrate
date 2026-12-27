package cmd

import (
	"path/filepath"
	"testing"

	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/ldapsource"
	"github.com/cerberauth/iamigrate/pkg/connector/ldapsource/ldaptest"
	"github.com/stretchr/testify/require"
)

func TestExportLDAP(t *testing.T) {
	s := &ldaptest.Server{BindDN: "cn=reader", Password: "from-the-environment", Results: map[string][]ldaptest.Entry{
		"(uid=*)":                     {{DN: "uid=ada", Attributes: map[string][]string{"uid": {"ada"}, "entryUUID": {"1"}, "memberOf": {"cn=staff"}}}},
		ldapsource.DefaultGroupFilter: {{DN: "cn=staff", Attributes: map[string][]string{"cn": {"staff"}, "entryUUID": {"g"}}}},
	}}
	s.Start(t)
	t.Setenv(envLDAPPassword, s.Password)
	out := t.TempDir()
	_, _, err := runRootCmd(t, "export", "--source", "ldap", "--url", s.URL, "--insecure", "--bind-dn", s.BindDN,
		"--base-dn", "dc=example", "--filter", "(uid=*)", "--groups-as", "roles", "--out", out)
	require.NoError(t, err)
	r, err := cmf.OpenFile(t.Context(), filepath.Join(out, "users.cmf.jsonl.gz"))
	require.NoError(t, err)
	defer r.Close()
	u, err := r.ReadUser()
	require.NoError(t, err)
	require.Equal(t, "ada", u.Username)
	require.Equal(t, []string{"g"}, u.GlobalRoles)
	dir, err := connector.ReadDirectory(t.Context(), out)
	require.NoError(t, err)
	require.Equal(t, "staff", dir.Roles[0].Name)
}

func TestExportLDAPFlagErrors(t *testing.T) {
	_, _, err := runRootCmd(t, "export", "--source", "ldap", "--url", "ldap://dir", "--base-dn", "dc=example", "--groups-as", "none", "--out", t.TempDir())
	require.ErrorContains(t, err, "travel in clear")
	_, _, err = runRootCmd(t, "export", "--source", "kratos", "--base-dn", "dc=example", "--out", t.TempDir())
	require.ErrorContains(t, err, "only apply to --source ldap")
}

func TestJobSourceLDAP(t *testing.T) {
	t.Setenv(envLDAPPassword, "pw")
	params := map[string]string{
		jobs.ParamSource: ldapsource.Name, paramURL: "ldap://dir", paramBaseDN: "dc=example", paramBindDN: "cn=reader",
		paramStartTLS: paramTrue, paramGroupsAs: ldapsource.GroupsAsRoles, paramFilter: "(uid=*)",
	}
	src, opts, err := jobSource(&jobs.Job{Params: params})
	require.NoError(t, err)
	require.Equal(t, ldapsource.Name, src.Name())
	require.Equal(t, ldapsource.ExportOptions{
		URL: "ldap://dir", StartTLS: true, BindDN: "cn=reader", Password: "pw", BaseDN: "dc=example", Filter: "(uid=*)", GroupsAs: ldapsource.GroupsAsRoles,
	}, opts)
	delete(params, paramGroupsAs)
	_, _, err = jobSource(&jobs.Job{Params: params})
	require.ErrorContains(t, err, "say what groups become")
}
