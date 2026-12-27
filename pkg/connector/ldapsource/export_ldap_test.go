package ldapsource_test

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/ldapsource"
	"github.com/cerberauth/iamigrate/pkg/connector/ldapsource/ldaptest"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// directory serves three users, a page each, and a group of each kind.
func directory(t *testing.T) (*ldaptest.Server, ldapsource.ExportOptions) {
	t.Helper()
	s := &ldaptest.Server{BindDN: "cn=reader", Password: "secretpw", PageSize: 1, Results: map[string][]ldaptest.Entry{
		ldapsource.DefaultFilter: {
			{DN: "uid=ada,ou=people,dc=example", Attributes: map[string][]string{
				"entryUUID": {"id-ada"}, "uid": {"ada"}, "cn": {"Ada L"}, "displayName": {"Ada Lovelace"}, "givenName": {"Ada"}, "sn": {"Lovelace"},
				"mail": {"ada@example.com", "second@example.com"}, "telephoneNumber": {"+12025550142"}, "mobile": {"+12025550143"},
				"userPassword": {"{SSHA}MTIzNDU2Nzg5MDEyMzQ1Njc4OTBzYWx0"}, "gidNumber": {"500"},
			}},
			{DN: "uid=bob,ou=people,dc=example", Attributes: map[string][]string{
				"nsUniqueId": {"id-bob"}, "uid": {"bob"}, "cn": {"Bob"}, "nsAccountLock": {"TRUE"}, "userPassword": {"cleartext"},
				"memberOf": {"CN=Staff, OU=groups,DC=example", "cn=unknown,dc=example"},
			}},
			{DN: "uid=eve,ou=people,dc=example", Attributes: map[string][]string{
				"uid": {"eve"}, "pwdAccountLockedTime": {"000001010000Z"}, "userPassword": {"{CRYPT}$6$salt$hash"},
			}},
		},
		ldapsource.DefaultGroupFilter: {
			{DN: "cn=staff,ou=groups,dc=example", Attributes: map[string][]string{
				"entryUUID": {"g-staff"}, "cn": {"staff"}, "description": {"Everyone"}, "member": {"UID=ada, OU=people,DC=example"},
			}},
			{DN: "cn=devs,ou=groups,dc=example", Attributes: map[string][]string{"entryUUID": {"g-devs"}, "cn": {"devs"}, "memberUid": {"eve"}}},
			{DN: "cn=ada,ou=groups,dc=example", Attributes: map[string][]string{"entryUUID": {"g-ada"}, "gidNumber": {"500"}}},
		},
	}}
	s.Start(t)
	return s, ldapsource.ExportOptions{
		URL: s.URL, Insecure: true, BindDN: s.BindDN, Password: s.Password, BaseDN: "dc=example", GroupsAs: ldapsource.GroupsAsOrganizations,
	}
}

func TestExport(t *testing.T) {
	_, opts := directory(t)
	users, c := export(t, opts)
	require.Len(t, users, 3)

	ada := users["ada"]
	require.Equal(t, "id-ada", ada.SourceID)
	require.Equal(t, "ada@example.com", ada.Emails[0].Value)
	require.Equal(t, []cmf.Contact{{Value: "+12025550142", Primary: true}, {Value: "+12025550143"}}, ada.Phones)
	require.Equal(t, cmf.Profile{GivenName: "Ada", FamilyName: "Lovelace", Name: "Ada Lovelace"}, ada.Profile)
	require.True(t, ada.Password.Portable)
	require.Empty(t, ada.AppMetadata)
	require.False(t, ada.Blocked)
	require.Equal(t, []cmf.Membership{{Organization: "g-ada"}, {Organization: "g-staff"}}, ada.Memberships, "by member DN and primary group")

	bob := users["bob"]
	require.Equal(t, "id-bob", bob.SourceID)
	require.Equal(t, "Bob", bob.Profile.Name)
	require.True(t, bob.Blocked)
	require.Nil(t, bob.Password, "a cleartext password is never exported")
	require.Equal(t, []cmf.Membership{{Organization: "g-staff"}}, bob.Memberships, "by memberOf")

	eve := users["eve"]
	require.Equal(t, "uid=eve,ou=people,dc=example", eve.SourceID, "the DN, having no ID")
	require.True(t, eve.Blocked)
	require.False(t, eve.Password.Portable)
	require.Equal(t, []cmf.Membership{{Organization: "g-devs"}}, eve.Memberships, "by memberUid")

	require.Equal(t, []cmf.Organization{
		{SourceID: "g-staff", Name: "staff", DisplayName: "staff", Metadata: map[string]any{"description": "Everyone"}},
		{SourceID: "g-devs", Name: "devs", DisplayName: "devs"},
		{SourceID: "g-ada", Name: "cn=ada,ou=groups,dc=example", DisplayName: "cn=ada,ou=groups,dc=example"},
	}, c.Directory().Organizations)
}

func TestExportRolesAndMapping(t *testing.T) {
	_, opts := directory(t)
	opts.GroupsAs = ldapsource.GroupsAsRoles
	opts.Mapping = mapping.Mapping{Fields: []mapping.FieldMapping{
		{Source: "dn", CMF: "source_id"}, {Source: "mail.1", CMF: "email"}, {Source: "cn", CMF: "app_metadata.common_name"},
	}}
	users, c := export(t, opts)
	ada := users["ada"]
	require.Equal(t, "uid=ada,ou=people,dc=example", ada.SourceID)
	require.Equal(t, "second@example.com", ada.Emails[0].Value)
	require.Equal(t, map[string]any{"common_name": "Ada L"}, ada.AppMetadata)
	require.Equal(t, []string{"g-ada", "g-staff"}, ada.GlobalRoles)
	require.Len(t, c.Directory().Roles, 3)

	opts.GroupsAs = ldapsource.GroupsAsNone
	users, c = export(t, opts)
	require.Nil(t, c.Directory())
	require.Empty(t, users["ada"].GlobalRoles)
}

func TestExportRefusals(t *testing.T) {
	notPEM := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(notPEM, []byte("nothing"), 0o600))
	_, ok := directory(t)
	for name, c := range map[string]struct {
		change func(*ldapsource.ExportOptions)
		err    string
	}{
		"wrong password":  {func(o *ldapsource.ExportOptions) { o.Password = "not-the-password" }, "Invalid Credentials"},
		"unknown search":  {func(o *ldapsource.ExportOptions) { o.Filter = "(uid=nobody)" }, "Unwilling To Perform"},
		"unknown groups":  {func(o *ldapsource.ExportOptions) { o.GroupFilter, o.GroupBaseDN = "(cn=no)", "ou=groups" }, "reading groups"},
		"no such CA file": {func(o *ldapsource.ExportOptions) { o.CAFile = notPEM + ".missing" }, "reading the CA file"},
		"CA not PEM":      {func(o *ldapsource.ExportOptions) { o.CAFile = notPEM }, "no PEM certificate"},
		"no StartTLS":     {func(o *ldapsource.ExportOptions) { o.StartTLS = true }, "StartTLS"},
		"unreachable":     {func(o *ldapsource.ExportOptions) { o.URL = "ldap://127.0.0.1:1" }, "connecting"},
		"options":         {func(o *ldapsource.ExportOptions) { o.BaseDN = "" }, "base DN"},
	} {
		t.Run(name, func(t *testing.T) {
			o := ok
			c.change(&o)
			_, err := ldapsource.New().Export(t.Context(), cmf.NewPlainWriter(io.Discard), o)
			require.ErrorContains(t, err, c.err)
			require.NotContains(t, err.Error(), "not-the-password")
		})
	}
	_, err := ldapsource.New().Export(t.Context(), cmf.NewPlainWriter(io.Discard), nil)
	require.ErrorContains(t, err, "requires ldapsource.ExportOptions")
}
