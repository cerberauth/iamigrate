package ldaptest_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector/ldapsource/ldaptest"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
)

func TestServer(t *testing.T) {
	s := &ldaptest.Server{BindDN: "cn=reader", Password: "pw", PageSize: 1, Results: map[string][]ldaptest.Entry{
		"(uid=a)": {{DN: "uid=a", Attributes: map[string][]string{"mail": {"a@example.com", "b@example.com"}}}, {DN: "uid=a,ou=2"}},
	}}
	s.Start(t)
	conn, err := ldap.DialURL(s.URL)
	require.NoError(t, err)
	defer conn.Close()
	require.True(t, ldap.IsErrorWithCode(conn.Bind("cn=reader", "wrong"), ldap.LDAPResultInvalidCredentials))
	require.NoError(t, conn.Bind("cn=reader", "pw"))

	search := func(filter string) *ldap.SearchRequest {
		return ldap.NewSearchRequest("", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, nil, nil)
	}
	res, err := conn.SearchWithPaging(search("(uid=a)"), 10)
	require.NoError(t, err)
	require.Len(t, res.Entries, 2, "both pages")
	require.Equal(t, []string{"a@example.com", "b@example.com"}, res.Entries[0].GetAttributeValues("mail"))
	_, err = conn.Search(search("(uid=other)"))
	require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform))
}
