package ldapsource_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector/ldapsource"
	"github.com/stretchr/testify/require"
)

func TestCheck(t *testing.T) {
	ok := ldapsource.ExportOptions{URL: "ldaps://dir.example.com", BaseDN: "dc=example,dc=com", GroupsAs: ldapsource.GroupsAsNone}
	require.NoError(t, ok.Check())
	for name, c := range map[string]struct {
		change func(*ldapsource.ExportOptions)
		err    string
	}{
		"no URL":          {func(o *ldapsource.ExportOptions) { o.URL = "" }, "a URL"},
		"not LDAP":        {func(o *ldapsource.ExportOptions) { o.URL = "https://dir" }, "a URL"},
		"clear":           {func(o *ldapsource.ExportOptions) { o.URL = "ldap://dir" }, "travel in clear"},
		"StartTLS twice":  {func(o *ldapsource.ExportOptions) { o.StartTLS = true }, "only applies to ldap://"},
		"no base DN":      {func(o *ldapsource.ExportOptions) { o.BaseDN = "" }, "base DN"},
		"groups not said": {func(o *ldapsource.ExportOptions) { o.GroupsAs = "" }, "say what groups become"},
	} {
		t.Run(name, func(t *testing.T) {
			o := ok
			c.change(&o)
			require.ErrorContains(t, o.Check(), c.err)
		})
	}
	insecure := ok
	insecure.URL, insecure.Insecure = "ldap://dir", true
	require.NoError(t, insecure.Check())
}
