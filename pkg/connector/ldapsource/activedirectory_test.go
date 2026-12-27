package ldapsource_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/ldapsource"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
)

// recordedSearch answers each search with the entries recorded for its filter
// in testdata/activedirectory.json.
func recordedSearch(t *testing.T) func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
	t.Helper()
	b, err := os.ReadFile("testdata/activedirectory.json")
	require.NoError(t, err)
	var recorded map[string][]struct {
		DN         string              `json:"dn"`
		Attributes map[string][]string `json:"attributes"`
	}
	require.NoError(t, json.Unmarshal(b, &recorded))
	return func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		entries, ok := recorded[req.Filter]
		require.True(t, ok, "unrecorded search %s", req.Filter)
		res := &ldap.SearchResult{}
		for _, e := range entries {
			entry := &ldap.Entry{DN: e.DN}
			for name, values := range e.Attributes {
				a := &ldap.EntryAttribute{Name: name}
				for _, v := range values {
					raw := []byte(v)
					if encoded, ok := strings.CutPrefix(v, "base64:"); ok {
						raw, err = base64.StdEncoding.DecodeString(encoded)
						require.NoError(t, err)
					}
					a.ByteValues = append(a.ByteValues, raw)
					a.Values = append(a.Values, string(raw))
				}
				entry.Attributes = append(entry.Attributes, a)
			}
			res.Entries = append(res.Entries, entry)
		}
		return res, nil
	}
}

func TestActiveDirectoryExport(t *testing.T) {
	c := ldapsource.NewActiveDirectory()
	ldapsource.Recorded(c, recordedSearch(t))
	require.Equal(t, "activedirectory", c.Name())

	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	manifest, err := c.Export(context.Background(), w, ldapsource.ExportOptions{
		URL: "ldaps://dc.corp.example", BaseDN: "DC=corp,DC=example", GroupsAs: ldapsource.GroupsAsOrganizations,
	})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	users := map[string]cmf.User{}
	for {
		u, err := r.ReadUser()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		users[u.Username] = u
	}
	require.Len(t, users, 3)

	ada := users["ada"]
	require.Equal(t, "6b3941be-3456-4c78-92ab-cdef12345678", ada.SourceID, "objectGUID, as Windows writes it")
	require.Equal(t, []cmf.Contact{{Value: "ada@example.com", Verified: true, Primary: true}}, ada.Emails)
	require.Equal(t, map[string]any{"user_principal_name": "ada@corp.local"}, ada.AppMetadata)
	require.Equal(t, "+12025550142", ada.Phones[0].Value)
	require.False(t, ada.Blocked)
	require.Nil(t, ada.Password)
	require.Equal(t, "activedirectory", ada.Provenance.SourceConnector)
	require.Len(t, ada.Memberships, 2, "nested groups included")

	require.Equal(t, "bob@example.com", users["bob"].Emails[0].Value, "the principal name, having no mail")
	require.True(t, users["bob"].Blocked, "disabled")
	require.True(t, users["eve"].Blocked, "locked out")
	require.Empty(t, users["eve"].AppMetadata)

	require.Len(t, manifest.RequiresPasswordReset, 3)
	require.Equal(t, "All Staff", c.Directory().Organizations[0].Name)
}
