package cmf_test

import (
	"strings"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/stretchr/testify/require"
)

func TestValidateLinkedIdentities(t *testing.T) {
	email := []cmf.Contact{{Value: "a@example.com"}}
	for name, c := range map[string]struct {
		linked cmf.LinkedIdentity
		valid  bool
	}{
		"local with an email":       {cmf.LinkedIdentity{Kind: cmf.LinkLocal, Emails: email}, true},
		"local with a username":     {cmf.LinkedIdentity{Kind: cmf.LinkLocal, Username: "a"}, true},
		"local with no identifier":  {cmf.LinkedIdentity{Kind: cmf.LinkLocal}, false},
		"local with a bad password": {cmf.LinkedIdentity{Kind: cmf.LinkLocal, Emails: email, Password: &cmf.Password{Algorithm: "rot13"}}, false},
		"federated":                 {cmf.LinkedIdentity{Kind: cmf.LinkFederated, Provider: "google", Subject: "1"}, true},
		"federated with no subject": {cmf.LinkedIdentity{Kind: cmf.LinkFederated, Provider: "google"}, false},
		"unknown kind":              {cmf.LinkedIdentity{Kind: "other", Emails: email}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := cmf.ValidateUser(cmf.User{
				CMFVersion: cmf.Version, SourceID: "u1",
				LinkedIdentities: []cmf.LinkedIdentity{c.linked},
				Provenance:       cmf.Provenance{SourceConnector: "t", ExportedAt: time.Now()},
			})
			if c.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

// A 1.0 file, which has no linked identities, is still read.
func TestReadVersion1_0(t *testing.T) {
	r, err := cmf.NewReader(strings.NewReader(`{"cmf_version":"1.0","source_id":"u1","profile":{},"password":null,"provenance":{"source_connector":"t","exported_at":"2026-01-01T00:00:00Z"}}` + "\n"))
	require.NoError(t, err)
	u, err := r.ReadUser()
	require.NoError(t, err)
	require.Equal(t, "u1", u.SourceID)

	require.ErrorContains(t, cmf.ValidateVersion("2.0"), "unsupported cmf_version")
}
