package kratos_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// TestLiveKratosFederatedLinks imports a user's social sign-in, under the
// provider name the mapping gives it, and exports it back.
func TestLiveKratosFederatedLinks(t *testing.T) {
	adminURL := os.Getenv("KRATOS_ADMIN_URL")
	if adminURL == "" {
		t.Skip("skipping live Kratos integration test: KRATOS_ADMIN_URL not set")
	}
	ctx := context.Background()
	id := fmt.Sprintf("fed-%d", time.Now().UnixNano())
	user := cmf.User{
		CMFVersion: cmf.Version, SourceID: id,
		Emails: []cmf.Contact{{Value: id + "@example.com", Primary: true}},
		LinkedIdentities: []cmf.LinkedIdentity{
			{Kind: cmf.LinkFederated, Provider: "google-oauth2", Subject: id},
			{Kind: cmf.LinkFederated, Provider: "unmapped", Subject: "1"},
		},
		Provenance: cmf.Provenance{SourceConnector: "test", ExportedAt: time.Now().UTC()},
	}
	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	require.NoError(t, w.WriteUser(user))
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)

	c := kratos.New(kratos.NewClient(adminURL), "default")
	report, err := c.Import(ctx, r, mapping.Mapping{Providers: map[string]string{"google-oauth2": "google"}}, connector.ImportOptions{})
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Equal(t, []connector.PendingLink{{SourceID: id, Provider: "unmapped", Subject: "1"}}, report.PendingLinks)

	var out bytes.Buffer
	ow := cmf.NewPlainWriter(&out)
	_, err = c.Export(ctx, ow, kratos.ExportOptions{})
	require.NoError(t, err)
	require.NoError(t, ow.Close())
	or, err := cmf.NewReader(&out)
	require.NoError(t, err)
	for {
		u, err := or.ReadUser()
		require.NotEqual(t, io.EOF, err, "the imported identity wasn't exported")
		require.NoError(t, err)
		if u.SourceID == report.TargetIDs[id] {
			require.Equal(t, []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "google", Subject: id}}, u.LinkedIdentities)
			return
		}
	}
}
