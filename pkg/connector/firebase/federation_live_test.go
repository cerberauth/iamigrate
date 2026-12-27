package firebase_test

import (
	"context"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/firebase"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

func TestLiveFirebaseEmulatorFederatedLinks(t *testing.T) {
	c := emulatorClient(t)
	prefix := uniquePrefix()
	u := liveUser(prefix, "federated")
	u.LinkedIdentities = []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "google-oauth2", Subject: prefix + "g"}}
	deleteOnCleanup(t, c, sourceIDs([]cmf.User{u}))

	report, err := firebase.New(c).Import(context.Background(), writeUsers(t, []cmf.User{u}),
		mapping.Mapping{Providers: map[string]string{"google-oauth2": "google.com"}}, connector.ImportOptions{})
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Empty(t, report.PendingLinks)

	exported, _ := exportPrefixed(t, c, prefix, nil)
	require.Equal(t, []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "google.com", Subject: prefix + "g"}},
		exported[u.SourceID].LinkedIdentities)
}
