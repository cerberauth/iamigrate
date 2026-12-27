package strategy_test

import (
	"encoding/json"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/strategy"
	"github.com/stretchr/testify/require"
)

// Handlers see linked identities without their credentials, and replacing a
// user keeps them.
func TestLinkedIdentitiesHideCredentials(t *testing.T) {
	u := cmf.User{SourceID: "u1", LinkedIdentities: []cmf.LinkedIdentity{{
		Kind: cmf.LinkLocal, Username: "second",
		Password:   &cmf.Password{Algorithm: cmf.AlgBcrypt, Hash: cmf.HashValue{Value: "s3cret-hash"}},
		MFAFactors: []cmf.MFAFactor{{Type: cmf.MFATOTP, Value: "s3cret-totp"}},
	}}}
	view, err := json.Marshal(strategy.UserView(u))
	require.NoError(t, err)
	require.Contains(t, string(view), "second")
	require.NotContains(t, string(view), "s3cret")
	require.NotNil(t, u.LinkedIdentities[0].Password, "the user itself is untouched")

	nu, keep, err := strategy.UserAnswer{Action: strategy.ActionReplace, User: view}.Apply(u)
	require.NoError(t, err)
	require.True(t, keep)
	require.Equal(t, u.LinkedIdentities, nu.LinkedIdentities)
}
