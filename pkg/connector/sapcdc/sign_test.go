package sapcdc

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// The vector of SAP's own Java SDK (SigUtilsTest).
func TestSignMatchesSAPsSDK(t *testing.T) {
	params := url.Values{}
	for k, v := range map[string]string{
		"oauth_consumer_key": "test-consumer-secret", "oauth_token": "test-token-secret",
		"oauth_signature_method": "HMAC-SHA1", "oauth_timestamp": "1191242096", "oauth_nonce": "kllo9940pd9333jh",
		"oauth_version": "1.0", "file": "vacation.jpg", "size": "original",
	} {
		params.Set(k, v)
	}
	secret := base64.StdEncoding.EncodeToString([]byte("test-consumer-secret&test-token-secret"))
	sig, err := sign("POST", "http://photos.example.net/photos", params, secret)
	require.NoError(t, err)
	require.Equal(t, "j4/Jwtp11HLWl7KG3QlsczfRRpU=", sig)
}

// Sign exposes sign to the fake site of the other tests.
var Sign = sign
