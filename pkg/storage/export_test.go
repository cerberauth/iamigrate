package storage

import (
	"net/http"
	"testing"
)

// SetHTTPSClientForTest swaps the client of https:// reads for the test.
func SetHTTPSClientForTest(t *testing.T, c *http.Client) {
	t.Helper()
	b, _, _ := lookup("https", nil)
	h := b.(*httpsReader)
	old := h.client
	h.client = c
	t.Cleanup(func() { h.client = old })
}
