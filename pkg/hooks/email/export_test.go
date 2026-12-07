package email

import (
	"crypto/x509"
	"time"
)

// TrustForTest makes the handler trust the certificates in pool, and drops
// its retry wait, for a test against a server with a self-signed one.
func (h *Handler) TrustForTest(pool *x509.CertPool) {
	h.tlsConfig = tlsConfigFor(pool)
}

// SetNowForTest fixes the Date header.
func (h *Handler) SetNowForTest(t time.Time) { h.now = func() time.Time { return t } }
