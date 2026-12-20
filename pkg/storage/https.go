package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"

	"github.com/cerberauth/iamigrate/pkg/httpx"
)

func init() {
	Register("https", &httpsReader{client: &http.Client{
		Transport: httpx.NewTransport(nil, nil),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return errors.New("refusing a redirect to a cleartext URL")
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}})
}

// httpsReader reads files over HTTPS (GET), for inputs only. Plain http is
// not registered: a file of password hashes doesn't travel in clear.
type httpsReader struct{ client *http.Client }

func (h *httpsReader) Open(ctx context.Context, u *url.URL) (io.ReadCloser, error) {
	if u.User != nil {
		return nil, fmt.Errorf("storage: https URI must not hold user info")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("storage: GET %s: %w", Redact(u.String()), redactErr(err))
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		resp.Body.Close()
		return nil, fmt.Errorf("storage: GET %s: %w", Redact(u.String()), os.ErrNotExist)
	case resp.StatusCode != http.StatusOK:
		resp.Body.Close()
		return nil, fmt.Errorf("storage: GET %s: %s", Redact(u.String()), resp.Status)
	}
	return resp.Body, nil
}

func (*httpsReader) Create(context.Context, *url.URL) (Writer, error) {
	return nil, fmt.Errorf("https:// is read-only: %w", ErrReadOnly)
}

func (*httpsReader) List(context.Context, *url.URL) ([]string, error) {
	return nil, fmt.Errorf("https:// can't list files, so wildcards aren't supported: %w", ErrNotSupported)
}

// redactErr drops the URL net/http puts in its errors, which may carry a
// query string.
func redactErr(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err
	}
	return err
}
