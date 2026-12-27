package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/httpx"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// mediaType is SCIM's (RFC 7644 §3.1).
const mediaType = "application/scim+json"

// pageSize is how many resources are asked for at a time.
const pageSize = 100

// Client is a SCIM 2.0 client of one service provider.
type Client struct {
	// BaseURL is the SCIM root, e.g. https://example.com/scim/v2.
	BaseURL string
	HTTP    *http.Client
	// Retry bounds the retries of a rate limited or unavailable provider.
	Retry httpx.Backoff
}

func newClient(base string, transport http.RoundTripper) *Client {
	return &Client{
		BaseURL: strings.TrimRight(base, "/"),
		HTTP:    &http.Client{Timeout: 60 * time.Second, Transport: transport},
		Retry:   httpx.Backoff{Initial: time.Second, Max: 30 * time.Second, Retries: 6},
	}
}

// NewClient returns a Client signing every request with a bearer token, or
// leaving that to a transport set on it when token is empty.
func NewClient(base, token string) *Client {
	if token == "" {
		return newClient(base, httpx.NewTransport(nil, nil))
	}
	return newClient(base, httpx.NewTransport(nil, map[string]string{"Authorization": "Bearer " + token}))
}

// NewClientCredentialsClient returns a Client getting its tokens, and new
// ones as they expire, through the OAuth 2.0 client credentials grant.
func NewClientCredentialsClient(base, tokenURL, clientID, clientSecret string, scopes []string) *Client {
	config := &clientcredentials.Config{TokenURL: tokenURL, ClientID: clientID, ClientSecret: clientSecret, Scopes: scopes}
	transport := httpx.NewTransport(nil, nil)
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Timeout: 60 * time.Second, Transport: transport})
	return newClient(base, &oauth2.Transport{Source: config.TokenSource(ctx), Base: transport})
}

// APIError is an error response (RFC 7644 §3.12).
type APIError struct {
	StatusCode int
	ScimType   string
	Detail     string
	retryAfter time.Duration
}

func (e *APIError) Error() string {
	msg := e.Detail
	if e.ScimType != "" {
		msg = e.ScimType + ": " + msg
	}
	return fmt.Sprintf("scim: request failed with status %d: %s", e.StatusCode, msg)
}

// RetryAfter is how long the provider asked to wait.
func (e *APIError) RetryAfter() time.Duration { return e.retryAfter }

func status(err error) int {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode
	}
	return 0
}

// do sends a request and decodes the answer into out. A rate limited request
// is retried, and one that changes nothing also when the provider is
// unavailable.
func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return fmt.Errorf("scim: encoding the request: %w", err)
		}
	}
	retryable := func(err error) bool {
		switch status(err) {
		case http.StatusTooManyRequests:
			return true
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return method == http.MethodGet
		}
		return false
	}
	return httpx.Retry(ctx, c.Retry, retryable, func() error {
		req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(payload))
		if err != nil {
			return fmt.Errorf("scim: building the request: %w", err)
		}
		req.Header.Set("Accept", mediaType)
		if body != nil {
			req.Header.Set("Content-Type", mediaType)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return fmt.Errorf("scim: %s %s: %w", method, path, err)
		}
		defer resp.Body.Close()
		answer, err := io.ReadAll(resp.Body)
		if err != nil {
			return fmt.Errorf("scim: reading the answer: %w", err)
		}
		if resp.StatusCode >= 300 {
			apiErr := &APIError{StatusCode: resp.StatusCode, Detail: strings.TrimSpace(string(answer))}
			var e struct {
				Detail   string `json:"detail"`
				ScimType string `json:"scimType"`
			}
			if json.Unmarshal(answer, &e) == nil && e.Detail != "" {
				apiErr.Detail, apiErr.ScimType = e.Detail, e.ScimType
			}
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
				apiErr.retryAfter = time.Duration(s) * time.Second
			}
			return apiErr
		}
		if out == nil || len(answer) == 0 {
			return nil
		}
		if err := json.Unmarshal(answer, out); err != nil {
			return fmt.Errorf("scim: decoding the answer to %s %s: %w", method, path, err)
		}
		return nil
	})
}

// list reads every resource of an endpoint matching filter ("" for all), a
// page at a time.
func (c *Client) list(ctx context.Context, endpoint, filter string, page func([]json.RawMessage) error) error {
	for start := 1; ; {
		q := url.Values{"startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(pageSize)}}
		if filter != "" {
			q.Set("filter", filter)
		}
		var out struct {
			TotalResults int               `json:"totalResults"`
			Resources    []json.RawMessage `json:"Resources"`
		}
		if err := c.do(ctx, http.MethodGet, endpoint+"?"+q.Encode(), nil, &out); err != nil {
			return err
		}
		if len(out.Resources) == 0 {
			return nil
		}
		if err := page(out.Resources); err != nil {
			return err
		}
		// A provider may answer fewer than asked for.
		if start += len(out.Resources); start > out.TotalResults {
			return nil
		}
	}
}

// filterEquals is the filter matching attribute against value.
func filterEquals(attribute, value string) string {
	b, _ := json.Marshal(value)
	return attribute + " eq " + string(b)
}
