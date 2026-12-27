package sapcdc

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // SAP Customer Data Cloud signs requests with HMAC-SHA1
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/httpx"
)

// errRateLimit is the error code of a call over the site's rate limit.
const errRateLimit = 403048

// Client calls the REST API of one site, signing each request with an
// application's userKey and secret.
type Client struct {
	// BaseURL is the root a method's namespace is prefixed to, e.g.
	// "https://accounts.eu1.gigya.com" for accounts.*.
	BaseURL string
	APIKey  string
	UserKey string
	// Secret is the application's base64 secret. It is never sent nor logged.
	Secret string
	HTTP   *http.Client
	Retry  httpx.Backoff
}

// NewClient returns a Client for the site of apiKey in dataCenter (us1, eu1,
// au1, ...).
func NewClient(dataCenter, apiKey, userKey, secret string) (*Client, error) {
	if dataCenter == "" || strings.ContainsAny(dataCenter, "./:@?#") {
		return nil, fmt.Errorf("sap-cdc: %q is not a data center (us1, eu1, au1, cn1, ...)", dataCenter)
	}
	if apiKey == "" || userKey == "" || secret == "" {
		return nil, errors.New("sap-cdc: the API key, user key and secret are required")
	}
	if _, err := base64.StdEncoding.DecodeString(secret); err != nil {
		return nil, errors.New("sap-cdc: the secret isn't the base64 value the console shows")
	}
	return &Client{
		BaseURL: "https://accounts." + dataCenter + ".gigya.com",
		APIKey:  apiKey, UserKey: userKey, Secret: secret,
		HTTP:  &http.Client{Timeout: 60 * time.Second, Transport: httpx.NewTransport(nil, nil)},
		Retry: httpx.Backoff{Initial: time.Second, Max: 30 * time.Second, Retries: 8},
	}, nil
}

// APIError is an error the API answered.
type APIError struct {
	Status  int
	Code    int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("sap-cdc: error %d: %s (status %d)", e.Code, e.Message, e.Status)
}

// encode percent-encodes s as RFC 3986 asks, which the signature requires.
func encode(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// canonicalQuery is params sorted by name and percent-encoded.
func canonicalQuery(params url.Values) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, encode(k)+"="+encode(params.Get(k)))
	}
	return strings.Join(parts, "&")
}

// sign returns the OAuth 1.0 style HMAC-SHA1 signature of a request of method
// to endpoint with params, keyed by the decoded secret.
func sign(method, endpoint string, params url.Values, secret string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	key, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return "", errors.New("sap-cdc: the secret isn't base64")
	}
	host := strings.ToLower(u.Host)
	if port := u.Port(); (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		host = strings.TrimSuffix(host, ":"+port)
	}
	normalized := strings.ToLower(u.Scheme) + "://" + host + u.Path
	mac := hmac.New(sha1.New, key)
	mac.Write([]byte(method + "&" + encode(normalized) + "&" + encode(canonicalQuery(params))))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

// call invokes an API method, e.g. "accounts.search", with params, decoding
// the answer into out. A rate limited call, and one the server failed, is
// retried with the same parameters, signed again.
func (c *Client) call(ctx context.Context, method string, params url.Values, out any) error {
	retryable := func(err error) bool {
		var apiErr *APIError
		return errors.As(err, &apiErr) && (apiErr.Code == errRateLimit || apiErr.Status >= 500)
	}
	return httpx.Retry(ctx, c.Retry, retryable, func() error {
		return c.once(ctx, method, params, out)
	})
}

func (c *Client) once(ctx context.Context, method string, params url.Values, out any) error {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("sap-cdc: %w", err)
	}
	signed := url.Values{}
	for k, v := range params {
		signed[k] = v
	}
	signed.Set("apiKey", c.APIKey)
	signed.Set("userKey", c.UserKey)
	signed.Set("format", "json")
	signed.Set("httpStatusCodes", "false")
	signed.Set("timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	signed.Set("nonce", hex.EncodeToString(nonce))

	endpoint := strings.TrimSuffix(c.BaseURL, "/") + "/" + method
	sig, err := sign(http.MethodPost, endpoint, signed, c.Secret)
	if err != nil {
		return err
	}
	signed.Set("sig", sig)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(signed.Encode()))
	if err != nil {
		return fmt.Errorf("sap-cdc: %s: %w", method, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("sap-cdc: %s: %w", method, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("sap-cdc: %s: %w", method, err)
	}
	var status struct {
		ErrorCode    int    `json:"errorCode"`
		ErrorMessage string `json:"errorMessage"`
		ErrorDetails string `json:"errorDetails"`
		StatusCode   int    `json:"statusCode"`
	}
	if err := json.Unmarshal(body, &status); err != nil {
		return &APIError{Status: resp.StatusCode, Message: method + " didn't answer JSON"}
	}
	if status.ErrorCode != 0 || resp.StatusCode >= 300 {
		message := status.ErrorMessage
		if status.ErrorDetails != "" {
			message += ": " + status.ErrorDetails
		}
		code := status.StatusCode
		if code == 0 {
			code = resp.StatusCode
		}
		return &APIError{Status: code, Code: status.ErrorCode, Message: message}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("sap-cdc: decoding the answer of %s: %w", method, err)
	}
	return nil
}
