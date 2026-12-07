package eventgrid

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/stretchr/testify/require"
)

// recorded is a request Event Grid got.
type recorded struct {
	path, query, contentType, key, authorization string
	body                                         []byte
}

// egServer answers like Event Grid does, from responses recorded from the
// service (there is no official emulator): 200 with an empty JSON object for
// a published event, and the service's error documents otherwise. It keeps
// what it was sent.
type egServer struct {
	*httptest.Server
	mu   sync.Mutex
	got  []recorded
	fail func(n int) (int, string)
}

func newEG(t *testing.T) *egServer {
	s := &egServer{}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.got = append(s.got, recorded{r.URL.Path, r.URL.RawQuery, r.Header.Get("Content-Type"), r.Header.Get("aeg-sas-key"), r.Header.Get("Authorization"), b})
		n := len(s.got)
		s.mu.Unlock()
		status, body := 200, `{}`
		if s.fail != nil {
			status, body = s.fail(n)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *egServer) requests() []recorded {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recorded(nil), s.got...)
}

func (s *egServer) options() azcore.ClientOptions {
	return azcore.ClientOptions{Transport: s.Client()}
}

// events returns the CloudEvents the requests carried: a custom topic takes a
// batch (an array), a namespace topic one event.
func events(t *testing.T, rs []recorded) []json.RawMessage {
	t.Helper()
	var out []json.RawMessage
	for _, r := range rs {
		if strings.HasPrefix(strings.TrimSpace(string(r.body)), "[") {
			var batch []json.RawMessage
			require.NoError(t, json.Unmarshal(r.body, &batch))
			out = append(out, batch...)
		} else {
			out = append(out, r.body)
		}
	}
	return out
}

func received(t *testing.T, rs []recorded) []publishtest.Received {
	var out []publishtest.Received
	for _, ev := range events(t, rs) {
		out = append(out, publishtest.Received{Body: ev, ContentType: "application/cloudevents+json", Attributes: map[string]string{}})
	}
	return out
}

func handler(t *testing.T, s *egServer, c Config) hooks.Handler {
	t.Helper()
	t.Setenv("EG_TEST_KEY", "k3y")
	c.AccessKeyEnv = "EG_TEST_KEY"
	h, err := build(c, s.options())
	require.NoError(t, err)
	return h
}

func TestEventGridConformsOnACustomTopic(t *testing.T) {
	s := newEG(t)
	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			s.mu.Lock()
			s.got = nil
			s.mu.Unlock()
			return handler(t, s, Config{PublishConfig: pc, MaxMessageBytes: 800_000, Endpoint: s.URL + "/api/events"}), func() []publishtest.Received { return received(t, s.requests()) }
		},
		CloudEventsOnly: true,
		MaxSize:         800_000,
	})
}

func TestEventGridConformsOnANamespaceTopic(t *testing.T) {
	s := newEG(t)
	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			s.mu.Lock()
			s.got = nil
			s.mu.Unlock()
			return handler(t, s, Config{PublishConfig: pc, MaxMessageBytes: 800_000, Endpoint: s.URL, Topic: "iamigrate"}), func() []publishtest.Received { return received(t, s.requests()) }
		},
		CloudEventsOnly: true,
		MaxSize:         800_000,
	})
}

func TestACustomTopicGetsACloudEventsBatchWithTheAccessKey(t *testing.T) {
	s := newEG(t)
	h := handler(t, s, Config{Endpoint: s.URL + "/api/events"})
	_, err := h.Call(context.Background(), hooks.Envelope{Version: "1", Hook: hooks.JobDone, EventID: "e1", JobID: "job-7", Data: map[string]any{"id": "job-7"}})
	require.NoError(t, err)
	r := s.requests()[0]
	require.Equal(t, "/api/events", r.path)
	require.Contains(t, r.query, "api-version=")
	require.Equal(t, "application/cloudevents-batch+json; charset=utf-8", r.contentType)
	require.Equal(t, "k3y", r.key)
	var batch []map[string]any
	require.NoError(t, json.Unmarshal(r.body, &batch))
	require.Len(t, batch, 1)
	ev := batch[0]
	require.Equal(t, "1.0", ev["specversion"])
	require.Equal(t, "e1", ev["id"], "the event ID, so a consumer deduplicates on it")
	require.Equal(t, "io.cerberauth.iamigrate.job.done", ev["type"])
	require.Equal(t, "urn:iamigrate:job:job-7", ev["source"])
	require.Equal(t, "job-7", ev["data"].(map[string]any)["id"])
}

func TestANamespaceTopicIsPublishedByName(t *testing.T) {
	s := newEG(t)
	h := handler(t, s, Config{Endpoint: s.URL, Topic: "iamigrate"})
	_, err := h.Call(context.Background(), hooks.Envelope{Hook: hooks.ImportAfter, EventID: "e2", JobID: "j", Data: map[string]any{}})
	require.NoError(t, err)
	r := s.requests()[0]
	require.Equal(t, "/topics/iamigrate:publish", r.path)
	require.Equal(t, "SharedAccessKey k3y", r.authorization)
	require.Equal(t, "application/cloudevents+json; charset=utf-8", r.contentType)
	var ev map[string]any
	require.NoError(t, json.Unmarshal(r.body, &ev))
	require.Equal(t, "e2", ev["id"])
}

func TestServiceErrorsAreSurfaced(t *testing.T) {
	s := newEG(t)
	s.fail = func(int) (int, string) {
		return 401, `{"error":{"code":"Unauthorized","message":"Unauthorized: the access key is not valid"}}`
	}
	h := handler(t, s, Config{Endpoint: s.URL + "/api/events"})
	_, err := h.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, EventID: "e", Data: map[string]any{}})
	require.ErrorContains(t, err, "eventgrid:")
	require.ErrorContains(t, err, "401")
	require.NotContains(t, err.Error(), "k3y", "the key never appears in an error")

	s2 := newEG(t)
	s2.fail = func(int) (int, string) {
		return 400, `{"error":{"code":"InvalidRequest","message":"Event is too large"}}`
	}
	h = handler(t, s2, Config{Endpoint: s2.URL, Topic: "t"})
	_, err = h.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, EventID: "e", Data: map[string]any{}})
	require.ErrorContains(t, err, "InvalidRequest")
}

func TestConfigIsChecked(t *testing.T) {
	const ep = "endpoint: https://acme.westeurope-1.eventgrid.azure.net/api/events"
	for name, tc := range map[string]struct{ yaml, want string }{
		"no endpoint":    {"topic: t", "endpoint is required"},
		"http endpoint":  {"endpoint: http://x/api/events", "endpoint is required"},
		"two key srcs":   {ep + ", access_key_env: K, access_key_file: f", "at most one of access_key_env"},
		"iamigrate":      {ep + ", format: iamigrate", "Event Grid takes CloudEvents"},
		"binary":         {ep + ", format: cloudevents, mode: binary", "mode binary isn't available"},
		"inline key":     {ep + ", access_key: x", "field access_key not found"},
		"identity":       {ep, ""},
		"namespace":      {"endpoint: https://acme.westeurope-1.eventgrid.azure.net, topic: iamigrate, access_key_env: K, format: cloudevents", ""},
		"negative limit": {ep + ", max_message_bytes: -1", "can't be negative"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {eventgrid: {" + tc.yaml + "}}}\n"))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
	_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {eventgrid: {endpoint: 'https://x.eventgrid.azure.net/api/events'}}}\nevents: {import.before: {handler: bus}}"))
	require.ErrorContains(t, err, `handler "bus" (eventgrid) only publishes and can't answer`)
}

func TestMissingAccessKeyStopsTheRunBeforeAnyStep(t *testing.T) {
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {eventgrid: {endpoint: 'https://x.eventgrid.azure.net/api/events', access_key_env: EG_TEST_UNSET}}}\n"))
	require.NoError(t, err)
	_, err = hooks.New(cfg)
	require.ErrorContains(t, err, "$EG_TEST_UNSET is not set")
}

func TestNewWithAnIdentityNeedsNoNetwork(t *testing.T) {
	_, err := New(Config{Endpoint: "https://x.eventgrid.azure.net/api/events"})
	require.NoError(t, err)
}
