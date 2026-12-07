package servicebus

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azservicebus"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/stretchr/testify/require"
)

type fakeSender struct {
	mu     sync.Mutex
	msgs   []*azservicebus.Message
	err    error
	closed bool
}

func (f *fakeSender) send(_ context.Context, m *azservicebus.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.msgs = append(f.msgs, m)
	return nil
}

func (f *fakeSender) close(context.Context) { f.closed = true }

func received(ms []*azservicebus.Message) []publishtest.Received {
	out := make([]publishtest.Received, len(ms))
	for i, m := range ms {
		r := publishtest.Received{Body: m.Body, Attributes: map[string]string{}}
		if m.MessageID != nil {
			r.ID = *m.MessageID
		}
		if m.ContentType != nil {
			r.ContentType = *m.ContentType
		}
		for k, v := range m.ApplicationProperties {
			r.Attributes[k] = v.(string)
		}
		out[i] = r
	}
	return out
}

func TestServiceBusConforms(t *testing.T) {
	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			f := &fakeSender{}
			return hooks.NewPublisher(NewTransport(f, Config{Entity: "iamigrate", MaxMessageBytes: 200_000}), pc), func() []publishtest.Received { return received(f.msgs) }
		},
		MessageID:  true,
		MaxSize:    200_000,
		Attributes: true,
	})
}

func TestMessageHasTheEventIDAsMessageIDAndTheHookAsPropertyAndSubject(t *testing.T) {
	m := Message(hooks.Message{ID: "e1", Hook: "import.user.result", JobID: "job-7", Outcome: "failed", ContentType: "application/json", Body: []byte("{}")}, false)
	require.Equal(t, "e1", *m.MessageID, "the entity's duplicate detection drops a repeat of it")
	require.Equal(t, "import.user.result", *m.Subject)
	require.Equal(t, "import.user.result", m.ApplicationProperties["hook"], "for subscription filters")
	require.Equal(t, "failed", m.ApplicationProperties["outcome"])
	require.Equal(t, "job-7", m.ApplicationProperties["job_id"])
	require.Equal(t, "e1", m.ApplicationProperties["event_id"])
	require.Equal(t, "application/json", *m.ContentType)
	require.Nil(t, m.SessionID, "a session-less entity takes no session ID")

	require.Equal(t, "job-7", *Message(hooks.Message{ID: "e", Hook: "h", JobID: "job-7"}, true).SessionID, "a job's events in order, on a session entity")
	require.Equal(t, "iamigrate", *Message(hooks.Message{ID: "e", Hook: "h"}, true).SessionID, "a standalone command has no job")
	require.NotContains(t, Message(hooks.Message{ID: "e", Hook: "h"}, false).ApplicationProperties, "outcome")
}

func TestPublishFailsWhenServiceBusDoesnt(t *testing.T) {
	f := &fakeSender{err: errors.New("unauthorized")}
	tr := NewTransport(f, Config{Entity: "q"})
	err := tr.Publish(context.Background(), hooks.Message{ID: "e", Hook: "job.done", Body: []byte("{}")})
	require.ErrorContains(t, err, "servicebus: unauthorized")
	require.NoError(t, tr.Close())
	require.True(t, f.closed)
}

func TestConfigIsChecked(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"no entity":        {"namespace: acme.servicebus.windows.net", "entity is required"},
		"no auth":          {"entity: q", "exactly one of namespace"},
		"both":             {"entity: q, namespace: a.servicebus.windows.net, connection_string_env: CS", "exactly one of namespace"},
		"two sources":      {"entity: q, connection_string_env: CS, connection_string_file: f", "at most one of connection_string_env"},
		"url namespace":    {"entity: q, namespace: 'sb://acme.servicebus.windows.net'", "must be a host name"},
		"inline cs":        {"entity: q, connection_string: 'Endpoint=sb://x'", "field connection_string not found"},
		"binary":           {"entity: q, namespace: a.servicebus.windows.net, format: cloudevents, mode: binary", "mode binary isn't available"},
		"identity":         {"entity: q, namespace: a.servicebus.windows.net, sessions: true, format: cloudevents", ""},
		"connection input": {"entity: q, connection_string_env: SB_CS", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {servicebus: {" + tc.yaml + "}}}\n"))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
	_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {servicebus: {entity: q, namespace: a.servicebus.windows.net}}}\nevents: {import.before: {handler: bus}}"))
	require.ErrorContains(t, err, `handler "bus" (servicebus) only publishes and can't answer`)
}

func TestMissingConnectionStringStopsTheRunBeforeAnyStep(t *testing.T) {
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {servicebus: {entity: q, connection_string_env: SB_TEST_UNSET}}}\n"))
	require.NoError(t, err)
	_, err = hooks.New(cfg)
	require.ErrorContains(t, err, "$SB_TEST_UNSET is not set")
}

func TestNewWithAnIdentityNeedsNoNetwork(t *testing.T) {
	h, err := New(Config{Namespace: "acme.servicebus.windows.net", Entity: "q"})
	require.NoError(t, err)
	require.NoError(t, h.(interface{ Close() error }).Close())
}
