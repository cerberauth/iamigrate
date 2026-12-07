package pubsub

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	gpubsub "cloud.google.com/go/pubsub/v2"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/stretchr/testify/require"
)

type fakePublisher struct {
	mu      sync.Mutex
	msgs    []*gpubsub.Message
	err     error
	resumed []string
	stopped bool
}

func (f *fakePublisher) publish(_ context.Context, m *gpubsub.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.msgs = append(f.msgs, m)
	return nil
}

func (f *fakePublisher) resume(key string) { f.resumed = append(f.resumed, key) }
func (f *fakePublisher) stop()             { f.stopped = true }

func received(ms []*gpubsub.Message) []publishtest.Received {
	out := make([]publishtest.Received, len(ms))
	for i, m := range ms {
		r := publishtest.Received{Body: m.Data, ContentType: m.Attributes["content-type"], Attributes: map[string]string{}}
		for k, v := range m.Attributes {
			if k != "content-type" {
				r.Attributes[strings.TrimPrefix(k, "ce-")] = v
			}
		}
		out[i] = r
	}
	return out
}

const testTopic = "projects/acme/topics/iamigrate"

func TestPubSubConforms(t *testing.T) {
	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			f := &fakePublisher{}
			return hooks.NewPublisher(NewTransport(f, Config{Topic: testTopic, MaxMessageBytes: 400_000}), pc), func() []publishtest.Received { return received(f.msgs) }
		},
		Binary:     true,
		MaxSize:    400_000,
		Attributes: true,
	})
}

func TestMessageCarriesHookEventAndJobAsAttributes(t *testing.T) {
	m := Message(hooks.Message{ID: "e1", Hook: "job.done", JobID: "job-7", ContentType: "application/json", Body: []byte("{}"),
		Attributes: map[string]string{"hook": "job.done", "event_id": "e1", "job_id": "job-7"}}, false)
	require.Equal(t, "job.done", m.Attributes["hook"])
	require.Equal(t, "e1", m.Attributes["event_id"])
	require.Equal(t, "job-7", m.Attributes["job_id"])
	require.Empty(t, m.OrderingKey, "ordering is opt-in")

	bin := Message(hooks.Message{ID: "e1", JobID: "job-7", ContentType: "application/json", Body: []byte("{}"), Binary: true,
		Attributes: map[string]string{"specversion": "1.0", "id": "e1", "type": "io.cerberauth.iamigrate.job.done", "source": "urn:iamigrate:job:job-7"}}, false)
	require.Equal(t, "1.0", bin.Attributes["ce-specversion"], "the Pub/Sub protocol binding prefixes attributes with ce-")
	require.Equal(t, "e1", bin.Attributes["ce-id"])
	require.NotContains(t, bin.Attributes, "hook")
	require.Equal(t, "application/json", bin.Attributes["content-type"])
}

func TestOrderingKeyIsTheJobIDWhenOrderingIsOn(t *testing.T) {
	require.Equal(t, "job-7", Message(hooks.Message{JobID: "job-7", Body: []byte("{}")}, true).OrderingKey)
	require.Empty(t, Message(hooks.Message{Body: []byte("{}")}, true).OrderingKey, "a standalone command has no job to order by")
}

func TestAFailureResumesTheOrderingKeySoTheNextDeliveryCanGoOut(t *testing.T) {
	f := &fakePublisher{err: errors.New("unavailable")}
	tr := NewTransport(f, Config{Topic: testTopic, Ordering: true})
	err := tr.Publish(context.Background(), hooks.Message{JobID: "job-7", Body: []byte("{}")})
	require.ErrorContains(t, err, "pubsub: unavailable")
	require.Equal(t, []string{"job-7"}, f.resumed, "the client pauses a key after a failure, which would fail every later message")

	f.err, f.resumed = nil, nil
	require.NoError(t, tr.Publish(context.Background(), hooks.Message{JobID: "job-7", Body: []byte("{}")}))
	require.Empty(t, f.resumed)
	require.NoError(t, tr.Close())
	require.True(t, f.stopped)
}

func TestConfigIsChecked(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"no topic":     {"ordering: true", "topic is required"},
		"short topic":  {"topic: iamigrate", "topic is required, as projects/<project>/topics/<topic>"},
		"binary":       {"topic: projects/a/topics/t, format: cloudevents, mode: binary", ""},
		"bad format":   {"topic: projects/a/topics/t, format: xml", "format must be"},
		"inline creds": {"topic: projects/a/topics/t, credentials_json: x", "field credentials_json not found"},
		"ordered":      {"topic: projects/a/topics/t, ordering: true, batch_size: 20", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {pubsub: {" + tc.yaml + "}}}\n"))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
	_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {pubsub: {topic: projects/a/topics/t}}}\nevents: {validate.after: {handler: bus}}"))
	require.ErrorContains(t, err, `handler "bus" (pubsub) only publishes and can't answer`)
}

func TestNewDoesntNeedCredentialsOrANetwork(t *testing.T) {
	h, err := New(Config{Topic: testTopic})
	require.NoError(t, err)
	require.NoError(t, h.(interface{ Close() error }).Close())
}
