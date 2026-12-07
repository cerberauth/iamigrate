package amqp

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	amqp091 "github.com/rabbitmq/amqp091-go"
	"github.com/stretchr/testify/require"
)

type sent struct {
	exchange, key string
	mandatory     bool
	p             amqp091.Publishing
}

type fakeChannel struct {
	mu     sync.Mutex
	sent   []sent
	err    error
	closed bool
}

func (f *fakeChannel) publish(_ context.Context, exchange, key string, mandatory bool, p amqp091.Publishing) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, sent{exchange, key, mandatory, p})
	return nil
}

func (f *fakeChannel) close() { f.closed = true }

func receive(ss []sent) []publishtest.Received {
	out := make([]publishtest.Received, len(ss))
	for i, s := range ss {
		r := publishtest.Received{ID: s.p.MessageId, ContentType: s.p.ContentType, Body: s.p.Body, Attributes: map[string]string{}}
		for k, v := range s.p.Headers {
			r.Attributes[strings.TrimPrefix(k, "cloudEvents:")] = v.(string)
		}
		out[i] = r
	}
	return out
}

func TestAMQPConforms(t *testing.T) {
	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			f := &fakeChannel{}
			tr := NewTransport(func() (channel, error) { return f, nil }, Config{Exchange: "iamigrate"})
			return hooks.NewPublisher(tr, pc), func() []publishtest.Received { return receive(f.sent) }
		},
		MessageID:  true,
		Binary:     true,
		MaxSize:    900_000,
		Attributes: true,
	})
}

func TestMessageIDIsTheEventIDAndTheHookIsTheRoutingKeyByDefault(t *testing.T) {
	f := &fakeChannel{}
	tr := NewTransport(func() (channel, error) { return f, nil }, Config{Exchange: "iamigrate"})
	p := hooks.NewPublisher(tr, hooks.PublishConfig{})
	_, err := p.Call(context.Background(), hooks.Envelope{Hook: hooks.ImportUserResult, EventID: "e1", JobID: "j", Data: map[string]any{}})
	require.NoError(t, err)
	require.Equal(t, "iamigrate", f.sent[0].exchange)
	require.Equal(t, "import.user.result", f.sent[0].key)
	require.True(t, f.sent[0].mandatory, "an unroutable message is a failure by default")
	require.Equal(t, "e1", f.sent[0].p.MessageId)
	require.Equal(t, "import.user.result", f.sent[0].p.Type)
	require.Equal(t, uint8(amqp091.Persistent), f.sent[0].p.DeliveryMode)

	require.Equal(t, "events.job.done", RoutingKeyFor("events.{hook}", "job.done"))
	require.Equal(t, "fixed", RoutingKeyFor("fixed", "job.done"))
}

func TestCloudEventsBinaryUsesHeaders(t *testing.T) {
	p := Publishing(hooks.Message{ID: "e1", Hook: "job.done", ContentType: "application/json", Body: []byte("{}"), Binary: true,
		Attributes: map[string]string{"specversion": "1.0", "id": "e1", "type": "io.cerberauth.iamigrate.job.done"}})
	require.Equal(t, "1.0", p.Headers["cloudEvents:specversion"])
	require.Equal(t, "e1", p.Headers["cloudEvents:id"])
	require.NotContains(t, p.Headers, "specversion")
}

func TestAFailedPublishReopensTheChannelButARefusalDoesnt(t *testing.T) {
	opened := 0
	var chans []*fakeChannel
	tr := NewTransport(func() (channel, error) {
		opened++
		f := &fakeChannel{}
		chans = append(chans, f)
		return f, nil
	}, Config{Exchange: "x"})
	p := hooks.NewPublisher(tr, hooks.PublishConfig{})
	env := hooks.Envelope{Hook: hooks.JobDone, EventID: "e", Data: map[string]any{}}

	_, err := p.Call(context.Background(), env)
	require.NoError(t, err)
	chans[0].err = &refusedError{"no queue takes the message"}
	_, err = p.Call(context.Background(), env)
	require.ErrorContains(t, err, "amqp: no queue takes the message")
	require.Equal(t, 1, opened, "the broker answered: the channel is fine")

	chans[0].err = errors.New("channel closed")
	_, err = p.Call(context.Background(), env)
	require.Error(t, err)
	require.True(t, chans[0].closed)
	_, err = p.Call(context.Background(), env)
	require.NoError(t, err)
	require.Equal(t, 2, opened, "a broken channel is replaced on the next call")
}

func TestConfigIsChecked(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"no url":        {"exchange: x", "exactly one of url_env and url_file"},
		"two urls":      {"url_env: A, url_file: f, exchange: x", "exactly one of url_env and url_file"},
		"inline url":    {"url: 'amqp://x', exchange: x", "field url not found"},
		"default only":  {"url_env: A", "the default exchange routes by queue name"},
		"placeholder":   {"url_env: A, exchange: x, routing_key: '{job}'", "the only placeholder is {hook}"},
		"bad format":    {"url_env: A, exchange: x, format: xml", "format must be"},
		"queue by name": {"url_env: A, routing_key: my-queue", ""},
		"exchange":      {"url_env: A, exchange: x, routing_key: '{hook}', mandatory: false, format: cloudevents, mode: binary", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {amqp: {" + tc.yaml + "}}}\n"))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestAMQPOnlyServesNotifyEventsAndNeedsItsURL(t *testing.T) {
	const h = "version: 1\nhandlers: {bus: {amqp: {url_env: AMQP_TEST_UNSET, exchange: x}}}\n"
	_, err := hooks.Parse([]byte(h + "events: {import.before: {handler: bus}}"))
	require.ErrorContains(t, err, `handler "bus" (amqp) only publishes and can't answer: veto event import.before`)

	cfg, err := hooks.Parse([]byte(h))
	require.NoError(t, err)
	_, err = hooks.New(cfg)
	require.ErrorContains(t, err, "$AMQP_TEST_UNSET is not set")

	t.Setenv("AMQP_TEST_UNSET", "http://x")
	_, err = hooks.New(cfg)
	require.ErrorContains(t, err, "must be an amqp:// or amqps:// URL")
}

func TestCredentialsNeverAppearInAnError(t *testing.T) {
	err := redact(errors.New("dial amqp://iamigrate:s3cretpw@host: connection refused s3cretpw"), "amqp://iamigrate:s3cretpw@host:5672/")
	require.NotContains(t, err.Error(), "s3cretpw")
}
