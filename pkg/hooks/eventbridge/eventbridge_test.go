package eventbridge

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awseb "github.com/aws/aws-sdk-go-v2/service/eventbridge"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge/types"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/stretchr/testify/require"
)

// fakeBus answers PutEvents with whatever failures it is told to, and keeps
// the entries it accepted.
type fakeBus struct {
	mu       sync.Mutex
	accepted []types.PutEventsRequestEntry
	calls    int
	// failures are the error codes the first calls report for their entry;
	// "" accepts.
	failures []string
	err      error
}

func (f *fakeBus) PutEvents(_ context.Context, in *awseb.PutEventsInput, _ ...func(*awseb.Options)) (*awseb.PutEventsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if len(in.Entries) != 1 {
		return nil, errors.New("test: one entry per call")
	}
	if len(f.failures) > 0 {
		code := f.failures[0]
		f.failures = f.failures[1:]
		if code != "" {
			return &awseb.PutEventsOutput{FailedEntryCount: 1, Entries: []types.PutEventsResultEntry{{ErrorCode: aws.String(code), ErrorMessage: aws.String("nope")}}}, nil
		}
	}
	f.accepted = append(f.accepted, in.Entries[0])
	return &awseb.PutEventsOutput{Entries: []types.PutEventsResultEntry{{EventId: aws.String("id")}}}, nil
}

func fast(t *Transport) *Transport {
	t.backoff = struct {
		Initial, Max time.Duration
		Retries      int
	}{time.Millisecond, 2 * time.Millisecond, 0}
	return t
}

func received(es []types.PutEventsRequestEntry) []publishtest.Received {
	out := make([]publishtest.Received, len(es))
	for i, e := range es {
		out[i] = publishtest.Received{Body: []byte(*e.Detail), ContentType: "application/json", Attributes: map[string]string{"hook": *e.DetailType}}
	}
	return out
}

func TestEventBridgeConforms(t *testing.T) {
	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			f := &fakeBus{}
			return hooks.NewPublisher(fast(NewTransport(f, Config{EventBus: "iamigrate"})), pc), func() []publishtest.Received { return received(f.accepted) }
		},
		MaxSize: 240_000,
	})
}

func TestEntryHasTheSourceTheHookAndTheEnvelopeForRulesToMatchOn(t *testing.T) {
	f := &fakeBus{}
	p := hooks.NewPublisher(fast(NewTransport(f, Config{EventBus: "arn:aws:events:eu-west-1:123:event-bus/iamigrate"})), hooks.PublishConfig{})
	_, err := p.Call(context.Background(), hooks.Envelope{Version: "1", Hook: hooks.ImportAfter, EventID: "e1", JobID: "j", Data: map[string]any{"report": map[string]any{}}})
	require.NoError(t, err)
	e := f.accepted[0]
	require.Equal(t, "iamigrate", *e.Source)
	require.Equal(t, "import.after", *e.DetailType)
	require.Equal(t, "arn:aws:events:eu-west-1:123:event-bus/iamigrate", *e.EventBusName)
	var detail map[string]any
	require.NoError(t, json.Unmarshal([]byte(*e.Detail), &detail))
	require.Equal(t, "e1", detail["event_id"], "the envelope, so a rule can match on its fields")
	require.Equal(t, "j", detail["job_id"])

	// the default bus when none is named
	require.Nil(t, Entry("", hooks.Message{Hook: "job.done", Body: []byte("{}")}).EventBusName)
}

func TestAFailedEntryIsRetriedAlone(t *testing.T) {
	f := &fakeBus{failures: []string{"ThrottlingException", "InternalFailure", ""}}
	tr := fast(NewTransport(f, Config{}))
	require.NoError(t, tr.Publish(context.Background(), hooks.Message{Hook: "job.done", Body: []byte("{}")}))
	require.Equal(t, 3, f.calls)
	require.Len(t, f.accepted, 1, "the entry went through once")
}

func TestAnEntryThatCantSucceedIsNotRetried(t *testing.T) {
	f := &fakeBus{failures: []string{"MalformedDetail"}}
	err := fast(NewTransport(f, Config{})).Publish(context.Background(), hooks.Message{Hook: "job.done", Body: []byte("{")})
	require.ErrorContains(t, err, "eventbridge: MalformedDetail: nope")
	require.Equal(t, 1, f.calls)
}

func TestRetriesRunOut(t *testing.T) {
	zero := 1
	f := &fakeBus{failures: []string{"ThrottlingException", "ThrottlingException", "ThrottlingException"}}
	err := fast(NewTransport(f, Config{Retries: &zero})).Publish(context.Background(), hooks.Message{Hook: "job.done", Body: []byte("{}")})
	require.ErrorContains(t, err, "ThrottlingException")
	require.Equal(t, 2, f.calls, "the first try and one retry")
}

func TestAWSErrorsAreSurfaced(t *testing.T) {
	f := &fakeBus{err: errors.New("AccessDeniedException")}
	err := fast(NewTransport(f, Config{})).Publish(context.Background(), hooks.Message{Hook: "job.done", Body: []byte("{}")})
	require.ErrorContains(t, err, "eventbridge: AccessDeniedException")
}

func TestConfigIsChecked(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"default bus":  {"", ""},
		"named":        {"event_bus: iamigrate, format: cloudevents", ""},
		"bad endpoint": {"event_bus: x, endpoint_url: nope", "endpoint_url"},
		"binary mode":  {"event_bus: x, format: cloudevents, mode: binary", "mode binary isn't available"},
		"negative":     {"event_bus: x, retries: -1", "can't be negative"},
		"inline keys":  {"event_bus: x, secret_key: s", "field secret_key not found"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {eventbridge: {" + tc.yaml + "}}}\n"))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
	_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {eventbridge: {event_bus: x}}}\nevents: {import.before: {handler: bus}}"))
	require.ErrorContains(t, err, `handler "bus" (eventbridge) only publishes and can't answer`)
}
