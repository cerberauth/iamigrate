package sqs_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	awssqs "github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/cerberauth/iamigrate/pkg/hooks/sqs"
	"github.com/stretchr/testify/require"
)

type fakeSQS struct {
	mu   sync.Mutex
	in   []*awssqs.SendMessageInput
	err  error
	seen map[string]bool
}

func (f *fakeSQS) SendMessage(_ context.Context, in *awssqs.SendMessageInput, _ ...func(*awssqs.Options)) (*awssqs.SendMessageOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.in = append(f.in, in)
	return &awssqs.SendMessageOutput{}, nil
}

func received(in []*awssqs.SendMessageInput) []publishtest.Received {
	out := make([]publishtest.Received, len(in))
	for i, m := range in {
		r := publishtest.Received{Body: []byte(*m.MessageBody), ContentType: "application/json", Attributes: map[string]string{}}
		if m.MessageDeduplicationId != nil {
			r.ID = *m.MessageDeduplicationId
		}
		for k, v := range m.MessageAttributes {
			r.Attributes[k] = *v.StringValue
		}
		out[i] = r
	}
	return out
}

func TestSQSConforms(t *testing.T) {
	for _, fifo := range []bool{false, true} {
		name, queue := "standard", "https://sqs.eu-west-1.amazonaws.com/123/q"
		if fifo {
			name, queue = "fifo", "https://sqs.eu-west-1.amazonaws.com/123/q.fifo"
		}
		t.Run(name, func(t *testing.T) {
			publishtest.Run(t, publishtest.Harness{
				New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
					f := &fakeSQS{}
					return hooks.NewPublisher(sqs.NewTransport(f, sqs.Config{QueueURL: queue}), pc), func() []publishtest.Received { return received(f.in) }
				},
				MessageID:  fifo,
				MaxSize:    250_000,
				Attributes: true,
			})
		})
	}
}

func TestInputCarriesTheHookAndEventIDAsAttributesAndFIFOFields(t *testing.T) {
	m := hooks.Message{ID: "e1", Hook: "job.done", JobID: "job-7", Body: []byte(`{}`)}
	in := sqs.Input("https://sqs.eu-west-1.amazonaws.com/123/q", false, m)
	require.Equal(t, "job.done", *in.MessageAttributes["hook"].StringValue)
	require.Equal(t, "e1", *in.MessageAttributes["event_id"].StringValue)
	require.Equal(t, "job-7", *in.MessageAttributes["job_id"].StringValue)
	require.Nil(t, in.MessageDeduplicationId, "a standard queue has neither")
	require.Nil(t, in.MessageGroupId)

	in = sqs.Input("https://sqs.eu-west-1.amazonaws.com/123/q.fifo", true, m)
	require.Equal(t, "e1", *in.MessageDeduplicationId, "the event ID, so a redelivered event is dropped")
	require.Equal(t, "job-7", *in.MessageGroupId, "a job's events stay in order")

	standalone := sqs.Input("q.fifo", true, hooks.Message{ID: "e2", Hook: "job.done", Body: []byte(`{}`)})
	require.Equal(t, "iamigrate", *standalone.MessageGroupId, "a standalone command has no job, and a FIFO queue needs a group")
	require.NotContains(t, standalone.MessageAttributes, "job_id")
}

func TestPublishFailsWhenSQSDoesnt(t *testing.T) {
	f := &fakeSQS{err: errors.New("AccessDenied")}
	p := hooks.NewPublisher(sqs.NewTransport(f, sqs.Config{QueueURL: "https://sqs.eu-west-1.amazonaws.com/1/q"}), hooks.PublishConfig{})
	_, err := p.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, EventID: "e", Data: map[string]any{}})
	require.ErrorContains(t, err, "sqs: AccessDenied")
}

func TestConfigIsChecked(t *testing.T) {
	const q = "queue_url: https://sqs.eu-west-1.amazonaws.com/123/iamigrate"
	for name, tc := range map[string]struct{ yaml, want string }{
		"no queue":      {"region: eu-west-1", "queue_url is required"},
		"not a url":     {"queue_url: iamigrate", "queue_url is required"},
		"bad endpoint":  {q + ", endpoint_url: localhost", "endpoint_url"},
		"binary mode":   {q + ", format: cloudevents, mode: binary", "mode binary isn't available"},
		"keys inline":   {q + ", access_key_id: x", "field access_key_id not found"},
		"structured ce": {q + ", format: cloudevents", ""},
		"fifo":          {"queue_url: https://sqs.us-east-1.amazonaws.com/123/iamigrate.fifo, batch_size: 10", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {sqs: {" + tc.yaml + "}}}\n"))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestSQSOnlyServesNotifyEvents(t *testing.T) {
	const h = "version: 1\nhandlers: {bus: {sqs: {queue_url: 'https://sqs.eu-west-1.amazonaws.com/1/q'}}}\n"
	_, err := hooks.Parse([]byte(h + "events: {import.user.result: {handler: bus}}"))
	require.NoError(t, err)
	_, err = hooks.Parse([]byte(h + "events: {validate.after: {handler: bus}}"))
	require.ErrorContains(t, err, `handler "bus" (sqs) only publishes and can't answer`)
}
