package sns_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	awssns "github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/cerberauth/iamigrate/pkg/hooks/sns"
	"github.com/stretchr/testify/require"
)

type fakeSNS struct {
	mu  sync.Mutex
	in  []*awssns.PublishInput
	err error
}

func (f *fakeSNS) Publish(_ context.Context, in *awssns.PublishInput, _ ...func(*awssns.Options)) (*awssns.PublishOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.in = append(f.in, in)
	return &awssns.PublishOutput{}, nil
}

func received(in []*awssns.PublishInput) []publishtest.Received {
	out := make([]publishtest.Received, len(in))
	for i, m := range in {
		r := publishtest.Received{Body: []byte(*m.Message), ContentType: "application/json", Attributes: map[string]string{}}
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

func TestSNSConforms(t *testing.T) {
	for _, fifo := range []bool{false, true} {
		name, arn := "standard", "arn:aws:sns:eu-west-1:123:iamigrate"
		if fifo {
			name, arn = "fifo", "arn:aws:sns:eu-west-1:123:iamigrate.fifo"
		}
		t.Run(name, func(t *testing.T) {
			publishtest.Run(t, publishtest.Harness{
				New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
					f := &fakeSNS{}
					return hooks.NewPublisher(sns.NewTransport(f, sns.Config{TopicARN: arn}), pc), func() []publishtest.Received { return received(f.in) }
				},
				MessageID:  fifo,
				MaxSize:    250_000,
				Attributes: true,
			})
		})
	}
}

func TestHookAndOutcomeAreAttributesSoSubscriptionsCanFilter(t *testing.T) {
	f := &fakeSNS{}
	p := hooks.NewPublisher(sns.NewTransport(f, sns.Config{TopicARN: "arn:aws:sns:eu-west-1:123:t"}), hooks.PublishConfig{})
	call := func(hook string, data any) {
		_, err := p.Call(context.Background(), hooks.Envelope{Hook: hook, EventID: "e-" + hook, JobID: "j", Data: data})
		require.NoError(t, err)
	}
	items := func(outcomes ...string) map[string]any {
		var list []any
		for _, o := range outcomes {
			list = append(list, map[string]any{"source_id": "u", "outcome": o})
		}
		return map[string]any{"items": list}
	}
	call(hooks.ImportUserResult, items("failed", "failed"))
	call(hooks.ImportUserResult, items("succeeded"))
	call(hooks.ImportUserResult, items("succeeded", "failed"))
	call(hooks.JobDone, map[string]any{})
	call(hooks.JobFailed, map[string]any{})
	call(hooks.ImportAfter, map[string]any{"report": map[string]any{}})

	outcome := func(i int) string {
		if v, ok := f.in[i].MessageAttributes["outcome"]; ok {
			return *v.StringValue
		}
		return "<none>"
	}
	require.Equal(t, []string{"failed", "succeeded", "mixed", "done", "failed", "<none>"}, []string{outcome(0), outcome(1), outcome(2), outcome(3), outcome(4), outcome(5)})
	require.Equal(t, "import.user.result", *f.in[0].MessageAttributes["hook"].StringValue)
	require.Equal(t, "e-job.done", *f.in[3].MessageAttributes["event_id"].StringValue)
	require.Nil(t, f.in[0].MessageDeduplicationId, "a standard topic has neither FIFO field")
}

func TestFIFOTopicDeduplicatesOnTheEventIDInTheJobsGroup(t *testing.T) {
	in := sns.Input("arn:aws:sns:eu-west-1:123:t.fifo", true, hooks.Message{ID: "e1", Hook: "job.done", JobID: "job-7", Body: []byte("{}")})
	require.Equal(t, "e1", *in.MessageDeduplicationId)
	require.Equal(t, "job-7", *in.MessageGroupId)
	in = sns.Input("arn:aws:sns:eu-west-1:123:t.fifo", true, hooks.Message{ID: "e2", Hook: "job.done", Body: []byte("{}")})
	require.Equal(t, "iamigrate", *in.MessageGroupId)
}

func TestPublishFailsWhenSNSDoesnt(t *testing.T) {
	f := &fakeSNS{err: errors.New("AuthorizationError")}
	p := hooks.NewPublisher(sns.NewTransport(f, sns.Config{TopicARN: "arn:aws:sns:eu-west-1:123:t"}), hooks.PublishConfig{})
	_, err := p.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, EventID: "e", Data: map[string]any{}})
	require.ErrorContains(t, err, "sns: AuthorizationError")
}

func TestConfigIsChecked(t *testing.T) {
	const arn = "topic_arn: 'arn:aws:sns:eu-west-1:123:iamigrate'"
	for name, tc := range map[string]struct{ yaml, want string }{
		"no topic":     {"region: eu-west-1", "topic_arn is required"},
		"not an arn":   {"topic_arn: iamigrate", "topic_arn is required"},
		"bad endpoint": {arn + ", endpoint_url: x", "endpoint_url"},
		"binary mode":  {arn + ", format: cloudevents, mode: binary", "mode binary isn't available"},
		"ok":           {arn + ", format: cloudevents, batch_size: 5", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {sns: {" + tc.yaml + "}}}\n"))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
	_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {sns: {topic_arn: 'arn:aws:sns:eu-west-1:123:t'}}}\nevents: {import.before: {handler: bus}}"))
	require.ErrorContains(t, err, `handler "bus" (sns) only publishes and can't answer`)
}
