package eventbridge

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awseb "github.com/aws/aws-sdk-go-v2/service/eventbridge"
	ebtypes "github.com/aws/aws-sdk-go-v2/service/eventbridge/types"
	awssqs "github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/awsutil"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/stretchr/testify/require"
)

// TestLiveEventBridge runs the shared conformance test against LocalStack: a
// bus with a rule matching the source, targeting an SQS queue, which is where
// what the bus delivered is read. A second rule matches on the detail-type
// and a field of the detail, the way an operator would:
//
//	docker compose -f .docker/localstack/docker-compose.yml up --wait
//	AWS_ENDPOINT_URL=http://127.0.0.1:14566 AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_REGION=eu-west-1 \
//	  go test ./pkg/hooks/eventbridge/... -run TestLiveEventBridge
func TestLiveEventBridge(t *testing.T) {
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	if endpoint == "" {
		t.Skip("AWS_ENDPOINT_URL is not set")
	}
	ctx := context.Background()
	cfg, err := awsutil.Load(ctx, "")
	require.NoError(t, err)
	bus := awseb.NewFromConfig(cfg, func(o *awseb.Options) { o.BaseEndpoint = aws.String(endpoint) })
	queues := awssqs.NewFromConfig(cfg, func(o *awssqs.Options) { o.BaseEndpoint = aws.String(endpoint) })

	// setup makes a bus with a rule on pattern sending to a new queue
	setup := func(t *testing.T, pattern string) (busName, queueURL string) {
		n := time.Now().UnixNano()
		busName = fmt.Sprintf("iamigrate-bus-%d", n)
		_, err := bus.CreateEventBus(ctx, &awseb.CreateEventBusInput{Name: aws.String(busName)})
		require.NoError(t, err)
		t.Cleanup(func() { _, _ = bus.DeleteEventBus(ctx, &awseb.DeleteEventBusInput{Name: aws.String(busName)}) })
		q, err := queues.CreateQueue(ctx, &awssqs.CreateQueueInput{QueueName: aws.String(fmt.Sprintf("iamigrate-eb-%d", n))})
		require.NoError(t, err)
		t.Cleanup(func() { _, _ = queues.DeleteQueue(ctx, &awssqs.DeleteQueueInput{QueueUrl: q.QueueUrl}) })
		qa, err := queues.GetQueueAttributes(ctx, &awssqs.GetQueueAttributesInput{QueueUrl: q.QueueUrl, AttributeNames: []sqstypes.QueueAttributeName{sqstypes.QueueAttributeNameQueueArn}})
		require.NoError(t, err)
		_, err = bus.PutRule(ctx, &awseb.PutRuleInput{Name: aws.String("r"), EventBusName: aws.String(busName), EventPattern: aws.String(pattern), State: ebtypes.RuleStateEnabled})
		require.NoError(t, err)
		_, err = bus.PutTargets(ctx, &awseb.PutTargetsInput{Rule: aws.String("r"), EventBusName: aws.String(busName), Targets: []ebtypes.Target{{Id: aws.String("q"), Arn: aws.String(qa.Attributes["QueueArn"])}}})
		require.NoError(t, err)
		return busName, *q.QueueUrl
	}

	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			name, queue := setup(t, `{"source": ["iamigrate"]}`)
			h, err := New(Config{PublishConfig: pc, EventBus: name, EndpointURL: endpoint})
			require.NoError(t, err)
			return h, func() []publishtest.Received { return drain(t, queues, queue) }
		},
		MaxSize: 240_000,
	})

	t.Run("a rule matches on the detail-type and the detail", func(t *testing.T) {
		name, queue := setup(t, `{"source": ["iamigrate"], "detail-type": ["job.failed"], "detail": {"job_id": ["job-9"]}}`)
		h, err := New(Config{EventBus: name, EndpointURL: endpoint})
		require.NoError(t, err)
		for _, env := range []hooks.Envelope{
			{Hook: hooks.JobDone, EventID: "e1", JobID: "job-9", Data: map[string]any{}},
			{Hook: hooks.JobFailed, EventID: "e2", JobID: "job-1", Data: map[string]any{}},
			{Hook: hooks.JobFailed, EventID: "e3", JobID: "job-9", Data: map[string]any{}},
		} {
			_, err := h.Call(ctx, env)
			require.NoError(t, err)
		}
		got := drain(t, queues, queue)
		require.Len(t, got, 1)
		require.Equal(t, "job.failed", got[0].Attributes["hook"])
		var detail map[string]any
		require.NoError(t, json.Unmarshal(got[0].Body, &detail))
		require.Equal(t, "e3", detail["event_id"])
	})
}

// drain reads and deletes the events in the queue: the rule's target wraps
// each in EventBridge's event JSON, of which `detail` is what was published.
func drain(t *testing.T, c *awssqs.Client, queue string) []publishtest.Received {
	t.Helper()
	var out []publishtest.Received
	for empty := 0; empty < 2; {
		resp, err := c.ReceiveMessage(context.Background(), &awssqs.ReceiveMessageInput{QueueUrl: aws.String(queue), MaxNumberOfMessages: 10, WaitTimeSeconds: 1})
		require.NoError(t, err)
		if len(resp.Messages) == 0 {
			empty++
			continue
		}
		empty = 0
		for _, m := range resp.Messages {
			var ev struct {
				Source     string          `json:"source"`
				DetailType string          `json:"detail-type"`
				Detail     json.RawMessage `json:"detail"`
			}
			require.NoError(t, json.Unmarshal([]byte(*m.Body), &ev))
			require.Equal(t, "iamigrate", ev.Source)
			out = append(out, publishtest.Received{Body: ev.Detail, ContentType: "application/json", Attributes: map[string]string{"hook": ev.DetailType}})
			_, _ = c.DeleteMessage(context.Background(), &awssqs.DeleteMessageInput{QueueUrl: aws.String(queue), ReceiptHandle: m.ReceiptHandle})
		}
	}
	return out
}
