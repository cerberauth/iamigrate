package sns_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssns "github.com/aws/aws-sdk-go-v2/service/sns"
	awssqs "github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/awsutil"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/cerberauth/iamigrate/pkg/hooks/sns"
	"github.com/stretchr/testify/require"
)

// TestLiveSNS runs the shared conformance test against LocalStack: a topic
// (standard, then FIFO) with an SQS queue subscribed, which is where what the
// topic delivered is read. It also checks that a subscription's filter policy
// sees the hook and outcome attributes:
//
//	docker compose -f .docker/localstack/docker-compose.yml up --wait
//	AWS_ENDPOINT_URL=http://127.0.0.1:14566 AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_REGION=eu-west-1 \
//	  go test ./pkg/hooks/sns/... -run TestLiveSNS
func TestLiveSNS(t *testing.T) {
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	if endpoint == "" {
		t.Skip("AWS_ENDPOINT_URL is not set")
	}
	ctx := context.Background()
	cfg, err := awsutil.Load(ctx, "")
	require.NoError(t, err)
	topics := awssns.NewFromConfig(cfg, func(o *awssns.Options) { o.BaseEndpoint = aws.String(endpoint) })
	queues := awssqs.NewFromConfig(cfg, func(o *awssqs.Options) { o.BaseEndpoint = aws.String(endpoint) })

	// setup makes a topic and a queue subscribed to it, with the filter policy if any
	setup := func(t *testing.T, fifo bool, filter string) (topicARN, queueURL string) {
		n := time.Now().UnixNano()
		tname, qname := fmt.Sprintf("iamigrate-t-%d", n), fmt.Sprintf("iamigrate-q-%d", n)
		tattrs, qattrs := map[string]string{}, map[string]string{}
		if fifo {
			tname, qname = tname+".fifo", qname+".fifo"
			tattrs["FifoTopic"], qattrs["FifoQueue"] = "true", "true"
		}
		topic, err := topics.CreateTopic(ctx, &awssns.CreateTopicInput{Name: aws.String(tname), Attributes: tattrs})
		require.NoError(t, err)
		t.Cleanup(func() { _, _ = topics.DeleteTopic(ctx, &awssns.DeleteTopicInput{TopicArn: topic.TopicArn}) })
		q, err := queues.CreateQueue(ctx, &awssqs.CreateQueueInput{QueueName: aws.String(qname), Attributes: qattrs})
		require.NoError(t, err)
		t.Cleanup(func() { _, _ = queues.DeleteQueue(ctx, &awssqs.DeleteQueueInput{QueueUrl: q.QueueUrl}) })
		qa, err := queues.GetQueueAttributes(ctx, &awssqs.GetQueueAttributesInput{QueueUrl: q.QueueUrl, AttributeNames: []sqstypes.QueueAttributeName{sqstypes.QueueAttributeNameQueueArn}})
		require.NoError(t, err)
		attrs := map[string]string{"RawMessageDelivery": "true"}
		if filter != "" {
			attrs["FilterPolicy"] = filter
		}
		_, err = topics.Subscribe(ctx, &awssns.SubscribeInput{
			TopicArn: topic.TopicArn, Protocol: aws.String("sqs"), Endpoint: aws.String(qa.Attributes["QueueArn"]), Attributes: attrs,
		})
		require.NoError(t, err)
		return *topic.TopicArn, *q.QueueUrl
	}

	for _, fifo := range []bool{false, true} {
		name := "standard"
		if fifo {
			name = "fifo"
		}
		t.Run(name, func(t *testing.T) {
			publishtest.Run(t, publishtest.Harness{
				New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
					arn, queue := setup(t, fifo, "")
					h, err := sns.New(sns.Config{PublishConfig: pc, TopicARN: arn, EndpointURL: endpoint})
					require.NoError(t, err)
					return h, func() []publishtest.Received { return drain(t, queues, queue) }
				},
				MessageID:    fifo,
				Deduplicates: fifo,
				MaxSize:      250_000,
				Attributes:   true,
			})
		})
	}

	t.Run("a subscription filters on the outcome attribute", func(t *testing.T) {
		arn, queue := setup(t, false, `{"outcome": ["failed"], "hook": ["import.user.result"]}`)
		h, err := sns.New(sns.Config{TopicARN: arn, EndpointURL: endpoint})
		require.NoError(t, err)
		batch := func(id string, outcomes ...string) hooks.Envelope {
			var items []any
			for _, o := range outcomes {
				items = append(items, map[string]any{"source_id": "u", "outcome": o})
			}
			return hooks.Envelope{Hook: hooks.ImportUserResult, EventID: id, JobID: "j", Data: map[string]any{"items": items}}
		}
		for _, env := range []hooks.Envelope{batch("e-ok", "succeeded"), batch("e-failed", "failed", "failed"), batch("e-mixed", "succeeded", "failed")} {
			_, err := h.Call(ctx, env)
			require.NoError(t, err)
		}
		got := drain(t, queues, queue)
		require.Len(t, got, 1, "only the failed batch matches")
		require.Equal(t, "e-failed", got[0].Attributes["event_id"])
	})
}

// drain reads and deletes everything the queue holds.
func drain(t *testing.T, c *awssqs.Client, queue string) []publishtest.Received {
	t.Helper()
	var out []publishtest.Received
	for empty := 0; empty < 2; {
		resp, err := c.ReceiveMessage(context.Background(), &awssqs.ReceiveMessageInput{
			QueueUrl: aws.String(queue), MaxNumberOfMessages: 10, WaitTimeSeconds: 1,
			MessageAttributeNames:       []string{"All"},
			MessageSystemAttributeNames: []sqstypes.MessageSystemAttributeName{sqstypes.MessageSystemAttributeNameAll},
		})
		require.NoError(t, err)
		if len(resp.Messages) == 0 {
			empty++
			continue
		}
		empty = 0
		for _, m := range resp.Messages {
			r := publishtest.Received{Body: []byte(*m.Body), ContentType: "application/json", Attributes: map[string]string{}}
			r.ID = m.Attributes[string(sqstypes.MessageSystemAttributeNameMessageDeduplicationId)]
			for k, v := range m.MessageAttributes {
				r.Attributes[k] = *v.StringValue
			}
			out = append(out, r)
			_, _ = c.DeleteMessage(context.Background(), &awssqs.DeleteMessageInput{QueueUrl: aws.String(queue), ReceiptHandle: m.ReceiptHandle})
		}
	}
	return out
}
