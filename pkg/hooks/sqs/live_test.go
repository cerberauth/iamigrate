package sqs_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssqs "github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/awsutil"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/cerberauth/iamigrate/pkg/hooks/sqs"
	"github.com/stretchr/testify/require"
)

// TestLiveSQS runs the shared conformance test against LocalStack, on a
// standard and a FIFO queue (the FIFO one deduplicates on the event ID):
//
//	docker compose -f .docker/localstack/docker-compose.yml up --wait
//	AWS_ENDPOINT_URL=http://127.0.0.1:14566 AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_REGION=eu-west-1 \
//	  go test ./pkg/hooks/sqs/... -run TestLiveSQS
func TestLiveSQS(t *testing.T) {
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	if endpoint == "" {
		t.Skip("AWS_ENDPOINT_URL is not set")
	}
	ctx := context.Background()
	cfg, err := awsutil.Load(ctx, "")
	require.NoError(t, err)
	client := awssqs.NewFromConfig(cfg, func(o *awssqs.Options) { o.BaseEndpoint = aws.String(endpoint) })

	for _, fifo := range []bool{false, true} {
		name := "standard"
		if fifo {
			name = "fifo"
		}
		t.Run(name, func(t *testing.T) {
			publishtest.Run(t, publishtest.Harness{
				New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
					qname := fmt.Sprintf("iamigrate-test-%d", time.Now().UnixNano())
					attrs := map[string]string{}
					if fifo {
						qname += ".fifo"
						attrs["FifoQueue"] = "true"
					}
					q, err := client.CreateQueue(ctx, &awssqs.CreateQueueInput{QueueName: aws.String(qname), Attributes: attrs})
					require.NoError(t, err)
					t.Cleanup(func() { _, _ = client.DeleteQueue(ctx, &awssqs.DeleteQueueInput{QueueUrl: q.QueueUrl}) })
					h, err := sqs.New(sqs.Config{PublishConfig: pc, QueueURL: *q.QueueUrl, EndpointURL: endpoint})
					require.NoError(t, err)
					return h, func() []publishtest.Received { return drain(t, client, *q.QueueUrl) }
				},
				MessageID:    fifo,
				Deduplicates: fifo,
				MaxSize:      250_000,
				Attributes:   true,
			})
		})
	}
}

// drain reads and deletes everything the queue holds.
func drain(t *testing.T, c *awssqs.Client, queue string) []publishtest.Received {
	t.Helper()
	var out []publishtest.Received
	for empty := 0; empty < 2; {
		resp, err := c.ReceiveMessage(context.Background(), &awssqs.ReceiveMessageInput{
			QueueUrl: aws.String(queue), MaxNumberOfMessages: 10, WaitTimeSeconds: 1,
			MessageAttributeNames:       []string{"All"},
			MessageSystemAttributeNames: []types.MessageSystemAttributeName{types.MessageSystemAttributeNameAll},
		})
		require.NoError(t, err)
		if len(resp.Messages) == 0 {
			empty++
			continue
		}
		empty = 0
		for _, m := range resp.Messages {
			r := publishtest.Received{Body: []byte(*m.Body), ContentType: "application/json", Attributes: map[string]string{}}
			r.ID = m.Attributes[string(types.MessageSystemAttributeNameMessageDeduplicationId)]
			for k, v := range m.MessageAttributes {
				r.Attributes[k] = *v.StringValue
			}
			out = append(out, r)
			_, _ = c.DeleteMessage(context.Background(), &awssqs.DeleteMessageInput{QueueUrl: aws.String(queue), ReceiptHandle: m.ReceiptHandle})
		}
	}
	return out
}
