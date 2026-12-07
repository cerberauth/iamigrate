package amqp

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	amqp091 "github.com/rabbitmq/amqp091-go"
	"github.com/stretchr/testify/require"
)

// TestLiveAMQP runs the shared conformance test against a real RabbitMQ, the
// one of .docker/rabbitmq, and checks publisher confirms and returns:
//
//	docker compose -f .docker/rabbitmq/docker-compose.yml up --wait
//	AMQP_URL=amqp://guest:guest@127.0.0.1:25672/ go test ./pkg/hooks/amqp/... -run TestLiveAMQP
func TestLiveAMQP(t *testing.T) {
	url := os.Getenv("AMQP_URL")
	if url == "" {
		t.Skip("AMQP_URL is not set")
	}
	t.Setenv("IAMIGRATE_TEST_AMQP_URL", url)
	c, err := amqp091.Dial(url)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	ch, err := c.Channel()
	require.NoError(t, err)

	declare := func(t *testing.T) (exchange, queue string) {
		n := time.Now().UnixNano()
		exchange, queue = fmt.Sprintf("ex%d", n), fmt.Sprintf("q%d", n)
		require.NoError(t, ch.ExchangeDeclare(exchange, "topic", false, true, false, false, nil))
		// RabbitMQ 4 refuses transient non-exclusive queues: a durable one,
		// deleted when the test is over
		_, err := ch.QueueDeclare(queue, true, false, false, false, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _, _ = ch.QueueDelete(queue, false, false, false) })
		require.NoError(t, ch.QueueBind(queue, "#", exchange, false, nil))
		return exchange, queue
	}

	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			exchange, queue := declare(t)
			h, err := New(Config{PublishConfig: pc, URLEnv: "IAMIGRATE_TEST_AMQP_URL", Exchange: exchange, RoutingKey: "{hook}"})
			require.NoError(t, err)
			t.Cleanup(func() { _ = h.(interface{ Close() error }).Close() })
			return h, func() []publishtest.Received {
				var out []publishtest.Received
				for {
					d, ok, err := ch.Get(queue, true)
					require.NoError(t, err)
					if !ok {
						return out
					}
					r := publishtest.Received{ID: d.MessageId, ContentType: d.ContentType, Body: d.Body, Attributes: map[string]string{}}
					for k, v := range d.Headers {
						r.Attributes[strings.TrimPrefix(k, "cloudEvents:")] = v.(string)
					}
					out = append(out, r)
				}
			}
		},
		MessageID:  true,
		Binary:     true,
		MaxSize:    900_000,
		Attributes: true,
	})

	t.Run("an unroutable message is a failure, not a message lost", func(t *testing.T) {
		exchange := fmt.Sprintf("unbound%d", time.Now().UnixNano())
		require.NoError(t, ch.ExchangeDeclare(exchange, "topic", false, true, false, false, nil))
		h, err := New(Config{URLEnv: "IAMIGRATE_TEST_AMQP_URL", Exchange: exchange})
		require.NoError(t, err)
		t.Cleanup(func() { _ = h.(interface{ Close() error }).Close() })
		_, err = h.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, EventID: "e", Data: map[string]any{}})
		require.ErrorContains(t, err, "no queue takes the message")
	})

	t.Run("a broker that is not there", func(t *testing.T) {
		t.Setenv("IAMIGRATE_TEST_AMQP_URL", "amqp://guest:hunter2@127.0.0.1:1/")
		h, err := New(Config{URLEnv: "IAMIGRATE_TEST_AMQP_URL", Exchange: "x", Timeout: 2 * time.Second})
		require.NoError(t, err)
		_, err = h.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, EventID: "e", Data: map[string]any{}})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "hunter2")
	})
}
