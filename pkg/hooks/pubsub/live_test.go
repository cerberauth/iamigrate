package pubsub

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	gpubsub "cloud.google.com/go/pubsub/v2"
	"cloud.google.com/go/pubsub/v2/apiv1/pubsubpb"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/stretchr/testify/require"
)

// TestLivePubSub runs the shared conformance test against the Pub/Sub
// emulator, and checks that a job's events arrive in order with an ordering
// key on a subscription with message ordering:
//
//	docker compose -f .docker/pubsub/docker-compose.yml up -d
//	PUBSUB_EMULATOR_HOST=127.0.0.1:18681 go test ./pkg/hooks/pubsub/... -run TestLivePubSub
func TestLivePubSub(t *testing.T) {
	if os.Getenv("PUBSUB_EMULATOR_HOST") == "" {
		t.Skip("PUBSUB_EMULATOR_HOST is not set")
	}
	ctx := context.Background()
	const project = "iamigrate-test"
	client, err := gpubsub.NewClient(ctx, project)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	setup := func(t *testing.T, ordering bool) (topic, sub string) {
		n := time.Now().UnixNano()
		topic = fmt.Sprintf("projects/%s/topics/t%d", project, n)
		sub = fmt.Sprintf("projects/%s/subscriptions/s%d", project, n)
		_, err := client.TopicAdminClient.CreateTopic(ctx, &pubsubpb.Topic{Name: topic})
		require.NoError(t, err)
		_, err = client.SubscriptionAdminClient.CreateSubscription(ctx, &pubsubpb.Subscription{Name: sub, Topic: topic, EnableMessageOrdering: ordering, AckDeadlineSeconds: 30})
		require.NoError(t, err)
		return topic, sub
	}

	// pull reads the subscription until nothing more arrives
	pull := func(t *testing.T, sub string) []*gpubsub.Message {
		rctx, cancel := context.WithCancel(ctx)
		defer cancel()
		var (
			mu   sync.Mutex
			msgs []*gpubsub.Message
			last = time.Now()
		)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = client.Subscriber(sub).Receive(rctx, func(_ context.Context, m *gpubsub.Message) {
				m.Ack()
				mu.Lock()
				msgs = append(msgs, m)
				last = time.Now()
				mu.Unlock()
			})
		}()
		for {
			time.Sleep(150 * time.Millisecond)
			mu.Lock()
			quiet := time.Since(last)
			mu.Unlock()
			if quiet > 1500*time.Millisecond {
				break
			}
		}
		cancel()
		<-done
		mu.Lock()
		defer mu.Unlock()
		return append([]*gpubsub.Message(nil), msgs...)
	}

	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			topic, sub := setup(t, false)
			h, err := New(Config{PublishConfig: pc, Topic: topic, MaxMessageBytes: 400_000})
			require.NoError(t, err)
			t.Cleanup(func() { _ = h.(interface{ Close() error }).Close() })
			return h, func() []publishtest.Received { return received(pull(t, sub)) }
		},
		Binary:     true,
		MaxSize:    400_000,
		Attributes: true,
	})

	t.Run("a job's events arrive in order with the job ID as ordering key", func(t *testing.T) {
		topic, sub := setup(t, true)
		h, err := New(Config{Topic: topic, Ordering: true})
		require.NoError(t, err)
		t.Cleanup(func() { _ = h.(interface{ Close() error }).Close() })
		const n = 15
		for i := range n {
			_, err := h.Call(ctx, hooks.Envelope{Hook: hooks.StateEnter, EventID: fmt.Sprintf("e%02d", i), JobID: "job-9", Data: map[string]any{"i": i}})
			require.NoError(t, err)
		}
		got := pull(t, sub)
		require.Len(t, got, n)
		for i, m := range got {
			require.Equal(t, fmt.Sprintf("e%02d", i), m.Attributes["event_id"], "in the order published")
			require.Equal(t, "job-9", m.OrderingKey)
			require.True(t, strings.HasPrefix(m.Attributes["hook"], "state"))
		}
	})
}
