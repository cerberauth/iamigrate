package servicebus

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azservicebus"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/stretchr/testify/require"
)

// TestLiveServiceBus runs the shared conformance test against the Service Bus
// emulator of .docker/servicebus: a queue with duplicate detection, a
// session queue, and a topic whose subscription filters on the hook and
// outcome properties:
//
//	docker compose -f .docker/servicebus/docker-compose.yml up -d
//	SERVICEBUS_CONNECTION_STRING='Endpoint=sb://127.0.0.1;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=SAS_KEY_VALUE;UseDevelopmentEmulator=true;' \
//	  go test ./pkg/hooks/servicebus/... -run TestLiveServiceBus
func TestLiveServiceBus(t *testing.T) {
	cs := os.Getenv("SERVICEBUS_CONNECTION_STRING")
	if cs == "" {
		t.Skip("SERVICEBUS_CONNECTION_STRING is not set")
	}
	t.Setenv("IAMIGRATE_TEST_SB_CS", cs)
	ctx := context.Background()
	client, err := azservicebus.NewClientFromConnectionString(cs, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close(ctx) })

	build := func(t *testing.T, c Config) hooks.Handler {
		c.ConnectionStringEnv = "IAMIGRATE_TEST_SB_CS"
		h, err := New(c)
		require.NoError(t, err)
		t.Cleanup(func() { _ = h.(interface{ Close() error }).Close() })
		return h
	}

	// drain receives and completes what the receiver holds until it's quiet
	drain := func(t *testing.T, r *azservicebus.Receiver) []*azservicebus.ReceivedMessage {
		t.Helper()
		var out []*azservicebus.ReceivedMessage
		for {
			rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			ms, err := r.ReceiveMessages(rctx, 50, nil)
			cancel()
			if err != nil || len(ms) == 0 {
				return out
			}
			for _, m := range ms {
				require.NoError(t, r.CompleteMessage(ctx, m, nil))
				out = append(out, m)
			}
		}
	}
	received := func(ms []*azservicebus.ReceivedMessage) []publishtest.Received {
		out := make([]publishtest.Received, len(ms))
		for i, m := range ms {
			r := publishtest.Received{Body: m.Body, Attributes: map[string]string{}}
			if m.MessageID != "" {
				r.ID = m.MessageID
			}
			if m.ContentType != nil {
				r.ContentType = *m.ContentType
			}
			for k, v := range m.ApplicationProperties {
				if s, ok := v.(string); ok {
					r.Attributes[k] = s
				}
			}
			out[i] = r
		}
		return out
	}

	t.Run("queue", func(t *testing.T) {
		publishtest.Run(t, publishtest.Harness{
			New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
				r, err := client.NewReceiverForQueue("iamigrate", nil)
				require.NoError(t, err)
				t.Cleanup(func() { _ = r.Close(ctx) })
				drain(t, r) // what an earlier subtest left
				h := build(t, Config{PublishConfig: pc, Entity: "iamigrate", MaxMessageBytes: 200_000})
				return h, func() []publishtest.Received { return received(drain(t, r)) }
			},
			MessageID:    true,
			Deduplicates: true,
			MaxSize:      200_000,
			Attributes:   true,
		})
	})

	t.Run("a session queue gets the job ID as session ID", func(t *testing.T) {
		h := build(t, Config{Entity: "iamigrate-sessions", Sessions: true})
		for _, id := range []string{"e1", "e2", "e3"} {
			_, err := h.Call(ctx, hooks.Envelope{Hook: hooks.StateEnter, EventID: id, JobID: "job-5", Data: map[string]any{}})
			require.NoError(t, err)
		}
		rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		r, err := client.AcceptSessionForQueue(rctx, "iamigrate-sessions", "job-5", nil)
		require.NoError(t, err)
		defer r.Close(ctx)
		var ids []string
		for len(ids) < 3 {
			ms, err := r.ReceiveMessages(rctx, 3, nil)
			require.NoError(t, err)
			for _, m := range ms {
				require.NoError(t, r.CompleteMessage(ctx, m, nil))
				ids = append(ids, m.MessageID)
			}
		}
		require.Equal(t, []string{"e1", "e2", "e3"}, ids, "in order within the session")
	})

	t.Run("a sessionless message is refused by a session queue", func(t *testing.T) {
		h := build(t, Config{Entity: "iamigrate-sessions"})
		_, err := h.Call(ctx, hooks.Envelope{Hook: hooks.JobDone, EventID: "x", JobID: "j", Data: map[string]any{}})
		require.Error(t, err)
	})

	t.Run("a topic subscription filters on the hook and outcome properties", func(t *testing.T) {
		h := build(t, Config{Entity: "iamigrate-topic"})
		all, err := client.NewReceiverForSubscription("iamigrate-topic", "all", nil)
		require.NoError(t, err)
		defer all.Close(ctx)
		failed, err := client.NewReceiverForSubscription("iamigrate-topic", "failed", nil)
		require.NoError(t, err)
		defer failed.Close(ctx)
		drain(t, all)
		drain(t, failed)

		batch := func(id string, outcomes ...string) hooks.Envelope {
			var items []any
			for _, o := range outcomes {
				items = append(items, map[string]any{"source_id": "u", "outcome": o})
			}
			return hooks.Envelope{Hook: hooks.ImportUserResult, EventID: id, JobID: "j", Data: map[string]any{"items": items}}
		}
		for _, env := range []hooks.Envelope{batch("t-ok", "succeeded"), batch("t-failed", "failed"), {Hook: hooks.JobDone, EventID: "t-done", JobID: "j", Data: map[string]any{}}} {
			_, err := h.Call(ctx, env)
			require.NoError(t, err)
		}
		require.Len(t, drain(t, all), 3)
		got := drain(t, failed)
		require.Len(t, got, 1)
		require.Equal(t, "t-failed", got[0].MessageID)
	})
}
