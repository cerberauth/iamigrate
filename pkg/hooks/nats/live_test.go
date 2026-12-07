package nats_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	hnats "github.com/cerberauth/iamigrate/pkg/hooks/nats"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/stretchr/testify/require"
)

// TestLiveNATS runs the shared conformance test against a real NATS server,
// as core messages and through JetStream, which deduplicates on the event ID:
//
//	docker compose -f .docker/nats/docker-compose.yml up --wait
//	NATS_URL=nats://127.0.0.1:14222 NATS_TOKEN=s3cret go test ./pkg/hooks/nats/... -run TestLiveNATS
func TestLiveNATS(t *testing.T) {
	url := os.Getenv("NATS_URL")
	if url == "" {
		t.Skip("NATS_URL is not set")
	}
	var opts []nats.Option
	if tok := os.Getenv("NATS_TOKEN"); tok != "" {
		t.Setenv("IAMIGRATE_TEST_NATS_TOKEN", tok)
		opts = append(opts, nats.Token(tok))
	}
	nc, err := nats.Connect(url, opts...)
	require.NoError(t, err)
	t.Cleanup(nc.Close)

	build := func(t *testing.T, subject string, js bool, pc hooks.PublishConfig) hooks.Handler {
		cfg := hnats.Config{PublishConfig: pc, URL: url, Subject: subject + ".{hook}", JetStream: js}
		if os.Getenv("NATS_TOKEN") != "" {
			cfg.TokenEnv = "IAMIGRATE_TEST_NATS_TOKEN"
		}
		h, err := hnats.New(cfg)
		require.NoError(t, err)
		t.Cleanup(func() {
			if c, ok := h.(interface{ Close() error }); ok {
				_ = c.Close()
			}
		})
		return h
	}

	t.Run("core", func(t *testing.T) {
		publishtest.Run(t, publishtest.Harness{
			New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
				subject := fmt.Sprintf("core%d", time.Now().UnixNano())
				sub, err := nc.SubscribeSync(subject + ".>")
				require.NoError(t, err)
				require.NoError(t, nc.Flush())
				t.Cleanup(func() { _ = sub.Unsubscribe() })
				return build(t, subject, false, pc), func() []publishtest.Received {
					var msgs []*nats.Msg
					for {
						m, err := sub.NextMsg(500 * time.Millisecond)
						if err != nil {
							break
						}
						msgs = append(msgs, m)
					}
					return receive(msgs)
				}
			},
			MessageID:  true,
			Binary:     true,
			MaxSize:    900_000,
			Attributes: true,
		})
	})

	t.Run("jetstream", func(t *testing.T) {
		js, err := jetstream.New(nc)
		require.NoError(t, err)
		publishtest.Run(t, publishtest.Harness{
			New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
				name := fmt.Sprintf("ST%d", time.Now().UnixNano())
				subject := fmt.Sprintf("js%d", time.Now().UnixNano())
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				stream, err := js.CreateStream(ctx, jetstream.StreamConfig{Name: name, Subjects: []string{subject + ".>"}})
				require.NoError(t, err)
				t.Cleanup(func() { _ = js.DeleteStream(context.Background(), name) })
				return build(t, subject, true, pc), func() []publishtest.Received {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					info, err := stream.Info(ctx)
					require.NoError(t, err)
					var msgs []*nats.Msg
					for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
						raw, err := stream.GetMsg(ctx, seq)
						require.NoError(t, err)
						msgs = append(msgs, &nats.Msg{Subject: raw.Subject, Header: nats.Header(raw.Header), Data: raw.Data})
					}
					return receive(msgs)
				}
			},
			MessageID:    true,
			Deduplicates: true,
			Binary:       true,
			MaxSize:      900_000,
			Attributes:   true,
		})
	})
}
