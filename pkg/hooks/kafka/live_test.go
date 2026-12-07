package kafka_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/kafka"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// TestLiveKafka runs the shared conformance test against a real Kafka API,
// the Redpanda of .docker/redpanda:
//
//	docker compose -f .docker/redpanda/docker-compose.yml up --wait
//	KAFKA_BROKERS=127.0.0.1:19092 go test ./pkg/hooks/kafka/... -run TestLiveKafka
func TestLiveKafka(t *testing.T) {
	brokers := os.Getenv("KAFKA_BROKERS")
	if brokers == "" {
		t.Skip("KAFKA_BROKERS is not set")
	}
	seeds := strings.Split(brokers, ",")
	admin, err := kgo.NewClient(kgo.SeedBrokers(seeds...))
	require.NoError(t, err)
	t.Cleanup(admin.Close)

	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			topic := fmt.Sprintf("iamigrate-test-%d", time.Now().UnixNano())
			createTopic(t, admin, topic)
			h, err := kafka.New(kafka.Config{PublishConfig: pc, Brokers: seeds, Topic: topic})
			require.NoError(t, err)
			t.Cleanup(func() {
				if c, ok := h.(interface{ Close() error }); ok {
					_ = c.Close()
				}
			})
			return h, func() []publishtest.Received { return consume(t, seeds, topic) }
		},
		Binary:     true,
		MaxSize:    900_000,
		Attributes: true,
	})
}

func createTopic(t *testing.T, cl *kgo.Client, topic string) {
	t.Helper()
	req := kmsg.NewPtrCreateTopicsRequest()
	rt := kmsg.NewCreateTopicsRequestTopic()
	rt.Topic, rt.NumPartitions, rt.ReplicationFactor = topic, 3, 1
	req.Topics = append(req.Topics, rt)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := req.RequestWith(ctx, cl)
	require.NoError(t, err)
	for _, tr := range resp.Topics {
		require.NoError(t, kerr.ErrorForCode(tr.ErrorCode), tr.ErrorMessage)
	}
}

// consume reads what the topic holds, waiting until nothing more arrives.
func consume(t *testing.T, seeds []string, topic string) []publishtest.Received {
	t.Helper()
	cl, err := kgo.NewClient(kgo.SeedBrokers(seeds...), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	require.NoError(t, err)
	defer cl.Close()
	var recs []*kgo.Record
	deadline := time.Now().Add(20 * time.Second)
	quiet := 0
	for time.Now().Before(deadline) && quiet < 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
		fetches := cl.PollFetches(ctx)
		cancel()
		n := len(recs)
		fetches.EachRecord(func(r *kgo.Record) { recs = append(recs, r) })
		if len(recs) == n && n > 0 {
			quiet++
		} else {
			quiet = 0
		}
	}
	// a topic's partitions are read in no global order: restore the one the
	// producer wrote in
	sortByTimestamp(recs)
	return received(recs)
}

func sortByTimestamp(recs []*kgo.Record) {
	for i := 1; i < len(recs); i++ {
		for j := i; j > 0 && (recs[j].Timestamp.Before(recs[j-1].Timestamp)); j-- {
			recs[j], recs[j-1] = recs[j-1], recs[j]
		}
	}
}
