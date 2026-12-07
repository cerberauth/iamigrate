package kafka_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/kafka"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kgo"
)

// fakeProducer keeps the records it is given, like a broker that accepted them.
type fakeProducer struct {
	mu   sync.Mutex
	recs []*kgo.Record
	err  error
}

func (f *fakeProducer) ProduceSync(_ context.Context, rs ...*kgo.Record) kgo.ProduceResults {
	f.mu.Lock()
	defer f.mu.Unlock()
	var res kgo.ProduceResults
	for _, r := range rs {
		if f.err == nil {
			f.recs = append(f.recs, r)
		}
		res = append(res, kgo.ProduceResult{Record: r, Err: f.err})
	}
	return res
}

func (f *fakeProducer) Close() {}

// received reads the records as a consumer of the topic would: the headers
// back into message attributes, a ce_ prefix removed.
func received(recs []*kgo.Record) []publishtest.Received {
	out := make([]publishtest.Received, len(recs))
	for i, r := range recs {
		rc := publishtest.Received{Body: r.Value, Attributes: map[string]string{}}
		for _, h := range r.Headers {
			switch {
			case h.Key == "content-type":
				rc.ContentType = string(h.Value)
			default:
				rc.Attributes[strings.TrimPrefix(h.Key, "ce_")] = string(h.Value)
			}
		}
		out[i] = rc
	}
	return out
}

func TestKafkaConforms(t *testing.T) {
	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			fp := &fakeProducer{}
			tr := kafka.NewTransport(fp, kafka.Config{Topic: "events"})
			return hooks.NewPublisher(tr, pc), func() []publishtest.Received { return received(fp.recs) }
		},
		Binary:     true,
		MaxSize:    900_000,
		Attributes: true,
	})
}

func TestRecordIsKeyedByTheJobAndCarriesItsMetadataAsHeaders(t *testing.T) {
	h := func(r *kgo.Record, k string) string {
		for _, hd := range r.Headers {
			if hd.Key == k {
				return string(hd.Value)
			}
		}
		return "<none>"
	}
	r := kafka.Record("events", hooks.Message{
		ID: "e1", Hook: "job.done", JobID: "job-7", ContentType: "application/json", Body: []byte(`{}`),
		Attributes: map[string]string{"hook": "job.done", "event_id": "e1", "job_id": "job-7"},
	})
	require.Equal(t, "events", r.Topic)
	require.Equal(t, "job-7", string(r.Key), "a job's events share a partition, in order")
	require.Equal(t, "job.done", h(r, "hook"))
	require.Equal(t, "e1", h(r, "event_id"))
	require.Equal(t, "application/json", h(r, "content-type"))

	bin := kafka.Record("events", hooks.Message{
		JobID: "job-7", ContentType: "application/json", Body: []byte(`{}`), Binary: true,
		Attributes: map[string]string{"specversion": "1.0", "id": "e1", "type": "io.cerberauth.iamigrate.job.done", "source": "urn:iamigrate:job:job-7"},
	})
	require.Equal(t, "1.0", h(bin, "ce_specversion"), "the Kafka protocol binding prefixes attributes with ce_")
	require.Equal(t, "e1", h(bin, "ce_id"))
	require.Equal(t, "<none>", h(bin, "specversion"))

	standalone := kafka.Record("events", hooks.Message{ContentType: "application/json", Body: []byte(`{}`)})
	require.Nil(t, standalone.Key, "a standalone command has no job to key by")
}

func TestPublishFailsWhenTheBrokerDoesntAccept(t *testing.T) {
	fp := &fakeProducer{err: context.DeadlineExceeded}
	p := hooks.NewPublisher(kafka.NewTransport(fp, kafka.Config{Topic: "events"}), hooks.PublishConfig{})
	_, err := p.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, EventID: "e", Data: map[string]any{}})
	require.ErrorContains(t, err, "kafka:")
}

func TestConfigIsChecked(t *testing.T) {
	const ok = "brokers: [kafka:9092], topic: t"
	for name, tc := range map[string]struct{ yaml, want string }{
		"no brokers":   {"topic: t", "brokers is required"},
		"url brokers":  {"brokers: ['kafka://x:9092'], topic: t", "must be host:port"},
		"no topic":     {"brokers: [kafka:9092]", "topic is required"},
		"bad format":   {ok + ", format: xml", "format must be"},
		"bad mech":     {ok + ", tls: {}, sasl: {mechanism: kerberos, username: u, password_env: X}", "sasl.mechanism must be"},
		"no user":      {ok + ", tls: {}, sasl: {mechanism: plain, password_env: X}", "sasl.username is required"},
		"no password":  {ok + ", tls: {}, sasl: {mechanism: plain, username: u}", "exactly one of password_env"},
		"clear sasl":   {ok + ", sasl: {mechanism: plain, username: u, password_env: X}", "send the password in the clear"},
		"inline pw":    {ok + ", tls: {}, sasl: {mechanism: plain, username: u, password: x}", "field password not found"},
		"valid":        {ok + ", tls: {}, sasl: {mechanism: scram-sha-512, username: u, password_env: X}, mode: x, format: cloudevents", "mode must be"},
		"valid binary": {ok + ", format: cloudevents, mode: binary", ""},
		"local sasl":   {ok + ", allow_plaintext_auth: true, sasl: {mechanism: plain, username: u, password_env: X}", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {kafka: {" + tc.yaml + "}}}\n"))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestKafkaOnlyServesNotifyEvents(t *testing.T) {
	const h = "version: 1\nhandlers: {bus: {kafka: {brokers: [kafka:9092], topic: t}}}\n"
	_, err := hooks.Parse([]byte(h + "events: {import.user.result: {handler: bus}, job.done: {handler: bus}}"))
	require.NoError(t, err)
	_, err = hooks.Parse([]byte(h + "events: {import.before: {handler: bus}}"))
	require.ErrorContains(t, err, `handler "bus" (kafka) only publishes and can't answer: veto event import.before`)
}

func TestMissingPasswordStopsTheRunBeforeAnyStep(t *testing.T) {
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {kafka: {brokers: [kafka:9092], topic: t, tls: {}, sasl: {mechanism: plain, username: u, password_env: KAFKA_TEST_UNSET}}}}\n"))
	require.NoError(t, err)
	_, err = hooks.New(cfg)
	require.ErrorContains(t, err, "$KAFKA_TEST_UNSET is not set")
}
