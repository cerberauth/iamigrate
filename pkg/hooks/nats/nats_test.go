package nats_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	hnats "github.com/cerberauth/iamigrate/pkg/hooks/nats"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/nats-io/nats.go"
	"github.com/stretchr/testify/require"
)

// fake is a NATS server that kept what it was sent.
type fake struct {
	mu   sync.Mutex
	msgs []*nats.Msg
	err  error
	max  int
}

func (f *fake) send(_ context.Context, m *nats.Msg) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.msgs = append(f.msgs, m)
	return nil
}

func receive(msgs []*nats.Msg) []publishtest.Received {
	out := make([]publishtest.Received, len(msgs))
	for i, m := range msgs {
		r := publishtest.Received{ID: m.Header.Get(hnats.HeaderMsgID), ContentType: m.Header.Get("Content-Type"), Body: m.Data, Attributes: map[string]string{}}
		for k, v := range m.Header {
			switch {
			case strings.HasPrefix(k, "ce-"):
				r.Attributes[strings.TrimPrefix(k, "ce-")] = v[0]
			case k == hnats.HeaderHook:
				r.Attributes["hook"] = v[0]
			case k == hnats.HeaderEventID:
				r.Attributes["event_id"] = v[0]
			case k == hnats.HeaderJobID:
				r.Attributes["job_id"] = v[0]
			}
		}
		out[i] = r
	}
	return out
}

func TestNATSConforms(t *testing.T) {
	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			f := &fake{}
			tr := hnats.NewTransport(f.send, hnats.Config{Subject: "iamigrate.{hook}"})
			return hooks.NewPublisher(tr, pc), func() []publishtest.Received { return receive(f.msgs) }
		},
		MessageID:  true,
		Binary:     true,
		MaxSize:    900_000,
		Attributes: true,
	})
}

func TestSubjectPerHookThroughATemplate(t *testing.T) {
	require.Equal(t, "iamigrate.import.user.result", hnats.SubjectFor("iamigrate.{hook}", "import.user.result"))
	require.Equal(t, "iamigrate.events", hnats.SubjectFor("iamigrate.events", "job.done"))

	f := &fake{}
	p := hooks.NewPublisher(hnats.NewTransport(f.send, hnats.Config{Subject: "iamigrate.{hook}"}), hooks.PublishConfig{})
	_, err := p.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, EventID: "e1", JobID: "j", Data: map[string]any{}})
	require.NoError(t, err)
	require.Equal(t, "iamigrate.job.done", f.msgs[0].Subject)
	require.Equal(t, "e1", f.msgs[0].Header.Get("Nats-Msg-Id"), "the event ID, so a JetStream stream deduplicates it")
}

func TestServerLimitSplitsBatches(t *testing.T) {
	f := &fake{}
	tr := hnats.NewTransport(f.send, hnats.Config{Subject: "s", MaxMessageBytes: 5 << 20})
	require.Equal(t, 5<<20, tr.MaxSize())
	tr2 := hnats.NewTransport(f.send, hnats.Config{Subject: "s"})
	require.Equal(t, 900_000, tr2.MaxSize())
}

func TestPublishFailsWhenTheBrokerDoesnt(t *testing.T) {
	f := &fake{err: errors.New("nats: no responders available for request")}
	p := hooks.NewPublisher(hnats.NewTransport(f.send, hnats.Config{Subject: "s"}), hooks.PublishConfig{})
	_, err := p.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, EventID: "e", Data: map[string]any{}})
	require.ErrorContains(t, err, "nats: nats: no responders")
}

func TestConfigIsChecked(t *testing.T) {
	const ok = "url: nats://nats:4222, subject: 'iamigrate.{hook}'"
	for name, tc := range map[string]struct{ yaml, want string }{
		"no url":         {"subject: s", "url is required"},
		"http url":       {"url: 'http://x', subject: s", "must be a nats:// or tls:// URL"},
		"no subject":     {"url: nats://x", "subject is required"},
		"wildcard":       {"url: nats://x, subject: 'a.*'", "can't hold spaces or the wildcards"},
		"empty token":    {"url: nats://x, subject: 'a..b'", "empty token"},
		"placeholder":    {"url: nats://x, subject: 'a.{job}'", "the only placeholder is {hook}"},
		"two auths":      {ok + ", creds_file: f, token_env: T", "at most one of creds_file"},
		"two tokens":     {ok + ", token_env: T, token_file: f", "at most one of token_env and token_file"},
		"bad format":     {ok + ", format: xml", "format must be"},
		"inline token":   {ok + ", token: x", "field token not found"},
		"several urls":   {"url: 'nats://a:4222, nats://b:4222', subject: s", ""},
		"jetstream":      {ok + ", jetstream: true, token_env: T", ""},
		"cloud events":   {ok + ", format: cloudevents, mode: binary, creds_file: /x.creds", ""},
		"tls with CA":    {"url: tls://x:4222, subject: s, ca_file: /ca.pem", ""},
		"unknown option": {ok + ", queue: q", "field queue not found"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {nats: {" + tc.yaml + "}}}\n"))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestNATSOnlyServesNotifyEvents(t *testing.T) {
	const h = "version: 1\nhandlers: {bus: {nats: {url: 'nats://x', subject: s}}}\n"
	_, err := hooks.Parse([]byte(h + "events: {job.done: {handler: bus}}"))
	require.NoError(t, err)
	_, err = hooks.Parse([]byte(h + "events: {validate.after: {handler: bus}}"))
	require.ErrorContains(t, err, `handler "bus" (nats) only publishes and can't answer: decide event validate.after`)
}

func TestMissingTokenStopsTheRunBeforeAnyStep(t *testing.T) {
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {nats: {url: 'nats://x', subject: s, token_env: NATS_TEST_UNSET}}}\n"))
	require.NoError(t, err)
	_, err = hooks.New(cfg)
	require.ErrorContains(t, err, "$NATS_TEST_UNSET is not set")
}
