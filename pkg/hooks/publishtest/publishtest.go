// Package publishtest is the conformance test every publish-only handler
// kind runs, against its own broker (a container, an emulator, recorded
// responses): it checks what the hooks reference promises of all of them.
package publishtest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/stretchr/testify/require"
)

// Received is a message as the broker holds it.
type Received struct {
	// ID is the message ID or deduplication key the transport carries, ""
	// when it has none.
	ID          string
	ContentType string
	Body        []byte
	// Attributes are the headers or attributes carried: hook, event_id and
	// job_id for the iamigrate format, or the CloudEvents attributes by
	// plain name (prefix removed) in binary mode.
	Attributes map[string]string
}

// Harness connects the conformance test to a kind.
type Harness struct {
	// New returns a handler of the kind, configured with pc and sending to
	// a fresh destination, and a function listing what that destination
	// received so far, in order. It fails t if the broker is unavailable.
	New func(t *testing.T, pc hooks.PublishConfig) (h hooks.Handler, received func() []Received)
	// MessageID is set when the transport has a message ID or a
	// deduplication key, which must then be the event ID.
	MessageID bool
	// Binary is set when the kind supports CloudEvents binary mode.
	Binary bool
	// MaxSize is the broker's largest message, 0 when none matters: a test
	// of splitting runs with it.
	MaxSize int
	// CloudEventsOnly is set when the destination takes CloudEvents and
	// nothing else (Event Grid): the handler sends them whatever the format
	// asked for, so the iamigrate format isn't tested and the other tests
	// read CloudEvents.
	CloudEventsOnly bool
	// Deduplicates is set when the destination drops a second message with
	// the same message ID (a JetStream stream, a FIFO queue): the same event
	// published twice then arrives once.
	Deduplicates bool
	// Attributes is set when the iamigrate format carries hook, event_id
	// and job_id as attributes.
	Attributes bool
}

const jobID = "job-7"

// nonce differs on every run of the test, so a destination that remembers
// message IDs for a while (a queue's duplicate detection) doesn't drop what
// an earlier run sent.
var nonce = fmt.Sprint(time.Now().UnixNano())

// envelope builds the envelope of a subtest. Its event ID is derived from the
// subtest, so one that deduplicates on it (a queue with duplicate detection)
// doesn't drop what another subtest sent.
func envelope(t *testing.T, hook string, items int) hooks.Envelope {
	list := make([]any, items)
	for i := range list {
		list[i] = map[string]any{"source_id": fmt.Sprintf("user-%05d", i), "outcome": "succeeded", "follow_ups": []string{"password_reset"}}
	}
	return hooks.Envelope{
		Version: hooks.Version, Hook: hook, EventID: hooks.EventID(jobID+"/"+nonce+t.Name(), hook, "importing", 1),
		JobID: jobID, State: "importing", Batch: &hooks.BatchInfo{Index: 1, Size: items},
		Data: map[string]any{"items": list},
	}
}

// sentEvent is the part of a published message the tests compare.
type sentEvent struct {
	ID    string
	Items []any
}

// sent decodes a published body: the envelope, or a CloudEvent for a
// destination that only takes those.
func sent(t *testing.T, h Harness, body []byte) sentEvent {
	t.Helper()
	if h.CloudEventsOnly {
		var ev struct {
			ID   string `json:"id"`
			Data struct {
				Items []any `json:"items"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(body, &ev))
		return sentEvent{ID: ev.ID, Items: ev.Data.Items}
	}
	var env hooks.Envelope
	require.NoError(t, json.Unmarshal(body, &env))
	items, _ := env.Data.(map[string]any)["items"].([]any)
	return sentEvent{ID: env.EventID, Items: items}
}

// Run runs the conformance test.
func Run(t *testing.T, h Harness) {
	t.Run("never answers", func(t *testing.T) {
		handler, _ := h.New(t, hooks.PublishConfig{})
		_, ok := handler.(hooks.PublishOnly)
		require.True(t, ok, "the handler must implement hooks.PublishOnly")
		raw, err := handler.Call(context.Background(), envelope(t, hooks.ImportUserResult, 1))
		require.NoError(t, err)
		require.Empty(t, raw)
	})

	if !h.CloudEventsOnly {
		t.Run("iamigrate format", func(t *testing.T) {
			handler, received := h.New(t, hooks.PublishConfig{})
			env := envelope(t, hooks.ImportUserResult, 3)
			_, err := handler.Call(context.Background(), env)
			require.NoError(t, err)
			got := received()
			require.Len(t, got, 1)
			var sent hooks.Envelope
			require.NoError(t, json.Unmarshal(got[0].Body, &sent))
			require.Equal(t, env.EventID, sent.EventID)
			require.Equal(t, env.Hook, sent.Hook)
			require.Equal(t, jobID, sent.JobID)
			require.Len(t, sent.Data.(map[string]any)["items"], 3)
			if h.MessageID {
				require.Equal(t, env.EventID, got[0].ID, "the event ID is the message ID")
			}
			if h.Attributes {
				require.Equal(t, env.Hook, got[0].Attributes["hook"])
				require.Equal(t, env.EventID, got[0].Attributes["event_id"])
				require.Equal(t, jobID, got[0].Attributes["job_id"])
			}
		})
	}

	t.Run("cloudevents structured", func(t *testing.T) {
		handler, received := h.New(t, hooks.PublishConfig{Format: hooks.FormatCloudEvents})
		env := envelope(t, hooks.ImportAfter, 1)
		_, err := handler.Call(context.Background(), env)
		require.NoError(t, err)
		got := received()
		require.Len(t, got, 1)
		var ev map[string]any
		require.NoError(t, json.Unmarshal(got[0].Body, &ev))
		require.Equal(t, "1.0", ev["specversion"])
		require.Equal(t, env.EventID, ev["id"])
		require.Equal(t, hooks.CloudEventsTypePrefix+"import.after", ev["type"])
		require.Contains(t, ev["source"], jobID)
		require.Equal(t, "application/json", ev["datacontenttype"])
		require.NotNil(t, ev["data"])
		if h.MessageID {
			require.Equal(t, env.EventID, got[0].ID)
		}
	})

	if h.Binary {
		t.Run("cloudevents binary", func(t *testing.T) {
			handler, received := h.New(t, hooks.PublishConfig{Format: hooks.FormatCloudEvents, Mode: hooks.ModeBinary})
			env := envelope(t, hooks.ImportAfter, 2)
			_, err := handler.Call(context.Background(), env)
			require.NoError(t, err)
			got := received()
			require.Len(t, got, 1)
			require.Equal(t, "1.0", got[0].Attributes["specversion"])
			require.Equal(t, env.EventID, got[0].Attributes["id"])
			require.Equal(t, hooks.CloudEventsTypePrefix+"import.after", got[0].Attributes["type"])
			require.Contains(t, got[0].Attributes["source"], jobID)
			var data map[string]any
			require.NoError(t, json.Unmarshal(got[0].Body, &data), "the body is the event's data alone")
			require.Len(t, data["items"], 2)
			require.NotContains(t, data, "specversion")
		})
	}

	t.Run("never carries credentials", func(t *testing.T) {
		for _, pc := range []hooks.PublishConfig{{}, {Format: hooks.FormatCloudEvents}} {
			handler, received := h.New(t, pc)
			env := envelope(t, hooks.ImportAfter, 1)
			env.EventID = hooks.EventID(jobID+"/"+nonce+t.Name()+"/"+pc.Format, env.Hook, "importing", 1)
			env.Data = map[string]any{"report": map[string]any{
				"succeeded": []string{"u1"},
				"user":      map[string]any{"password_hash": "$2b$04$abc", "mfa": map[string]any{"totp_secret": "JBSWY3DP"}, "email": "a@example.com"},
			}}
			_, err := handler.Call(context.Background(), env)
			require.NoError(t, err)
			body := string(received()[0].Body)
			for _, secret := range []string{"password_hash", "$2b$04$abc", "totp_secret", "JBSWY3DP"} {
				require.NotContains(t, body, secret)
			}
			require.True(t, strings.Contains(body, "a@example.com"), "what isn't a credential is kept")
		}
	})

	t.Run("the same event has the same message ID", func(t *testing.T) {
		handler, received := h.New(t, hooks.PublishConfig{})
		env := envelope(t, hooks.ImportUserResult, 1)
		for range 2 {
			_, err := handler.Call(context.Background(), env)
			require.NoError(t, err)
		}
		got := received()
		if h.Deduplicates {
			require.Len(t, got, 1, "the destination deduplicates on the event ID")
			return
		}
		require.GreaterOrEqual(t, len(got), 2)
		require.Equal(t, sent(t, h, got[0].Body).ID, sent(t, h, got[1].Body).ID, "a redelivered event keeps its ID, for the receiver to deduplicate")
		if h.MessageID {
			require.Equal(t, got[0].ID, got[1].ID)
		}
	})

	if h.MaxSize > 0 {
		t.Run("splits a batch over the maximum message size", func(t *testing.T) {
			handler, received := h.New(t, hooks.PublishConfig{})
			// about three times what fits: each item is under 100 bytes
			n := max(2000, 3*h.MaxSize/80)
			env := envelope(t, hooks.ImportUserResult, n)
			_, err := handler.Call(context.Background(), env)
			require.NoError(t, err)
			got := received()
			require.Greater(t, len(got), 1)
			seen, ids := map[string]bool{}, map[string]bool{}
			for _, m := range got {
				require.LessOrEqual(t, len(m.Body), h.MaxSize)
				part := sent(t, h, m.Body)
				ids[part.ID] = true
				for _, it := range part.Items {
					seen[it.(map[string]any)["source_id"].(string)] = true
				}
			}
			require.Len(t, seen, n, "every user goes out exactly once")
			require.Len(t, ids, len(got), "every part has its own ID")
			require.True(t, ids[env.EventID], "the first part keeps the event ID")
		})
	}
}

// Memory is a Transport keeping what it is given, for the conformance test
// of the shared publisher and for handler tests that need no broker.
type Memory struct {
	Max int

	mu   sync.Mutex
	Sent []hooks.Message
}

// Publish implements hooks.Transport.
func (m *Memory) Publish(_ context.Context, msg hooks.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Sent = append(m.Sent, msg)
	return nil
}

// MaxSize implements hooks.Transport.
func (m *Memory) MaxSize() int { return m.Max }

// Received lists what the transport got, as the conformance test reads it.
func (m *Memory) Received() []Received {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Received, len(m.Sent))
	for i, s := range m.Sent {
		out[i] = Received{ID: s.ID, ContentType: s.ContentType, Body: s.Body, Attributes: s.Attributes}
	}
	return out
}
