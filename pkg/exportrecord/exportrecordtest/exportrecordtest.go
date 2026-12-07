// Package exportrecordtest is a stand-in export.record handler for the tests
// of the sources that apply it.
package exportrecordtest

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

const actionKey = "action"

// Handler is a webhook receiving export.record calls and answering with
// what decide says for each record.
type Handler struct {
	// Mapping delegates export.record to the handler.
	Mapping mapping.Mapping
	// Context carries the Dispatcher that reaches it.
	Context context.Context

	mu      sync.Mutex
	records map[string]map[string]any
	calls   []map[string]any
}

// New starts the handler. decide gets each record's key and the record as it
// was sent, and answers {"action": ...}; nil keeps everything.
func New(t *testing.T, decide func(key string, record map[string]any) map[string]any) *Handler {
	t.Helper()
	h := &Handler{records: map[string]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var env map[string]any
		require.NoError(t, json.Unmarshal(b, &env))
		items := env["data"].(map[string]any)["items"].(map[string]any)
		res := map[string]any{}
		h.mu.Lock()
		h.calls = append(h.calls, env)
		for k, it := range items {
			rec := it.(map[string]any)["record"].(map[string]any)
			// kept as sent: decide may change the map it is given
			sent, _ := json.Marshal(rec)
			var copied map[string]any
			_ = json.Unmarshal(sent, &copied)
			h.records[k] = copied
			if decide == nil {
				res[k] = map[string]any{actionKey: "keep"}
			} else {
				res[k] = decide(k, rec)
			}
		}
		h.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("EXPORT_RECORD_SECRET", "s")
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {h: {webhook: {url: '" + srv.URL + "', secret_env: EXPORT_RECORD_SECRET, batch_size: 2}}}"))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)
	h.Context = hooks.WithDispatcher(context.Background(), d)
	h.Mapping = mapping.Mapping{Strategies: map[string]mapping.StrategyRef{"export.record": {Handler: "h"}}}
	return h
}

// Record is the record sent for key.
func (h *Handler) Record(key string) map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.records[key]
}

// Keys are the keys the handler was sent.
func (h *Handler) Keys() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for k := range h.records {
		out = append(out, k)
	}
	return out
}

// Calls is how many requests the handler got.
func (h *Handler) Calls() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.calls)
}

// EventIDs are the event IDs of the requests, in order.
func (h *Handler) EventIDs() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, c := range h.calls {
		out = append(out, c["event_id"].(string))
	}
	return out
}

// Drop answers drop with a reason.
func Drop(reason string) map[string]any { return map[string]any{actionKey: "drop", "reason": reason} }

// Replace answers replace with record.
func Replace(record map[string]any) map[string]any {
	return map[string]any{actionKey: "replace", "record": record}
}
