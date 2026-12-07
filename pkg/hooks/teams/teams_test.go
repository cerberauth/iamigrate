package teams_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/notice"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/teams"
	"github.com/stretchr/testify/require"
)

func receiver(t *testing.T, answer func(n int) (int, map[string]string)) (*httptest.Server, func() [][]byte) {
	var mu sync.Mutex
	var got [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, b)
		n := len(got)
		mu.Unlock()
		status, headers := http.StatusAccepted, map[string]string(nil)
		if answer != nil {
			status, headers = answer(n)
		}
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv, func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return append([][]byte(nil), got...)
	}
}

func handler(t *testing.T, extra string) hooks.Handler {
	t.Helper()
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {team: {teams: {webhook_url_env: TEAMS_TEST_URL" + extra + "}}}\n"))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)
	return d.Handler("team")
}

func env(hook string, data any) hooks.Envelope {
	return hooks.Envelope{Version: hooks.Version, Hook: hook, EventID: "e1", JobID: "job1", Data: data}
}

func TestPostsAnAdaptiveCard(t *testing.T) {
	srv, got := receiver(t, nil)
	t.Setenv("TEAMS_TEST_URL", srv.URL+"/workflows/SECRET/triggers")
	h := handler(t, "")
	_, err := h.Call(context.Background(), env(hooks.JobFailed, map[string]any{
		"id": "job1", "failed_in": "importing",
		"summary": map[string]any{"duration_seconds": 61, "succeeded": 5, "failed": 2, "skipped": 0},
	}))
	require.NoError(t, err)

	var msg struct {
		Type        string `json:"type"`
		Attachments []struct {
			ContentType string `json:"contentType"`
			Content     struct {
				Schema  string `json:"$schema"`
				Type    string `json:"type"`
				Version string `json:"version"`
				Body    []struct {
					Type  string `json:"type"`
					Text  string `json:"text"`
					Color string `json:"color"`
					Facts []struct{ Title, Value string }
				} `json:"body"`
			} `json:"content"`
		} `json:"attachments"`
	}
	require.NoError(t, json.Unmarshal(got()[0], &msg))
	require.Equal(t, "message", msg.Type)
	require.Equal(t, "application/vnd.microsoft.card.adaptive", msg.Attachments[0].ContentType)
	c := msg.Attachments[0].Content
	require.Equal(t, "AdaptiveCard", c.Type)
	require.Equal(t, "Migration job job1 failed", c.Body[0].Text)
	require.Equal(t, "Attention", c.Body[0].Color)
	require.Equal(t, "FactSet", c.Body[1].Type)
	require.Contains(t, c.Body[1].Facts, struct{ Title, Value string }{"Failed while", "importing"})
	require.Contains(t, c.Body[1].Facts, struct{ Title, Value string }{"Duration", "1m1s"})
	require.Contains(t, c.Body[len(c.Body)-1].Text, "iamigrate job status job1")
}

func TestNeverUserDataAndNeverTheURL(t *testing.T) {
	notice.Backoff.Initial, notice.Backoff.Max = time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { notice.Backoff.Initial, notice.Backoff.Max = time.Second, 30*time.Second })
	srv, got := receiver(t, nil)
	t.Setenv("TEAMS_TEST_URL", srv.URL+"/workflows/SECRET")
	h := handler(t, "")
	_, err := h.Call(context.Background(), env(hooks.ImportAfter, map[string]any{"report": connector.ImportReport{
		Succeeded: []string{"ada@example.org"}, Failed: []connector.ImportError{{SourceID: "bob@example.org", Message: "bob@example.org exists"}},
	}}))
	require.NoError(t, err)
	require.NotContains(t, string(got()[0]), "example.org")
	require.Contains(t, string(got()[0]), "Succeeded")

	srv.Close()
	_, err = h.Call(context.Background(), env(hooks.JobDone, map[string]any{}))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET")
}

func TestRetriesARateLimit(t *testing.T) {
	notice.Backoff.Initial, notice.Backoff.Max = time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { notice.Backoff.Initial, notice.Backoff.Max = time.Second, 30*time.Second })
	srv, got := receiver(t, func(n int) (int, map[string]string) {
		if n == 1 {
			return http.StatusTooManyRequests, map[string]string{"Retry-After": "1"}
		}
		return http.StatusAccepted, nil
	})
	t.Setenv("TEAMS_TEST_URL", srv.URL)
	_, err := handler(t, "").Call(context.Background(), env(hooks.JobDone, map[string]any{}))
	require.NoError(t, err)
	require.Len(t, got(), 2)
}

func TestConfigAndEventsAreChecked(t *testing.T) {
	const h = "version: 1\nhandlers: {team: {teams: {webhook_url_env: X}}}\n"
	for name, tc := range map[string]struct{ yaml, want string }{
		"no url":         {"version: 1\nhandlers: {t: {teams: {}}}", "exactly one of webhook_url_env"},
		"two urls":       {"version: 1\nhandlers: {t: {teams: {webhook_url_env: X, webhook_url_file: f}}}", "exactly one of webhook_url_env"},
		"inline url":     {"version: 1\nhandlers: {t: {teams: {webhook_url: 'https://x'}}}", "field webhook_url not found"},
		"per-user event": {h + "events: {import.user.result: {handler: team}}", "can't take import.user.result"},
		"other event":    {h + "events: {state.exit: {handler: team}}", "teams only sends job.done"},
		"job events":     {h + "events: {job.done: {handler: team}, job.failed: {handler: team}, import.after: {handler: team}, verify.after: {handler: team}}", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte(tc.yaml))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}
