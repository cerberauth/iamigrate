package slack_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/notice"
	"github.com/cerberauth/iamigrate/pkg/hooks/slack"
	"github.com/stretchr/testify/require"
)

type post struct {
	header http.Header
	body   []byte
}

func server(t *testing.T, answer func(n int) (int, string, map[string]string)) (*httptest.Server, func() []post) {
	var mu sync.Mutex
	var got []post
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, post{r.Header.Clone(), b})
		n := len(got)
		mu.Unlock()
		status, body, headers := 200, "ok", map[string]string(nil)
		if answer != nil {
			status, body, headers = answer(n)
		}
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []post {
		mu.Lock()
		defer mu.Unlock()
		return append([]post(nil), got...)
	}
}

func handler(t *testing.T, yaml string) hooks.Handler {
	t.Helper()
	t.Cleanup(slack.SetMinIntervalForTest(0))
	cfg, err := hooks.Parse([]byte(yaml))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)
	return d.ForJob("job1", nil).Handler("team")
}

func env(hook string, data any) hooks.Envelope {
	return hooks.Envelope{Version: hooks.Version, Hook: hook, EventID: "e1", JobID: "job1", State: "done", Data: data}
}

func TestIncomingWebhookGetsABlockKitMessage(t *testing.T) {
	srv, got := server(t, nil)
	t.Setenv("SLACK_TEST_URL", srv.URL+"/services/T0/B0/xyz")
	h := handler(t, "version: 1\nhandlers: {team: {slack: {webhook_url_env: SLACK_TEST_URL}}}\n")
	_, err := h.Call(context.Background(), env(hooks.JobDone, map[string]any{
		"id": "job1", "state": "done",
		"summary": map[string]any{
			"duration_seconds": 125, "exported": 12, "succeeded": 10, "failed": 1, "skipped": 1,
			"follow_ups": map[string]any{"password_reset": 10, "reenrollment": 0, "recovery_code_regen": 2},
			"verify":     map[string]any{"source_count": 11, "target_count": 10, "missing": 1, "drift": 0},
		},
	}))
	require.NoError(t, err)
	require.Len(t, got(), 1)

	var msg struct {
		Text   string `json:"text"`
		Blocks []struct {
			Type   string           `json:"type"`
			Text   map[string]any   `json:"text"`
			Fields []map[string]any `json:"fields"`
		} `json:"blocks"`
	}
	require.NoError(t, json.Unmarshal(got()[0].body, &msg))
	require.Equal(t, "Migration job job1 is done", msg.Text)
	require.Equal(t, "header", msg.Blocks[0].Type)
	body := string(got()[0].body)
	for _, want := range []string{"Succeeded", "10", "Duration", "2m5s", "Follow-ups", "10 password reset", "iamigrate job report job1", "1 missing"} {
		require.Contains(t, body, want)
	}
}

func TestBotTokenPostsToTheChannelAndSurfacesAPIErrors(t *testing.T) {
	srv, got := server(t, func(n int) (int, string, map[string]string) {
		if n == 1 {
			return 200, `{"ok": true}`, nil
		}
		return 200, `{"ok": false, "error": "channel_not_found"}`, nil
	})
	t.Setenv("SLACK_TEST_TOKEN", "xoxb-secret")
	h := handler(t, "version: 1\nhandlers: {team: {slack: {token_env: SLACK_TEST_TOKEN, channel: C123, api_url: '"+srv.URL+"'}}}\n")
	_, err := h.Call(context.Background(), env(hooks.JobFailed, map[string]any{"id": "job1", "failed_in": "importing"}))
	require.NoError(t, err)
	require.Equal(t, "Bearer xoxb-secret", got()[0].header.Get("Authorization"))
	var msg map[string]any
	require.NoError(t, json.Unmarshal(got()[0].body, &msg))
	require.Equal(t, "C123", msg["channel"])
	require.Contains(t, string(got()[0].body), "Failed while")
	require.Contains(t, string(got()[0].body), "iamigrate job status job1")

	_, err = h.Call(context.Background(), env(hooks.JobDone, map[string]any{}))
	require.ErrorContains(t, err, "channel_not_found")
}

func TestRateLimitIsRespectedAndTheURLNeverLeaksInErrors(t *testing.T) {
	t.Cleanup(func() { notice.Backoff.Initial, notice.Backoff.Max = time.Second, 30*time.Second }) //nolint
	notice.Backoff.Initial, notice.Backoff.Max = time.Millisecond, 5*time.Millisecond
	srv, got := server(t, func(n int) (int, string, map[string]string) {
		if n == 1 {
			return 429, "slow down", map[string]string{"Retry-After": "1"}
		}
		return 200, "ok", nil
	})
	t.Setenv("SLACK_TEST_URL", srv.URL+"/services/SECRET/PATH")
	h := handler(t, "version: 1\nhandlers: {team: {slack: {webhook_url_env: SLACK_TEST_URL}}}\n")
	_, err := h.Call(context.Background(), env(hooks.JobDone, map[string]any{}))
	require.NoError(t, err)
	require.Len(t, got(), 2, "a 429 is retried")

	srv.Close()
	_, err = h.Call(context.Background(), env(hooks.JobDone, map[string]any{}))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET")
}

func TestMessagesHoldCountsNeverUsers(t *testing.T) {
	srv, got := server(t, nil)
	t.Setenv("SLACK_TEST_URL", srv.URL)
	h := handler(t, "version: 1\nhandlers: {team: {slack: {webhook_url_env: SLACK_TEST_URL}}}\n")
	report := connector.ImportReport{
		Succeeded: []string{"ada@example.org"},
		Failed:    []connector.ImportError{{SourceID: "bob@example.org", Code: "X", Message: "bob@example.org already exists"}},
		Skipped:   []connector.ImportError{{SourceID: "cy@example.org", Message: "skipped cy@example.org"}},
		TargetIDs: map[string]string{"ada@example.org": "kratos-uuid-1"},
	}
	_, err := h.Call(context.Background(), env(hooks.ImportAfter, map[string]any{"report": report}))
	require.NoError(t, err)
	_, err = h.Call(context.Background(), env(hooks.VerifyAfter, map[string]any{"diff": connector.DiffReport{
		SourceCount: 2, TargetCount: 1, MissingInTarget: []string{"bob@example.org"},
		AttributeDrift: []connector.DriftEntry{{SourceID: "ada@example.org", Fields: []string{"email"}}},
	}}))
	require.NoError(t, err)
	_, err = h.Call(context.Background(), env(hooks.JobFailed, map[string]any{
		"id": "job1", "failed_in": "importing", "error": "import: user ada@example.org: boom", "params": map[string]any{"users": "/srv/ada@example.org.jsonl"},
	}))
	require.NoError(t, err)
	for _, p := range got() {
		for _, leaked := range []string{"example.org", "kratos-uuid", "boom", "/srv/"} {
			require.NotContains(t, string(p.body), leaked)
		}
	}
	require.Contains(t, string(got()[0].body), "Succeeded")
}

func TestLayoutRespectsSlackLimits(t *testing.T) {
	n := notice.Notice{Level: notice.Bad, Title: strings.Repeat("t", 400)}
	for i := 0; i < 25; i++ {
		n.Fields = append(n.Fields, notice.Field{Label: "<l>", Value: strings.Repeat("v&", 2000)})
	}
	b, err := json.Marshal(slack.Message(n))
	require.NoError(t, err)
	var msg struct {
		Blocks []struct {
			Type   string `json:"type"`
			Text   struct{ Text string }
			Fields []struct{ Text string }
		}
	}
	require.NoError(t, json.Unmarshal(b, &msg))
	require.LessOrEqual(t, len([]rune(msg.Blocks[0].Text.Text)), 150)
	require.Len(t, msg.Blocks, 4, "a header and 25 fields in sections of 10")
	for _, blk := range msg.Blocks[1:] {
		require.LessOrEqual(t, len(blk.Fields), 10)
		for _, f := range blk.Fields {
			require.LessOrEqual(t, len([]rune(f.Text)), 2000)
			require.NotContains(t, f.Text, "<l>", "control characters are escaped")
		}
	}
}

func TestConfigAndEventsAreChecked(t *testing.T) {
	const h = "version: 1\nhandlers: {team: {slack: {webhook_url_env: X}}, other: {webhook: {url: 'http://x', secret_env: X}}}\n"
	for name, tc := range map[string]struct{ yaml, want string }{
		"neither":          {"version: 1\nhandlers: {t: {slack: {}}}", "exactly one of an incoming webhook"},
		"both":             {"version: 1\nhandlers: {t: {slack: {webhook_url_env: X, token_env: Y, channel: C}}}", "exactly one of an incoming webhook"},
		"two sources":      {"version: 1\nhandlers: {t: {slack: {webhook_url_env: X, webhook_url_file: f}}}", "exactly one of webhook_url_env"},
		"bot no channel":   {"version: 1\nhandlers: {t: {slack: {token_env: Y}}}", "needs a channel"},
		"channel+webhook":  {"version: 1\nhandlers: {t: {slack: {webhook_url_env: X, channel: C}}}", "for a bot token"},
		"inline url":       {"version: 1\nhandlers: {t: {slack: {webhook_url: 'https://hooks.slack.com/x'}}}", "field webhook_url not found"},
		"per-user event":   {h + "events: {import.user.result: {handler: team}}", `handler "team" (slack) can't take import.user.result: it carries users`},
		"other event":      {h + "events: {state.enter: {handler: team}}", "slack only sends job.done, job.failed, import.after, verify.after, not state.enter"},
		"strategy":         {h + "events: {job.done: {handler: team}}", ""},
		"two deciders":     {h + "events: {verify.after: [{handler: other}, {handler: other}]}", "exactly one handler"},
		"veto with chat":   {h + "events: {import.before: {handler: team}}", "slack only sends"},
		"decide plus chat": {h + "events: {verify.after: [{handler: other}, {handler: team}]}", ""},
		"chat only":        {h + "events: {verify.after: {handler: team}}", ""},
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
	cfg, err := hooks.Parse([]byte(h))
	require.NoError(t, err)
	require.ErrorContains(t, cfg.CheckStrategyRef("id.target", hooks.Ref{Handler: "team"}), "only publishes and can't answer: strategy id.target")
}

func TestVerifyAfterGoesToChatWhileAnotherHandlerDecides(t *testing.T) {
	chat, got := server(t, nil)
	decider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"fail": false}`)
	}))
	t.Cleanup(decider.Close)
	t.Setenv("SLACK_TEST_URL", chat.URL)
	t.Setenv("DECIDER_SECRET", "s")
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {team: {slack: {webhook_url_env: SLACK_TEST_URL}}, rules: {webhook: {url: '" + decider.URL + "', secret_env: DECIDER_SECRET}}}\n" +
		"events: {verify.after: [{handler: rules}, {handler: team}]}\n"))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)
	a, err := d.ForJob("job1", nil).Event(context.Background(), hooks.VerifyAfter, map[string]any{"diff": connector.DiffReport{SourceCount: 1, TargetCount: 1}})
	require.NoError(t, err)
	require.JSONEq(t, `{"fail": false}`, string(a.Raw), "the decider's answer is the event's")
	require.Len(t, got(), 1, "and the channel was told")
}
