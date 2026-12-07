package hooks_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/stretchr/testify/require"
)

// TestMain lets the test binary double as the program an exec handler runs:
// with IAMIGRATE_EXEC_HELPER set it speaks the protocol instead of testing.
func TestMain(m *testing.M) {
	if mode := os.Getenv("IAMIGRATE_EXEC_HELPER"); mode != "" {
		execHelper(mode)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func execHelper(mode string) {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 64<<20)
	for in.Scan() {
		var env hooks.Envelope
		if err := json.Unmarshal(in.Bytes(), &env); err != nil {
			fmt.Fprintln(os.Stderr, "bad envelope:", err)
			os.Exit(2)
		}
		if os.Getenv("IAMIGRATE_EXEC_NOISY") != "" {
			fmt.Fprintln(os.Stderr, "got", env.Hook)
		}
		switch mode {
		case "answer":
			if items, ok := env.Data.(map[string]any)["items"].(map[string]any); ok {
				res := map[string]any{}
				for k := range items {
					res[k] = map[string]any{"id": "x-" + k}
				}
				b, _ := json.Marshal(map[string]any{"results": res})
				fmt.Println(string(b))
				continue
			}
			fmt.Println(`{"allow": false, "reason": "no way"}`)
		case "empty":
			fmt.Println()
		case "error":
			fmt.Println(`{"error": "boom"}`)
		case "garbage":
			fmt.Println("not json")
		case "hang":
			select {}
		case "crash-once":
			marker := os.Getenv("IAMIGRATE_EXEC_MARKER")
			if _, err := os.Stat(marker); err != nil {
				os.WriteFile(marker, nil, 0o600)
				os.Exit(3)
			}
			fmt.Println(`{"pid_run": "second"}`)
		case "crash":
			os.Exit(3)
		case "pid":
			fmt.Printf("{\"pid\": %d}\n", os.Getpid())
		case "env":
			fmt.Printf("{\"secret\": %q, \"set\": %q}\n", os.Getenv("IAMIGRATE_TEST_SECRET"), os.Getenv("IAMIGRATE_EXEC_SET"))
		}
	}
}

func execDispatcher(t *testing.T, mode string, extra string, events string, env ...string) (*hooks.Dispatcher, *[]hooks.Result) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	yaml := fmt.Sprintf(`
version: 1
handlers:
  prog:
    exec:
      command: [%q]
      env: [%s]
%s
events:
%s
`, exe, strings.Join(append([]string{"IAMIGRATE_EXEC_HELPER=" + mode}, env...), ", "), extra, events)
	cfg, err := hooks.Parse([]byte(yaml))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { d.Close() })
	var mu sync.Mutex
	var results []hooks.Result
	return d.ForJob("job1", func(r hooks.Result) {
		mu.Lock()
		defer mu.Unlock()
		results = append(results, r)
	}).InState("importing"), &results
}

func TestExecAnswersAVeto(t *testing.T) {
	d, _ := execDispatcher(t, "answer", "", "  import.before: {handler: prog}")
	_, err := d.Event(context.Background(), hooks.ImportBefore, map[string]any{"x": 1})
	var v *hooks.VetoError
	require.ErrorAs(t, err, &v)
	require.Equal(t, "no way", v.Reason)
}

func TestExecAnswersAStrategyBatch(t *testing.T) {
	d, _ := execDispatcher(t, "answer", "", "  job.done: {handler: prog}")
	res, err := d.Batcher("id.target", hooks.Ref{Handler: "prog"}).Resolve(context.Background(), items("a", "b"))
	require.NoError(t, err)
	require.JSONEq(t, `{"id": "x-a"}`, string(res["a"]))
	require.JSONEq(t, `{"id": "x-b"}`, string(res["b"]))
}

func TestExecKeepsOneProgramAndStartsItLazily(t *testing.T) {
	d, _ := execDispatcher(t, "pid", "", "  validate.after: {handler: prog}")
	var pids []float64
	for range 3 {
		a, err := d.Event(context.Background(), hooks.ValidateAfter, nil)
		require.NoError(t, err)
		var got struct{ Pid float64 }
		require.NoError(t, json.Unmarshal(a.Raw, &got))
		pids = append(pids, got.Pid)
	}
	require.Equal(t, pids[0], pids[1])
	require.Equal(t, pids[0], pids[2])
}

func TestExecEmptyLineIsAnEmptyAnswer(t *testing.T) {
	d, results := execDispatcher(t, "empty", "", "  import.before: {handler: prog}")
	a, err := d.Event(context.Background(), hooks.ImportBefore, nil)
	require.NoError(t, err)
	require.True(t, a.Allow)
	require.Empty(t, *results)
}

func TestExecFailures(t *testing.T) {
	for mode, want := range map[string]string{
		"error":   "the program answered an error: boom",
		"garbage": "not JSON",
		"crash":   "exited without answering",
	} {
		t.Run(mode, func(t *testing.T) {
			d, results := execDispatcher(t, mode, "      retries: 1", "  import.before: {handler: prog}")
			_, err := d.Event(context.Background(), hooks.ImportBefore, nil)
			require.ErrorContains(t, err, want)
			require.Len(t, *results, 1)
			require.Equal(t, hooks.Failed, (*results)[0].Outcome)
		})
	}
}

func TestExecTimesOut(t *testing.T) {
	d, _ := execDispatcher(t, "hang", "      timeout: 200ms\n      retries: 0", "  import.before: {handler: prog}")
	start := time.Now()
	_, err := d.Event(context.Background(), hooks.ImportBefore, nil)
	require.ErrorContains(t, err, "no answer within 200ms")
	require.Less(t, time.Since(start), 5*time.Second)
}

func TestExecRestartsACrashedProgramAndRetries(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "crashed")
	t.Setenv("IAMIGRATE_EXEC_MARKER", marker)
	d, _ := execDispatcher(t, "crash-once", "", "  validate.after: {handler: prog}", "IAMIGRATE_EXEC_MARKER")
	a, err := d.Event(context.Background(), hooks.ValidateAfter, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"pid_run": "second"}`, string(a.Raw))
}

func TestExecErrorAnswerIsNotRetried(t *testing.T) {
	d, _ := execDispatcher(t, "error", "      retries: 5", "  import.before: {handler: prog}")
	_, err := d.Event(context.Background(), hooks.ImportBefore, nil)
	require.ErrorContains(t, err, "boom")
}

func TestExecOnlyGetsTheEnvironmentItIsGiven(t *testing.T) {
	t.Setenv("IAMIGRATE_TEST_SECRET", "hunter2")
	d, _ := execDispatcher(t, "env", "", "  validate.after: {handler: prog}")
	a, err := d.Event(context.Background(), hooks.ValidateAfter, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"secret": "", "set": ""}`, string(a.Raw))

	t.Setenv("IAMIGRATE_EXEC_SET", "passed")
	d, _ = execDispatcher(t, "env", "", "  validate.after: {handler: prog}", "IAMIGRATE_TEST_SECRET", "IAMIGRATE_EXEC_SET")
	a, err = d.Event(context.Background(), hooks.ValidateAfter, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"secret": "hunter2", "set": "passed"}`, string(a.Raw))
}

func TestExecForwardsItsStandardError(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	cfg := hooks.ExecConfig{Command: []string{exe}, Env: []string{"IAMIGRATE_EXEC_HELPER=answer", "IAMIGRATE_EXEC_NOISY=1"}}
	e, err := hooks.NewExec(cfg)
	require.NoError(t, err)
	var buf bytes.Buffer
	e.Stderr = &buf
	_, err = e.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, Data: map[string]any{}})
	require.NoError(t, err)
	require.NoError(t, e.Close())
	require.Contains(t, strings.TrimSpace(buf.String()), "got job.done")
	require.True(t, strings.HasPrefix(buf.String(), "hook exec "), buf.String())
}

func TestExecConfigIsChecked(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"no command": {"version: 1\nhandlers: {p: {exec: {}}}", "command is required"},
		"negative":   {"version: 1\nhandlers: {p: {exec: {command: [x], timeout: -1s}}}", "can't be negative"},
		"bad env":    {"version: 1\nhandlers: {p: {exec: {command: [x], env: ['=v']}}}", "has no name"},
		"unknown":    {"version: 1\nhandlers: {p: {exec: {command: [x], shell: true}}}", "field shell not found"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte(tc.yaml))
			require.ErrorContains(t, err, tc.want)
		})
	}
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {p: {exec: {command: [definitely-not-a-program-xyz]}}}"))
	require.NoError(t, err)
	_, err = hooks.New(cfg)
	require.ErrorContains(t, err, "definitely-not-a-program-xyz")
	require.True(t, cfg.UsesKind("exec"))
	require.False(t, cfg.UsesKind("webhook"))
}
