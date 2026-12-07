package hooks_test

import (
	"context"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/stretchr/testify/require"
)

func celDispatcher(t *testing.T, yaml string) (*hooks.Dispatcher, *[]hooks.Result) {
	t.Helper()
	cfg, err := hooks.Parse([]byte(yaml))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)
	var results []hooks.Result
	return d.ForJob("job1", func(r hooks.Result) { results = append(results, r) }).InState("importing"), &results
}

func TestCELVetoesFromTheEventData(t *testing.T) {
	d, results := celDispatcher(t, `
version: 1
handlers:
  rules:
    cel:
      expressions:
        import.before: '{"allow": size(data.users) <= 2, "reason": "at most 2 users per run, got " + string(size(data.users))}'
events:
  import.before: {handler: rules}
`)
	_, err := d.Event(context.Background(), hooks.ImportBefore, map[string]any{"users": []string{"a", "b"}})
	require.NoError(t, err)
	_, err = d.Event(context.Background(), hooks.ImportBefore, map[string]any{"users": []string{"a", "b", "c"}})
	var v *hooks.VetoError
	require.ErrorAs(t, err, &v)
	require.Equal(t, "at most 2 users per run, got 3", v.Reason)
	require.Equal(t, hooks.Vetoed, (*results)[0].Outcome)
}

func TestCELDecidesWithTheJobAndNumbers(t *testing.T) {
	d, _ := celDispatcher(t, `
version: 1
handlers:
  rules:
    cel:
      expressions:
        verify.after: '{"fail": data.diff.drift > 0 && job_id == "job1" && state == "importing" && batch.size() == 0}'
events:
  verify.after: {handler: rules}
`)
	a, err := d.Event(context.Background(), hooks.VerifyAfter, map[string]any{"diff": map[string]any{"drift": 3}})
	require.NoError(t, err)
	require.JSONEq(t, `{"fail": true}`, string(a.Raw))
	a, err = d.Event(context.Background(), hooks.VerifyAfter, map[string]any{"diff": map[string]any{"drift": 0}})
	require.NoError(t, err)
	require.JSONEq(t, `{"fail": false}`, string(a.Raw))
}

func TestCELAnswersAStrategyPerItem(t *testing.T) {
	d, _ := celDispatcher(t, `
version: 1
handlers:
  rules:
    cel:
      expressions:
        id.target: '{"id": "u-" + user.email.lowerAscii() + "-" + key}'
`)
	res, err := d.Batcher("id.target", hooks.Ref{Handler: "rules"}).Resolve(context.Background(), []hooks.Item{
		{Key: "a", Data: map[string]any{"email": "ADA@Example.org"}},
		{Key: "b", Data: map[string]any{"email": "Bo@example.org"}},
	})
	require.NoError(t, err)
	require.JSONEq(t, `{"id": "u-ada@example.org-a"}`, string(res["a"]))
	require.JSONEq(t, `{"id": "u-bo@example.org-b"}`, string(res["b"]))
}

func TestCELEvaluationErrorsFailTheCall(t *testing.T) {
	d, results := celDispatcher(t, `
version: 1
handlers: {rules: {cel: {expressions: {import.before: 'data.nope.deeper'}}}}
events: {import.before: {handler: rules}}
`)
	_, err := d.Event(context.Background(), hooks.ImportBefore, map[string]any{})
	require.ErrorContains(t, err, "no such key")
	require.Equal(t, hooks.Failed, (*results)[0].Outcome)
}

func TestCELConfigIsChecked(t *testing.T) {
	const h = "version: 1\nhandlers: {rules: {cel: {expressions: {import.before: 'true'}}}}\n"
	for name, tc := range map[string]struct{ yaml, want string }{
		"no expressions":     {"version: 1\nhandlers: {r: {cel: {}}}", "expressions is required"},
		"not a hook":         {"version: 1\nhandlers: {r: {cel: {expressions: {import.whenever: 'true'}}}}", "not a hook point"},
		"syntax":             {"version: 1\nhandlers: {r: {cel: {expressions: {import.before: 'data.('}}}}", "expressions: import.before"},
		"undeclared":         {"version: 1\nhandlers: {r: {cel: {expressions: {import.before: 'nope == 1'}}}}", "undeclared reference"},
		"item in an event":   {"version: 1\nhandlers: {r: {cel: {expressions: {import.before: 'item.x'}}}}", "undeclared reference"},
		"data in a strategy": {"version: 1\nhandlers: {r: {cel: {expressions: {id.target: 'data.x'}}}}", "undeclared reference"},
		"no expression":      {h + "events: {import.after: {handler: rules}}", `handler "rules" (cel): it has no expression for import.after`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte(tc.yaml))
			require.ErrorContains(t, err, tc.want)
		})
	}
	cfg, err := hooks.Parse([]byte(h))
	require.NoError(t, err)
	require.ErrorContains(t, cfg.CheckStrategyRef("id.target", hooks.Ref{Handler: "rules"}), "no expression for id.target")
}
