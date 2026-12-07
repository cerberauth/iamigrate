package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"
	"google.golang.org/protobuf/types/known/structpb"
)

// CELConfig is a handler evaluating Common Expression Language expressions
// in process, for simple transforms and decisions that need no program at
// all. Each hook it serves has one expression, which gets the same
// information a webhook does and gives the same answer.
//
// For an event the expression is evaluated once, with
//
//	data      the envelope's data (a map)
//	hook      the hook point
//	job_id    the job, "" for a standalone command
//	state     the job's state, "" for none
//	event_id  the call's ID
//	batch     {"index": n, "size": n}, an empty map when the call has none
//
// and its value is the answer: {"allow": false, "reason": "..."} for a
// veto, what the hook says for a decide event.
//
// For a strategy it is evaluated once per item of the batch, with `item`
// (and `user`, the same, for the strategies about users) and `key`, the
// item's key, next to hook, job_id, state and event_id, and its value is that
// item's result: iamigrate builds {"results": {key: value, ...}} itself.
type CELConfig struct {
	// Expressions maps a hook point to its expression.
	Expressions map[string]string `yaml:"expressions"`
	// Batch is how many users one call of a per-user strategy carries.
	Batch int `yaml:"batch_size,omitempty"`

	progs map[string]cel.Program
}

// Validate implements KindConfig: every hook is a hook point, and every
// expression compiles, so a mistake stops a run before any step.
func (c *CELConfig) Validate() error {
	if len(c.Expressions) == 0 {
		return errors.New("expressions is required")
	}
	if c.Batch < 0 {
		return errors.New("batch_size can't be negative")
	}
	c.progs = make(map[string]cel.Program, len(c.Expressions))
	for _, hook := range sortedKeys(c.Expressions) {
		if !IsEvent(hook) && !IsStrategy(hook) {
			return fmt.Errorf("expressions: %q is not a hook point", hook)
		}
		prog, err := compileCEL(hook, c.Expressions[hook])
		if err != nil {
			return fmt.Errorf("expressions: %s: %w", hook, err)
		}
		c.progs[hook] = prog
	}
	return nil
}

// BatchSize implements KindConfig.
func (c *CELConfig) BatchSize() int { return c.Batch }

// CheckHook reports a hook the handler has no expression for.
func (c *CELConfig) CheckHook(hook string) error {
	if _, ok := c.Expressions[hook]; !ok {
		return fmt.Errorf("it has no expression for %s", hook)
	}
	return nil
}

func celEnv(hook string) (*cel.Env, error) {
	vars := []cel.EnvOption{
		cel.Variable("hook", cel.StringType),
		cel.Variable("job_id", cel.StringType),
		cel.Variable("state", cel.StringType),
		cel.Variable("event_id", cel.StringType),
	}
	if IsStrategy(hook) {
		vars = append(vars,
			cel.Variable("item", cel.DynType),
			cel.Variable("user", cel.DynType),
			cel.Variable("key", cel.StringType),
		)
	} else {
		vars = append(vars,
			cel.Variable("data", cel.DynType),
			cel.Variable("batch", cel.MapType(cel.StringType, cel.IntType)),
		)
	}
	return cel.NewEnv(append(vars, ext.Strings(), ext.Lists(), ext.Math(), ext.Encoders())...)
}

func compileCEL(hook, expr string) (cel.Program, error) {
	env, err := celEnv(hook)
	if err != nil {
		return nil, err
	}
	ast, issues := env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return nil, issues.Err()
	}
	return env.Program(ast)
}

func init() {
	RegisterKind("cel", Kind{
		Config: func() KindConfig { return &CELConfig{} },
		Build: func(cfg KindConfig) (Handler, error) {
			c := cfg.(*CELConfig)
			if c.progs == nil {
				if err := c.Validate(); err != nil {
					return nil, err
				}
			}
			return &CEL{progs: c.progs}, nil
		},
	})
}

// CEL is a Handler evaluating its expressions in process.
type CEL struct {
	progs map[string]cel.Program
}

// Call evaluates the expression of env's hook.
func (h *CEL) Call(ctx context.Context, env Envelope) (json.RawMessage, error) {
	prog, ok := h.progs[env.Hook]
	if !ok {
		return nil, fmt.Errorf("cel: no expression for %s", env.Hook)
	}
	base := map[string]any{
		"hook": env.Hook, "job_id": env.JobID, "state": env.State, "event_id": env.EventID,
	}
	data, err := normalize(env.Data)
	if err != nil {
		return nil, fmt.Errorf("cel: %w", err)
	}
	if !IsStrategy(env.Hook) {
		base["data"] = data
		batch := map[string]int64{}
		if env.Batch != nil {
			batch["index"], batch["size"] = int64(env.Batch.Index), int64(env.Batch.Size)
		}
		base["batch"] = batch
		return evalCEL(ctx, prog, base)
	}
	items, _ := data.(map[string]any)["items"].(map[string]any)
	results := make(map[string]json.RawMessage, len(items))
	for _, k := range sortedKeys(items) {
		act := make(map[string]any, len(base)+3)
		for n, v := range base {
			act[n] = v
		}
		act["item"], act["user"], act["key"] = items[k], items[k], k
		raw, err := evalCEL(ctx, prog, act)
		if err != nil {
			return nil, fmt.Errorf("item %q: %w", k, err)
		}
		results[k] = raw
	}
	return json.Marshal(map[string]any{"results": results})
}

// evalCEL evaluates prog and returns its value as JSON.
func evalCEL(ctx context.Context, prog cel.Program, act map[string]any) (json.RawMessage, error) {
	out, _, err := prog.ContextEval(ctx, act)
	if err != nil {
		return nil, fmt.Errorf("cel: %w", err)
	}
	v, err := out.ConvertToNative(reflect.TypeOf(&structpb.Value{}))
	if err != nil {
		return nil, fmt.Errorf("cel: the expression's value isn't JSON: %w", err)
	}
	raw, err := json.Marshal(v.(*structpb.Value).AsInterface())
	if err != nil {
		return nil, fmt.Errorf("cel: %w", err)
	}
	return raw, nil
}

// normalize returns v as generic JSON, whole numbers as int64 so CEL's
// integer operators apply to them, and floats as float64.
func normalize(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return numbers(out), nil
}

func numbers(v any) any {
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			v[k] = numbers(e)
		}
		return v
	case []any:
		for i, e := range v {
			v[i] = numbers(e)
		}
		return v
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i
		}
		f, _ := v.Float64()
		return f
	}
	return v
}
