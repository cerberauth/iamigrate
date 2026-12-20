package hooks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"gopkg.in/yaml.v3"
)

// Defaults for a webhook that doesn't set them.
const (
	defaultTimeout   = 10 * time.Second
	defaultRetries   = 3
	defaultBatchSize = 100
)

// OnFailure is what a failed hook call does to its step.
type OnFailure string

const (
	// Fail fails the step.
	Fail OnFailure = "fail"
	// Ignore carries on as if there were no hook: the built-in behavior
	// applies, and the failure is recorded as a Result.
	Ignore OnFailure = "ignore"
)

// Ref points a hook at a handler. A veto or decide event, or a strategy,
// fails its step by default when the handler fails, since carrying on would
// skip the check or decision the operator asked for; a notify event ignores
// the failure by default.
type Ref struct {
	Handler   string    `yaml:"handler"`
	OnFailure OnFailure `yaml:"on_failure,omitempty"`
	// Filter keeps only the items of a per-user notify event whose fields
	// match: every key must, and a key matches when the item's value (any
	// element of it, for a list) is one of the listed ones.
	Filter Filter `yaml:"filter,omitempty"`
	// Delivery is best_effort (the default) or durable, for a notify event:
	// see Durable.
	Delivery Delivery `yaml:"delivery,omitempty"`
}

// Filter maps an item's field to the values it may have.
type Filter map[string]FilterValues

// FilterValues is one scalar or a list of them in hooks.yaml.
type FilterValues []string

// UnmarshalYAML accepts a scalar or a list of scalars.
func (v *FilterValues) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*v = FilterValues{n.Value}
		return nil
	case yaml.SequenceNode:
		out := make(FilterValues, 0, len(n.Content))
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: filter values must be scalars", c.Line)
			}
			out = append(out, c.Value)
		}
		*v = out
		return nil
	}
	return fmt.Errorf("line %d: a filter value is a scalar or a list of scalars", n.Line)
}

// Refs are the references an event is configured with: one, or a list.
type Refs []Ref

// UnmarshalYAML accepts a reference or a list of references, rejecting
// unknown keys in either, like the file's own decoder does.
func (r *Refs) UnmarshalYAML(n *yaml.Node) error {
	strict := func(v any) error {
		b, err := yaml.Marshal(n)
		if err != nil {
			return err
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		return dec.Decode(v)
	}
	switch n.Kind {
	case yaml.MappingNode:
		var one Ref
		if err := strict(&one); err != nil {
			return err
		}
		*r = Refs{one}
	case yaml.SequenceNode:
		var many []Ref
		if err := strict(&many); err != nil {
			return err
		}
		if len(many) == 0 {
			return fmt.Errorf("line %d: an empty list of handlers", n.Line)
		}
		*r = many
	default:
		return fmt.Errorf("line %d: an event is a handler reference or a list of them", n.Line)
	}
	return nil
}

// Config is the parsed form of hooks.yaml.
type Config struct {
	Version  int                      `yaml:"version"`
	Handlers map[string]HandlerConfig `yaml:"handlers"`
	Events   map[string]Refs          `yaml:"events,omitempty"`

	// fingerprint is the sha256 of the file, so a job can tell it is
	// resumed under different hooks than it started with.
	fingerprint string
}

// HandlerConfig declares one handler. Exactly one kind is set: webhook, or
// one registered with RegisterKind.
type HandlerConfig struct {
	Webhook *WebhookConfig `yaml:"webhook,omitempty"`

	// kind and cfg are the other kind, set when decoding.
	kind string
	cfg  KindConfig
}

// WebhookConfig is an HTTP handler. The secret signs every request (see
// Sign); it is read from the environment, a file or a secret reference
// (vault://..., see package secret), never written in hooks.yaml, so the file
// can be shared and the secret never lands on a persisted job.
type WebhookConfig struct {
	URL        string        `yaml:"url"`
	SecretEnv  string        `yaml:"secret_env,omitempty"`
	SecretFile string        `yaml:"secret_file,omitempty"`
	SecretRef  string        `yaml:"secret_ref,omitempty"`
	Timeout    time.Duration `yaml:"timeout,omitempty"`
	// Retries is how many times a call failing with a 5xx, a 429 or a
	// network error is retried; 3 when unset, none when 0.
	Retries *int `yaml:"retries,omitempty"`
	// BatchSize is how many users one call of a per-user strategy carries.
	BatchSize int `yaml:"batch_size,omitempty"`
}

// Load reads and checks a hooks.yaml file. Unknown keys are an error, so a
// misspelled hook point doesn't silently never fire.
func Load(path string) (*Config, error) {
	b, err := storage.ReadFile(context.Background(), path)
	if err != nil {
		return nil, fmt.Errorf("hooks: reading %s: %w", path, err)
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("hooks: %s: %w", path, err)
	}
	return c, nil
}

// Parse parses and checks the contents of a hooks.yaml file.
func Parse(b []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parsing: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	c.fingerprint = hex.EncodeToString(sum[:])
	return &c, nil
}

// UsesKind reports whether a handler of the kind (webhook, exec, ...) is
// declared, for a command to refuse the kinds it doesn't allow.
func (c *Config) UsesKind(kind string) bool {
	if c == nil {
		return false
	}
	for _, h := range c.Handlers {
		if h.Kind() == kind {
			return true
		}
	}
	return false
}

// Fingerprint identifies the file c was parsed from, "" for no file.
func (c *Config) Fingerprint() string {
	if c == nil {
		return ""
	}
	return c.fingerprint
}

func (c *Config) validate() error {
	if c.Version != 1 {
		return fmt.Errorf("version must be 1, got %d", c.Version)
	}
	for _, name := range sortedKeys(c.Handlers) {
		if err := c.Handlers[name].validate(); err != nil {
			return fmt.Errorf("handler %q: %w", name, err)
		}
	}
	for _, name := range sortedKeys(c.Events) {
		if IsStrategy(name) {
			return fmt.Errorf("events: %q is a strategy: configure it in mapping.yaml", name)
		}
		if !IsEvent(name) {
			return fmt.Errorf("events: unknown event %q", name)
		}
		if err := c.checkEvent(name, c.Events[name]); err != nil {
			return fmt.Errorf("events: %s: %w", name, err)
		}
	}
	return nil
}

// checkEvent checks the references of one event: each on its own, then that
// a decide event has exactly one, since several handlers would each answer
// it, and that none is listed twice, since their event IDs tell them apart
// by handler.
func (c *Config) checkEvent(hook string, refs Refs) error {
	answering := 0
	for _, ref := range refs {
		if !c.isNotifier(ref.Handler) {
			answering++
		}
	}
	if events[hook] == decide && answering > 1 {
		return errors.New("a decide event takes exactly one handler, since its answer is interpreted by the step (notification handlers can be added to it)")
	}
	seen := map[string]bool{}
	for _, ref := range refs {
		if err := c.CheckRef(ref); err != nil {
			return err
		}
		if err := c.checkAnswers(hook, ref.Handler, true); err != nil {
			return err
		}
		if seen[ref.Handler] {
			return fmt.Errorf("handler %q is listed twice", ref.Handler)
		}
		seen[ref.Handler] = true
		switch ref.Delivery {
		case "", BestEffort:
		case Durable:
			if events[hook] != notify {
				return fmt.Errorf("handler %q: delivery: durable is for notify events, and %s is a %s event", ref.Handler, hook, kindName(events[hook]))
			}
		default:
			return fmt.Errorf("handler %q: delivery must be %q or %q, got %q", ref.Handler, BestEffort, Durable, ref.Delivery)
		}
		if err := checkFilter(hook, ref.Filter); err != nil {
			return fmt.Errorf("handler %q: %w", ref.Handler, err)
		}
	}
	return nil
}

// checkFilter reports a filter on an event whose calls aren't per-user, or
// on a field the event's items don't have.
func checkFilter(hook string, f Filter) error {
	if len(f) == 0 {
		return nil
	}
	fields, ok := filterFields[hook]
	if !ok {
		return fmt.Errorf("filter is only for per-user events (%s)", strings.Join(sortedKeys(filterFields), ", "))
	}
	for _, k := range sortedKeys(f) {
		if !slices.Contains(fields, k) {
			return fmt.Errorf("filter: %s items have no field %q (have %s)", hook, k, strings.Join(fields, ", "))
		}
		if len(f[k]) == 0 {
			return fmt.Errorf("filter: %q has no value", k)
		}
	}
	return nil
}

// CheckRef reports whether r names a declared handler and a known
// on_failure, for mapping.yaml's strategies to check theirs against.
func (c *Config) CheckRef(r Ref) error {
	if r.Handler == "" {
		return errors.New("handler is required")
	}
	if c == nil {
		return fmt.Errorf("handler %q is not declared: no hooks file given (--hooks)", r.Handler)
	}
	if _, ok := c.Handlers[r.Handler]; !ok {
		return fmt.Errorf("handler %q is not declared in the hooks file", r.Handler)
	}
	switch r.OnFailure {
	case "", Fail, Ignore:
		return nil
	}
	return fmt.Errorf("on_failure must be %q or %q, got %q", Fail, Ignore, r.OnFailure)
}

// CheckStrategyRef is CheckRef for the reference of a strategy (hook, the
// name it is configured under in mapping.yaml): it also refuses a handler
// that only publishes, since a strategy needs its answer.
func (c *Config) CheckStrategyRef(hook string, r Ref) error {
	if err := c.CheckRef(r); err != nil {
		return err
	}
	return c.checkAnswers(hook, r.Handler, false)
}

func (w *WebhookConfig) validate() error {
	if w.URL == "" {
		return errors.New("webhook: url is required")
	}
	u, err := url.Parse(w.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("webhook: url %q must be an absolute http(s) URL", w.URL)
	}
	if n := count(w.SecretEnv, w.SecretFile, w.SecretRef); n != 1 {
		return errors.New("webhook: exactly one of secret_env, secret_file and secret_ref is required")
	}
	if w.SecretRef != "" && !secret.IsRef(w.SecretRef) {
		return fmt.Errorf("webhook: secret_ref %q is not a reference (scheme://...)", w.SecretRef)
	}
	if w.Timeout < 0 || w.BatchSize < 0 || (w.Retries != nil && *w.Retries < 0) {
		return errors.New("webhook: timeout, retries and batch_size can't be negative")
	}
	return nil
}

// secret reads the webhook's signing secret.
func (w *WebhookConfig) secret() ([]byte, error) {
	if w.SecretRef != "" {
		s, err := secret.Resolve(context.Background(), w.SecretRef)
		if err != nil {
			return nil, fmt.Errorf("webhook: %w", err)
		}
		return []byte(s), nil
	}
	s, err := ReadSecret("webhook", w.SecretEnv, w.SecretFile)
	if err != nil {
		return nil, err
	}
	return []byte(s), nil
}

// count returns how many of vs are set.
func count(vs ...string) int {
	n := 0
	for _, v := range vs {
		if v != "" {
			n++
		}
	}
	return n
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// apply returns the items f keeps, all of them for an empty f.
func (f Filter) apply(items []any) ([]any, error) {
	if len(f) == 0 {
		return items, nil
	}
	out := make([]any, 0, len(items))
	for _, it := range items {
		ok, err := f.matches(it)
		if err != nil {
			return nil, fmt.Errorf("filter: %w", err)
		}
		if ok {
			out = append(out, it)
		}
	}
	return out, nil
}

// matches reports whether an item has, for every key of f, one of its
// values; a list field matches when any of its elements does.
func (f Filter) matches(item any) (bool, error) {
	b, err := json.Marshal(item)
	if err != nil {
		return false, err
	}
	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		return false, fmt.Errorf("item is not an object: %w", err)
	}
	for k, want := range f {
		if !hasAny(fields[k], want) {
			return false, nil
		}
	}
	return true, nil
}

func hasAny(v any, want FilterValues) bool {
	switch v := v.(type) {
	case nil:
		return false
	case []any:
		return slices.ContainsFunc(v, func(e any) bool { return hasAny(e, want) })
	case string:
		return slices.Contains(want, v)
	default:
		return slices.Contains(want, fmt.Sprint(v))
	}
}
