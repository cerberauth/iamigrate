package hooks

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

const webhookKind = "webhook"

// KindConfig is the configuration of a handler kind other than webhook,
// decoded from its entry in hooks.yaml.
type KindConfig interface {
	// Validate reports a configuration that can't work, without touching
	// the network or the environment.
	Validate() error
	// BatchSize is how many items one call of a per-user event carries, 0
	// for the default.
	BatchSize() int
}

// Kind registers a handler kind: how its configuration decodes, and how its
// handler is built.
type Kind struct {
	// Config returns a pointer to the zero configuration to decode the
	// kind's YAML into.
	Config func() KindConfig
	// Build returns the handler cfg describes, with its credentials read.
	Build func(cfg KindConfig) (Handler, error)
	// PublishOnly marks a handler that sends one way and can't answer: it
	// is refused on a veto or decide event, and on a strategy, whose
	// answer matters. Its handler must implement PublishOnly.
	PublishOnly bool
	// Notifier marks a PublishOnly handler that tells people about a job
	// (chat, email): besides the notify events it can be added to a veto or
	// decide event as an observer, which is told but never answers, so a
	// decide event that has its one answering handler can still be sent to
	// a channel.
	Notifier bool
	// JobEventsOnly marks a handler for people rather than systems, which
	// is refused on the per-user events (their items identify users).
	JobEventsOnly bool
	// Binary says the transport has headers or attributes to carry
	// CloudEvents in binary mode.
	Binary bool
}

var (
	kindsMu sync.RWMutex
	kinds   = map[string]Kind{}
)

// RegisterKind adds a handler kind, under the key it takes in hooks.yaml.
// Kinds register from the init of the package implementing them.
func RegisterKind(name string, k Kind) {
	kindsMu.Lock()
	defer kindsMu.Unlock()
	if name == "" || name == webhookKind {
		panic("hooks: invalid handler kind name " + name)
	}
	if _, dup := kinds[name]; dup {
		panic("hooks: handler kind " + name + " registered twice")
	}
	if k.Config == nil || k.Build == nil {
		panic("hooks: handler kind " + name + " needs Config and Build")
	}
	kinds[name] = k
}

func lookupKind(name string) (Kind, bool) {
	kindsMu.RLock()
	defer kindsMu.RUnlock()
	k, ok := kinds[name]
	return k, ok
}

// KindNames lists the handler kinds, webhook included.
func KindNames() []string {
	kindsMu.RLock()
	defer kindsMu.RUnlock()
	names := []string{webhookKind}
	for n := range kinds {
		names = append(names, n)
	}
	sort.Strings(names[1:])
	return names
}

// PublishOnly marks a handler that only publishes: it never answers, so
// only a notify event can use it.
type PublishOnly interface {
	PublishOnly()
}

// UnmarshalYAML reads a handler: a mapping with exactly one key, its kind.
func (h *HandlerConfig) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: a handler is a mapping with its kind as the key (%s)", n.Line, strings.Join(KindNames(), ", "))
	}
	if len(n.Content) == 0 {
		return nil
	}
	if len(n.Content) > 2 {
		return fmt.Errorf("line %d: a handler has exactly one kind (%s)", n.Line, strings.Join(KindNames(), ", "))
	}
	key, val := n.Content[0], n.Content[1]
	if key.Value == webhookKind {
		var w WebhookConfig
		if err := strictDecode(val, &w); err != nil {
			return err
		}
		h.Webhook = &w
		return nil
	}
	k, ok := lookupKind(key.Value)
	if !ok {
		return fmt.Errorf("line %d: field %s not found: the handler kinds are %s", key.Line, key.Value, strings.Join(KindNames(), ", "))
	}
	cfg := k.Config()
	if err := strictDecode(val, cfg); err != nil {
		return fmt.Errorf("%s: %w", key.Value, err)
	}
	h.kind, h.cfg = key.Value, cfg
	return nil
}

// strictDecode decodes n into v, rejecting unknown keys like the file's own
// decoder does (yaml.Node.Decode doesn't).
func strictDecode(n *yaml.Node, v any) error {
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return dec.Decode(v)
}

// Kind is the handler's kind, "" when none is set.
func (h HandlerConfig) Kind() string {
	switch {
	case h.Webhook != nil:
		return webhookKind
	default:
		return h.kind
	}
}

// build returns the handler h declares and its batch size.
func (h HandlerConfig) build() (Handler, int, error) {
	if h.Webhook != nil {
		w, err := NewWebhook(*h.Webhook)
		return w, h.Webhook.BatchSize, err
	}
	k, ok := lookupKind(h.kind)
	if !ok {
		return nil, 0, fmt.Errorf("unknown handler kind %q", h.kind)
	}
	handler, err := k.Build(h.cfg)
	if err != nil {
		return nil, 0, err
	}
	_, publishes := handler.(PublishOnly)
	if publishes != k.PublishOnly {
		return nil, 0, fmt.Errorf("handler kind %s: declared publish-only=%v but its handler is publish-only=%v", h.kind, k.PublishOnly, publishes)
	}
	return handler, h.cfg.BatchSize(), nil
}

// validate checks the handler's own configuration.
func (h HandlerConfig) validate() error {
	switch {
	case h.Webhook != nil:
		return h.Webhook.validate()
	case h.cfg != nil:
		if err := h.cfg.Validate(); err != nil {
			return fmt.Errorf("%s: %w", h.kind, err)
		}
		if p, ok := h.cfg.(publishing); ok {
			k, _ := lookupKind(h.kind)
			if p.publishConfig().Mode == ModeBinary && !k.Binary {
				return fmt.Errorf("%s: mode binary isn't available: it has no headers to carry CloudEvents attributes", h.kind)
			}
		}
		return nil
	}
	return fmt.Errorf("no kind set (%s)", strings.Join(KindNames(), ", "))
}

// checkAnswers reports a handler that can't take the event or strategy
// hook: one that only publishes can't answer a veto or decide event, or a
// strategy; one for people can't take a per-user event.
func (c *Config) checkAnswers(hook string, handler string, isEvent bool) error {
	h, ok := c.Handlers[handler]
	if !ok {
		return nil
	}
	k, ok := lookupKind(h.kind)
	if !ok {
		return nil
	}
	if k.PublishOnly && (!isEvent || (events[hook] != notify && !k.Notifier)) {
		what := "strategy"
		if isEvent {
			what = fmt.Sprintf("%s event", kindName(events[hook]))
		}
		return fmt.Errorf("handler %q (%s) only publishes and can't answer: %s %s needs an answer", handler, h.kind, what, hook)
	}
	if k.JobEventsOnly && isEvent {
		if _, perUser := filterFields[hook]; perUser {
			return fmt.Errorf("handler %q (%s) can't take %s: it carries users, and this kind only sends job-level events", handler, h.kind, hook)
		}
	}
	if hc, ok := h.cfg.(interface{ CheckHook(hook string) error }); ok {
		if err := hc.CheckHook(hook); err != nil {
			return fmt.Errorf("handler %q (%s): %w", handler, h.kind, err)
		}
	}
	return nil
}

// isNotifier reports whether the handler is of a Notifier kind.
func (c *Config) isNotifier(handler string) bool {
	h, ok := c.Handlers[handler]
	if !ok {
		return false
	}
	k, ok := lookupKind(h.kind)
	return ok && k.Notifier
}

func kindName(k eventKind) string {
	switch k {
	case veto:
		return "veto"
	case decide:
		return "decide"
	}
	return "notify"
}
