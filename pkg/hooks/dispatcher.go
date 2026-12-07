package hooks

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Dispatcher fires the hooks of one hooks.yaml. The zero of *Dispatcher,
// nil, fires nothing: every call is a no-op that lets the built-in
// behavior apply.
//
// ForJob and InState return copies scoped to a job and a state, which the
// envelopes and recorded Results carry, so one Dispatcher can serve every
// job of `iamigrate serve`.
type Dispatcher struct {
	cfg      *Config
	handlers map[string]Handler
	sizes    map[string]int

	// scope keys event IDs: the job ID, or a random ID per standalone run.
	scope  string
	jobID  string
	state  string
	record func(Result)
	now    func() time.Time

	// outbox keeps the durable calls of the job d is scoped to; nil for a
	// standalone command, which has none.
	outbox Outbox
	down   *downSet
}

// New returns the Dispatcher of cfg, building its handlers (and so reading
// their secrets) up front, so a missing secret stops a run before any step
// rather than at its first hook call.
func New(cfg *Config) (*Dispatcher, error) {
	d := &Dispatcher{cfg: cfg, handlers: map[string]Handler{}, sizes: map[string]int{}, now: time.Now}
	for _, name := range sortedKeys(cfg.Handlers) {
		h, batch, err := cfg.Handlers[name].build()
		if err != nil {
			return nil, fmt.Errorf("hooks: handler %q: %w", name, err)
		}
		d.handlers[name] = h
		d.sizes[name] = defaultBatchSize
		if batch > 0 {
			d.sizes[name] = batch
		}
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	d.scope = "run-" + hex.EncodeToString(b[:])
	return d, nil
}

// Close stops what the handlers started, the programs of exec handlers.
// It is safe on a nil Dispatcher.
func (d *Dispatcher) Close() error {
	if d == nil {
		return nil
	}
	var errs []error
	for _, h := range d.handlers {
		if c, ok := h.(io.Closer); ok {
			errs = append(errs, c.Close())
		}
	}
	return errors.Join(errs...)
}

// Handler returns the handler named name, nil if there is none, for tests
// of handler kinds built outside this package.
func (d *Dispatcher) Handler(name string) Handler {
	if d == nil {
		return nil
	}
	return d.handlers[name]
}

// SetHandler replaces (or adds) the handler named name, for tests and for
// handler kinds built outside this package.
func (d *Dispatcher) SetHandler(name string, h Handler, batchSize int) {
	d.handlers[name] = h
	if batchSize <= 0 {
		batchSize = defaultBatchSize
	}
	d.sizes[name] = batchSize
}

// Config returns the configuration d was built from, nil for a nil d.
func (d *Dispatcher) Config() *Config {
	if d == nil {
		return nil
	}
	return d.cfg
}

// ForJob returns d scoped to job id, recording its Results with record.
func (d *Dispatcher) ForJob(id string, record func(Result)) *Dispatcher {
	if d == nil {
		return nil
	}
	c := *d
	c.scope, c.jobID, c.record = id, id, record
	return &c
}

// InState returns d scoped to a job state.
func (d *Dispatcher) InState(state string) *Dispatcher {
	if d == nil {
		return nil
	}
	c := *d
	c.state = state
	return &c
}

type dispatcherKey struct{}

// WithDispatcher returns a context carrying d, for steps and connectors to
// fire hooks through without their signatures changing.
func WithDispatcher(ctx context.Context, d *Dispatcher) context.Context {
	return context.WithValue(ctx, dispatcherKey{}, d)
}

// FromContext returns the Dispatcher in ctx, or nil if there is none.
func FromContext(ctx context.Context) *Dispatcher {
	d, _ := ctx.Value(dispatcherKey{}).(*Dispatcher)
	return d
}

// VetoError is a veto event's handler answering {"allow": false}.
type VetoError struct {
	Hook, Reason string
}

func (e *VetoError) Error() string {
	if e.Reason == "" {
		return fmt.Sprintf("hook %s vetoed", e.Hook)
	}
	return fmt.Sprintf("hook %s vetoed: %s", e.Hook, e.Reason)
}

// Answer is a handler's answer to an event. Allow is false only for a veto.
type Answer struct {
	Allow bool
	// Raw is the answer to a decide event, for the step to interpret; nil
	// when there was no answer, or the hook isn't configured.
	Raw json.RawMessage
}

// Configured reports whether the event hook is configured, so a step can
// skip building an expensive payload for nobody.
func (d *Dispatcher) Configured(hook string) bool {
	if d == nil {
		return false
	}
	return len(d.cfg.Events[hook]) > 0
}

// Event fires the event hook with data. It returns a *VetoError for a veto
// event a handler vetoed, and the handler's error when it failed and its
// on_failure is fail. Otherwise the step goes on, Answer.Raw holding the
// answer of a decide event.
//
// An event with several handlers calls them in order. A veto event stops at
// the first that vetoes or fails the step, so all of them must allow. A
// notify event calls every one whatever the others did, each with its own
// on_failure and recorded Result; the step fails if any of them did, with
// every failure in the error.
func (d *Dispatcher) Event(ctx context.Context, hook string, data any) (Answer, error) {
	return d.event(ctx, hook, nil, data)
}

// EventAt fires the event hook for one of several parts of a step, the
// index-th (from 1) of a chunked import say, so each gets its own event ID.
func (d *Dispatcher) EventAt(ctx context.Context, hook string, index, size int, data any) (Answer, error) {
	return d.event(ctx, hook, &BatchInfo{Index: index, Size: size}, data)
}

// Notify fires the notify event hook with items, in batches of each
// handler's batch size rather than one call per item. A handler with a
// filter only gets the items that match it, and no call at all when none
// does. The handlers' answers are ignored.
func (d *Dispatcher) Notify(ctx context.Context, hook string, items []any) error {
	if events[hook] != notify {
		return fmt.Errorf("hooks: %s isn't a notify event", hook)
	}
	if !d.Configured(hook) || len(items) == 0 {
		return nil
	}
	refs := d.cfg.Events[hook]
	var errs []error
	for _, ref := range refs {
		mine, err := ref.Filter.apply(items)
		if err != nil {
			errs = append(errs, fmt.Errorf("hook %s: %w", hook, err))
			continue
		}
		size := d.sizes[ref.Handler]
		for i, start := 1, 0; start < len(mine); i, start = i+1, start+size {
			batch := mine[start:min(start+size, len(mine))]
			if _, err := d.eventRef(ctx, hook, notify, ref, len(refs) > 1, &BatchInfo{Index: i, Size: len(batch)}, map[string]any{"items": batch}); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return joinErrors(errs)
}

func joinErrors(errs []error) error {
	if len(errs) <= 1 {
		if len(errs) == 1 {
			return errs[0]
		}
		return nil
	}
	return errors.Join(errs...)
}

func (d *Dispatcher) event(ctx context.Context, hook string, batch *BatchInfo, data any) (Answer, error) {
	kind, known := events[hook]
	if !known {
		return Answer{}, fmt.Errorf("hooks: unknown event %q", hook)
	}
	if !d.Configured(hook) {
		return Answer{Allow: true}, nil
	}
	refs := d.cfg.Events[hook]
	last := Answer{Allow: true}
	var errs []error
	for _, ref := range refs {
		// A notification handler on a veto or decide event only observes.
		refKind := kind
		if d.cfg.isNotifier(ref.Handler) {
			refKind = notify
		}
		a, err := d.eventRef(ctx, hook, refKind, ref, len(refs) > 1, batch, data)
		if refKind == notify {
			if err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err != nil {
			return Answer{}, err
		}
		last = a
	}
	return last, joinErrors(errs)
}

// eventRef calls the handler of one reference of an event. several says the
// event has more than one, so the event IDs and recorded Results tell the
// handlers apart.
func (d *Dispatcher) eventRef(ctx context.Context, hook string, kind eventKind, ref Ref, several bool, batch *BatchInfo, data any) (Answer, error) {
	salt, name := "", ""
	if several {
		salt, name = ref.Handler, ref.Handler
	}
	env := d.envelope(hook, salt, batch, data)
	if ref.Delivery == Durable {
		return d.durable(ctx, hook, ref, name, env)
	}
	raw, err := d.call(ctx, ref, env)
	if err == nil && kind == veto {
		var a struct {
			Allow  *bool  `json:"allow"`
			Reason string `json:"reason"`
		}
		if len(raw) > 0 {
			err = json.Unmarshal(raw, &a)
		}
		if err == nil && a.Allow != nil && !*a.Allow {
			d.add(Result{Hook: hook, Handler: name, EventID: env.EventID, Outcome: Vetoed, Reason: a.Reason})
			return Answer{}, &VetoError{Hook: hook, Reason: a.Reason}
		}
	}
	if err != nil {
		return d.failed(hook, name, env.EventID, ref.onFailure(kind != notify), err)
	}
	return Answer{Allow: true, Raw: raw}, nil
}

func (d *Dispatcher) failed(hook, handler, eventID string, onFailure OnFailure, err error) (Answer, error) {
	if onFailure == Ignore {
		d.add(Result{Hook: hook, Handler: handler, EventID: eventID, Outcome: Ignored, Reason: err.Error()})
		return Answer{Allow: true}, nil
	}
	d.add(Result{Hook: hook, Handler: handler, EventID: eventID, Outcome: Failed, Reason: err.Error()})
	return Answer{}, fmt.Errorf("hook %s: %w", hook, err)
}

// onFailure resolves r's on_failure, defaulting to fail when the hook's
// answer matters and to ignore when it doesn't.
func (r Ref) onFailure(answerMatters bool) OnFailure {
	if r.OnFailure != "" {
		return r.OnFailure
	}
	if answerMatters {
		return Fail
	}
	return Ignore
}

// Item is one user (or organization, role, ...) in a strategy batch, keyed
// by its source ID, which the handler's answer is keyed by too.
type Item struct {
	Key  string
	Data any
}

// Batcher sends the items of one strategy in batches of the handler's
// batch size, numbering the batches in the order they're sent so their
// event IDs are the same on every run over the same input. Feed it in input
// order.
type Batcher struct {
	d    *Dispatcher
	hook string
	ref  Ref

	mu   sync.Mutex
	next int
}

// Batcher returns a Batcher for the strategy hook delegated to ref.
func (d *Dispatcher) Batcher(hook string, ref Ref) *Batcher {
	return &Batcher{d: d, hook: hook, ref: ref}
}

// Size is how many items the caller should gather before calling Resolve.
func (b *Batcher) Size() int {
	if b.d == nil {
		return defaultBatchSize
	}
	if n, ok := b.d.sizes[b.ref.Handler]; ok {
		return n
	}
	return defaultBatchSize
}

// Resolve sends items, in as many calls as the batch size requires, and
// returns the handler's answer for each, by key. When the handler failed and
// its on_failure is ignore, it returns nil and no error, for the caller to
// fall back to the built-in behavior.
func (b *Batcher) Resolve(ctx context.Context, items []Item) (map[string]json.RawMessage, error) {
	if b.d == nil {
		return nil, errors.New("hooks: strategy " + b.hook + " is delegated to a handler but no hooks file is loaded")
	}
	if !IsStrategy(b.hook) {
		return nil, fmt.Errorf("hooks: unknown strategy %q", b.hook)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]json.RawMessage, len(items))
	size := b.Size()
	for start := 0; start < len(items); start += size {
		batch := items[start:min(start+size, len(items))]
		b.next++
		res, err := b.d.strategy(ctx, b.hook, b.ref, b.next, batch)
		if err != nil || res == nil {
			return nil, err
		}
		for k, v := range res {
			out[k] = v
		}
	}
	return out, nil
}

func (d *Dispatcher) strategy(ctx context.Context, hook string, ref Ref, index int, items []Item) (map[string]json.RawMessage, error) {
	data := make(map[string]any, len(items))
	for _, it := range items {
		if _, dup := data[it.Key]; dup {
			return nil, fmt.Errorf("hooks: %s: duplicate item key %q in one batch", hook, it.Key)
		}
		data[it.Key] = it.Data
	}
	env := d.envelope(hook, "", &BatchInfo{Index: index, Size: len(items)}, map[string]any{"items": data})
	raw, err := d.call(ctx, ref, env)
	var res struct {
		Results map[string]json.RawMessage `json:"results"`
	}
	if err == nil {
		err = json.Unmarshal(raw, &res)
	}
	if err == nil {
		err = checkKeys(data, res.Results)
	}
	if err != nil {
		_, err = d.failed(hook, "", env.EventID, ref.onFailure(true), err)
		return nil, err
	}
	return res.Results, nil
}

// checkKeys reports an answer that doesn't hold exactly one result per item:
// a missing one would silently apply the built-in behavior to that user, an
// extra one means the handler answered some other batch.
func checkKeys(sent map[string]any, got map[string]json.RawMessage) error {
	for k := range sent {
		if _, ok := got[k]; !ok {
			return fmt.Errorf("answer has no result for %q", k)
		}
	}
	for k := range got {
		if _, ok := sent[k]; !ok {
			return fmt.Errorf("answer has a result for %q, which wasn't sent", k)
		}
	}
	return nil
}

func (d *Dispatcher) call(ctx context.Context, ref Ref, env Envelope) (json.RawMessage, error) {
	h, ok := d.handlers[ref.Handler]
	if !ok {
		return nil, fmt.Errorf("handler %q is not declared", ref.Handler)
	}
	return h.Call(ctx, env)
}

// envelope builds the request of a hook call. salt, a handler's name for an
// event with several, keeps their event IDs apart; "" gives the ID the
// event has when it has one handler, whatever its name.
func (d *Dispatcher) envelope(hook, salt string, batch *BatchInfo, data any) Envelope {
	scope := d.scope
	if salt != "" {
		scope += "\x00" + salt
	}
	index := 0
	if batch != nil {
		index = batch.Index
	}
	return Envelope{
		Version: Version,
		Hook:    hook,
		EventID: EventID(scope, hook, d.state, index),
		JobID:   d.jobID,
		State:   d.state,
		Batch:   batch,
		Data:    data,
	}
}

// EventID is the deterministic ID of a hook call: the same scope (job),
// hook, state and batch index (0 for an event) give the same ID.
func EventID(scope, hook, state string, index int) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%s\x00%d", scope, hook, state, index))
	return hex.EncodeToString(sum[:16])
}

func (d *Dispatcher) add(r Result) {
	if d.record == nil {
		return
	}
	r.State = d.state
	r.At = d.now().UTC()
	d.record(r)
}
