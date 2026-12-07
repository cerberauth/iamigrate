package hooks

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Delivery is how a notify event's call reaches its handler.
type Delivery string

const (
	// BestEffort is the default: a call that fails is recorded and the event
	// is lost.
	BestEffort Delivery = "best_effort"
	// Durable persists the call on the job before sending it, removes it
	// once the handler accepts it, and redelivers it, with the same event
	// ID, until then: at least once.
	Durable Delivery = "durable"
)

// Undelivered is the Outcome of a durable call its handler didn't accept:
// the call is kept on the job to be redelivered.
const Undelivered Outcome = "undelivered"

// Pending is a durable call waiting to be accepted by its handler.
type Pending struct {
	Handler string `json:"handler"`
	Hook    string `json:"hook"`
	EventID string `json:"event_id"`
	State   string `json:"state,omitempty"`
	// Envelope is the call as it is redelivered. The API leaves it out of
	// a job's view, since it can hold the users of a batch.
	Envelope  *Envelope `json:"envelope,omitempty"`
	QueuedAt  time.Time `json:"queued_at"`
	Attempts  int       `json:"attempts,omitempty"`
	LastError string    `json:"last_error,omitempty"`
}

// Key identifies a pending call: the same handler and event ID are the same
// call.
func (p Pending) Key() string { return p.Handler + "\x00" + p.EventID }

// Outbox is where a job keeps the durable calls not yet accepted. It
// persists them: Add must have made the call durable when it returns.
type Outbox interface {
	// Pending returns the calls waiting, in the order they were added.
	Pending() []Pending
	// Add keeps p, unless a call with its Key is already kept.
	Add(p Pending) error
	// Delivered removes the call with p's Key.
	Delivered(p Pending) error
	// Failed records that a delivery of p was refused with err.
	Failed(p Pending, err error) error
}

// WithOutbox returns d keeping the durable calls of the job it is scoped to
// in o.
func (d *Dispatcher) WithOutbox(o Outbox) *Dispatcher {
	if d == nil {
		return nil
	}
	c := *d
	c.outbox = o
	c.down = &downSet{m: map[string]bool{}}
	return &c
}

// downSet remembers the handlers that refused a durable call during this
// run: the rest of their calls are queued without trying them, so a handler
// that is down doesn't make every batch wait out its retries.
type downSet struct {
	mu sync.Mutex
	m  map[string]bool
}

func (s *downSet) isDown(handler string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[handler]
}

func (s *downSet) mark(handler string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[handler] = true
}

// CheckStandalone reports a durable delivery in d's configuration, which
// needs a job to keep the calls on: for a command that runs none.
func (d *Dispatcher) CheckStandalone() error {
	if d == nil {
		return nil
	}
	for _, hook := range sortedKeys(d.cfg.Events) {
		for _, ref := range d.cfg.Events[hook] {
			if ref.Delivery == Durable {
				return fmt.Errorf("events: %s: delivery: durable needs a job to keep the calls on: use it with `iamigrate job` or `iamigrate serve`, not a standalone command", hook)
			}
		}
	}
	return nil
}

// durable fires the call of a durable reference: kept on the job before it
// is sent, and removed once the handler accepts it. A handler that doesn't
// leaves it there, for Deliver.
func (d *Dispatcher) durable(ctx context.Context, hook string, ref Ref, name string, env Envelope) (Answer, error) {
	if d.outbox == nil {
		return Answer{}, fmt.Errorf("hook %s: delivery: durable needs a job", hook)
	}
	p := Pending{Handler: ref.Handler, Hook: hook, EventID: env.EventID, State: d.state, Envelope: &env, QueuedAt: d.now().UTC()}
	if err := d.outbox.Add(p); err != nil {
		return Answer{}, fmt.Errorf("hook %s: keeping the call to deliver: %w", hook, err)
	}
	if d.down.isDown(ref.Handler) {
		return Answer{Allow: true}, nil
	}
	if _, err := d.call(ctx, ref, env); err != nil {
		d.down.mark(ref.Handler)
		if ferr := d.outbox.Failed(p, err); ferr != nil {
			return Answer{}, ferr
		}
		d.add(Result{Hook: hook, Handler: name, EventID: env.EventID, Outcome: Undelivered, Reason: err.Error() + "; kept to be redelivered"})
		if ref.OnFailure == Fail {
			return Answer{}, fmt.Errorf("hook %s: %w", hook, err)
		}
		return Answer{Allow: true}, nil
	}
	if err := d.outbox.Delivered(p); err != nil {
		return Answer{}, err
	}
	return Answer{Allow: true}, nil
}

// DeliveryReport is what Deliver did.
type DeliveryReport struct {
	Delivered int
	Pending   int
}

// Deliver redelivers the calls waiting in the outbox, in the order they were
// added, with the event IDs they had. Once a handler refuses a call its later
// ones aren't tried, so a handler never gets them out of order. It reports
// how many were accepted and how many are still waiting, and returns an error
// only if the outbox itself failed.
func (d *Dispatcher) Deliver(ctx context.Context) (DeliveryReport, error) {
	var rep DeliveryReport
	if d == nil || d.outbox == nil {
		return rep, nil
	}
	blocked := map[string]bool{}
	var errs []error
	for _, p := range d.outbox.Pending() {
		if blocked[p.Handler] || ctx.Err() != nil {
			rep.Pending++
			continue
		}
		h, ok := d.handlers[p.Handler]
		var err error
		switch {
		case p.Envelope == nil:
			err = errors.New("the call to deliver is missing from the job")
		case !ok:
			err = fmt.Errorf("handler %q is not declared in the hooks file", p.Handler)
		default:
			_, err = h.Call(ctx, *p.Envelope)
		}
		if err != nil {
			blocked[p.Handler] = true
			rep.Pending++
			if ferr := d.outbox.Failed(p, err); ferr != nil {
				errs = append(errs, ferr)
			}
			continue
		}
		if derr := d.outbox.Delivered(p); derr != nil {
			errs = append(errs, derr)
			rep.Pending++
			continue
		}
		rep.Delivered++
	}
	return rep, errors.Join(errs...)
}
