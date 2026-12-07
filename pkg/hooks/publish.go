package hooks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
)

const jsonContentType = "application/json"

// Message formats a publish-only handler can send.
const (
	// FormatIamigrate is the Envelope, as a webhook gets it.
	FormatIamigrate = "iamigrate"
	// FormatCloudEvents is a CloudEvents 1.0 event whose data is the
	// Envelope's data.
	FormatCloudEvents = "cloudevents"
)

// CloudEvents modes.
const (
	// ModeStructured puts the whole event in the body, as JSON.
	ModeStructured = "structured"
	// ModeBinary puts the data in the body and the event's attributes in
	// the transport's headers or attributes, for the kinds that have them.
	ModeBinary = "binary"
)

// CloudEventsTypePrefix prefixes the type of an event: the hook follows.
const CloudEventsTypePrefix = "io.cerberauth.iamigrate."

// PublishConfig is what every publish-only handler kind takes, embedded
// (`yaml:",inline"`) in its own configuration.
type PublishConfig struct {
	// Format is iamigrate (the default) or cloudevents.
	Format string `yaml:"format,omitempty"`
	// Mode is how cloudevents goes out: structured (the default) or
	// binary, where the transport has headers or attributes.
	Mode string `yaml:"mode,omitempty"`
	// Batch is how many items one message of a per-user event carries.
	Batch int `yaml:"batch_size,omitempty"`
}

type publishing interface{ publishConfig() PublishConfig }

func (c PublishConfig) publishConfig() PublishConfig { return c }

// Validate reports an unknown format or mode.
func (c PublishConfig) Validate() error {
	switch c.Format {
	case "", FormatIamigrate:
		if c.Mode != "" {
			return fmt.Errorf("mode is only for format %s", FormatCloudEvents)
		}
	case FormatCloudEvents:
		if c.Mode != "" && c.Mode != ModeStructured && c.Mode != ModeBinary {
			return fmt.Errorf("mode must be %q or %q, got %q", ModeStructured, ModeBinary, c.Mode)
		}
	default:
		return fmt.Errorf("format must be %q or %q, got %q", FormatIamigrate, FormatCloudEvents, c.Format)
	}
	if c.Batch < 0 {
		return errors.New("batch_size can't be negative")
	}
	return nil
}

// BatchSize implements KindConfig.
func (c PublishConfig) BatchSize() int { return c.Batch }

// Message is what a publish-only handler hands its transport: one envelope
// (or one part of it), encoded.
type Message struct {
	// ID is the event ID, to become the transport's message ID or its
	// deduplication key where it has one, so a redelivered event is
	// recognized. The parts of a split envelope have IDs of their own, the
	// same on every run; the first keeps the event ID.
	ID   string
	Hook string
	// JobID is empty for a standalone command.
	JobID       string
	ContentType string
	// Outcome is how the message's subject went, for the brokers whose
	// subscriptions filter on message attributes: done or failed for the
	// job events, succeeded, failed or mixed for a batch of users' results.
	// "" for an event with none.
	Outcome string
	Body    []byte
	// Attributes carry the message's metadata for the transport's headers
	// or attributes. For FormatIamigrate they are hook, event_id and
	// job_id (when there is one). For CloudEvents in binary mode they are
	// the event's context attributes by their plain names (specversion, id,
	// source, type, and the extensions), for the transport to prefix as its
	// CloudEvents binding says; datacontenttype is ContentType.
	Attributes map[string]string
	// Binary is set when Attributes are CloudEvents attributes.
	Binary bool
}

// Transport sends Messages to a broker.
type Transport interface {
	// Publish returns once the broker has accepted the message, as far as
	// its protocol can tell (confirms, acknowledgements).
	Publish(ctx context.Context, m Message) error
	// MaxSize is the largest body the broker takes, 0 for no limit that
	// matters. A larger envelope is split into several messages.
	MaxSize() int
}

// Publisher is a Handler that encodes each Envelope and publishes it through
// a Transport. It never answers, so it only serves notify events.
type Publisher struct {
	t   Transport
	cfg PublishConfig
}

// NewPublisher returns the Publisher sending through t as c says.
func NewPublisher(t Transport, c PublishConfig) *Publisher {
	return &Publisher{t: t, cfg: c}
}

// Close closes the transport, if it has anything to close (a connection to
// the broker).
func (p *Publisher) Close() error {
	if c, ok := p.t.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// PublishOnly marks p as unable to answer.
func (p *Publisher) PublishOnly() {}

// Call publishes env, in as many messages as the transport's size limit
// requires, and answers nothing.
func (p *Publisher) Call(ctx context.Context, env Envelope) (json.RawMessage, error) {
	msgs, err := p.encode(env)
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		if err := p.t.Publish(ctx, m); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

// encode returns the messages env goes out as.
func (p *Publisher) encode(env Envelope) ([]Message, error) {
	data, err := scrub(env.Data)
	if err != nil {
		return nil, err
	}
	env.Data = data
	parts, err := p.split(env, p.t.MaxSize())
	if err != nil {
		return nil, err
	}
	for i := range parts {
		if i > 0 {
			parts[i].env.EventID = PartID(env.EventID, i)
		}
	}
	msgs := make([]Message, len(parts))
	for i, part := range parts {
		m, err := p.message(part.env)
		if err != nil {
			return nil, err
		}
		if max := p.t.MaxSize(); max > 0 && len(m.Body) > max {
			return nil, fmt.Errorf("a %s message of %d bytes is over the transport's limit of %d, and can't be split", env.Hook, len(m.Body), max)
		}
		msgs[i] = m
	}
	return msgs, nil
}

type part struct{ env Envelope }

// split cuts env, whose data is {"items": [...]}, in halves until each
// encoded part fits max. Anything else is a part of its own.
func (p *Publisher) split(env Envelope, max int) ([]part, error) {
	if max <= 0 {
		return []part{{env}}, nil
	}
	m, err := p.message(env)
	if err != nil {
		return nil, err
	}
	if len(m.Body) <= max {
		return []part{{env}}, nil
	}
	items, rest, ok := itemsOf(env.Data)
	if !ok || len(items) < 2 {
		return []part{{env}}, nil
	}
	var out []part
	for _, half := range [][]any{items[:len(items)/2], items[len(items)/2:]} {
		sub := env
		sub.Data = withItems(rest, half)
		if env.Batch != nil {
			sub.Batch = &BatchInfo{Index: env.Batch.Index, Size: len(half)}
		}
		ps, err := p.split(sub, max)
		if err != nil {
			return nil, err
		}
		out = append(out, ps...)
	}
	return out, nil
}

func itemsOf(data any) (items []any, rest map[string]any, ok bool) {
	m, isMap := data.(map[string]any)
	if !isMap {
		return nil, nil, false
	}
	items, ok = m["items"].([]any)
	return items, m, ok
}

func withItems(rest map[string]any, items []any) map[string]any {
	out := make(map[string]any, len(rest))
	for k, v := range rest {
		out[k] = v
	}
	out["items"] = items
	return out
}

// PartID is the event ID of the i-th part (from 1) of an envelope too large
// for one message: derived from the event ID, so it is the same on every run.
func PartID(eventID string, i int) string {
	sum := sha256.Sum256([]byte(eventID + "\x00part\x00" + strconv.Itoa(i)))
	return hex.EncodeToString(sum[:16])
}

// message encodes one envelope as the configured format says.
func (p *Publisher) message(env Envelope) (Message, error) {
	m := Message{ID: env.EventID, Hook: env.Hook, JobID: env.JobID, Outcome: outcomeOf(env)}
	if p.cfg.Format != FormatCloudEvents {
		body, err := json.Marshal(env)
		if err != nil {
			return m, err
		}
		m.ContentType, m.Body = jsonContentType, body
		m.Attributes = map[string]string{"hook": env.Hook, "event_id": env.EventID}
		if env.JobID != "" {
			m.Attributes["job_id"] = env.JobID
		}
		return m, nil
	}
	attrs := cloudEventAttributes(env)
	if p.cfg.Mode == ModeBinary {
		body, err := json.Marshal(env.Data)
		if err != nil {
			return m, err
		}
		m.ContentType, m.Body, m.Attributes, m.Binary = jsonContentType, body, attrs, true
		return m, nil
	}
	ev := make(map[string]any, len(attrs)+2)
	for k, v := range attrs {
		ev[k] = v
	}
	ev["datacontenttype"] = jsonContentType
	ev["data"] = env.Data
	body, err := json.Marshal(ev)
	if err != nil {
		return m, err
	}
	m.ContentType, m.Body = "application/cloudevents+json", body
	return m, nil
}

// outcomeOf is the Outcome of env's message.
func outcomeOf(env Envelope) string {
	switch env.Hook {
	case JobDone:
		return "done"
	case JobFailed:
		return "failed"
	}
	items, _, ok := itemsOf(env.Data)
	if !ok || len(items) == 0 {
		return ""
	}
	outcome := ""
	for _, it := range items {
		fields, _ := it.(map[string]any)
		o, _ := fields["outcome"].(string)
		switch {
		case o == "":
			return ""
		case outcome == "":
			outcome = o
		case outcome != o:
			return "mixed"
		}
	}
	return outcome
}

// cloudEventAttributes are the context attributes of env's CloudEvent: the
// required four, and the iamigrate extensions (CloudEvents names them in
// lowercase letters and digits).
func cloudEventAttributes(env Envelope) map[string]string {
	source := "urn:iamigrate"
	if env.JobID != "" {
		source = "urn:iamigrate:job:" + env.JobID
	}
	a := map[string]string{
		"specversion":      "1.0",
		"id":               env.EventID,
		"type":             CloudEventsTypePrefix + env.Hook,
		"source":           source,
		"iamigrateversion": env.Version,
	}
	if env.State != "" {
		a["iamigratestate"] = env.State
	}
	if env.Batch != nil {
		a["iamigratebatchindex"] = strconv.Itoa(env.Batch.Index)
		a["iamigratebatchsize"] = strconv.Itoa(env.Batch.Size)
	}
	return a
}

// secretKeys are the keys of a value that can hold a credential. A notify
// event never carries one, so this is a guard, not a feature: a message to
// a broker, read by every subscriber, must never hold a password hash or an
// MFA secret, whatever a later change puts in a payload.
var secretKeys = map[string]bool{
	"password": true, "password_hash": true, "passwordhash": true, "hash": true, "hashes": true,
	"credentials": true, "mfa": true, "mfa_factors": true, "secret": true,
	"totp": true, "totp_secret": true, "recovery_codes": true,
}

// scrub returns v as generic JSON with every secretKeys key removed, at any
// depth.
func scrub(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	// UseNumber keeps big integers as they were written.
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return dropSecrets(out), nil
}

func dropSecrets(v any) any {
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			if secretKeys[k] {
				delete(v, k)
				continue
			}
			v[k] = dropSecrets(e)
		}
		return v
	case []any:
		for i, e := range v {
			v[i] = dropSecrets(e)
		}
	}
	return v
}
