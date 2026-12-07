// Package pubsub is the publish-only handler kind that publishes notify
// events to Google Cloud Pub/Sub.
//
//	handlers:
//	  bus:
//	    pubsub: {topic: projects/acme/topics/iamigrate}
//
// Credentials are Application Default Credentials (or $PUBSUB_EMULATOR_HOST
// for the emulator). Importing the package registers the kind.
package pubsub

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	gpubsub "cloud.google.com/go/pubsub/v2"
	"github.com/cerberauth/iamigrate/pkg/hooks"
)

// Kind is the key of the handler in hooks.yaml.
const Kind = "pubsub"

// defaultMaxBytes keeps a message, its attributes included, under Pub/Sub's
// limit of 10 MB.
const defaultMaxBytes = 9_000_000

var topicName = regexp.MustCompile(`^projects/[^/]+/topics/[^/]+$`)

// Config is the pubsub handler's configuration.
type Config struct {
	hooks.PublishConfig `yaml:",inline"`
	// Topic is the topic's full name, projects/<project>/topics/<topic>.
	Topic string `yaml:"topic"`
	// Ordering publishes with the job ID as ordering key, so a job's events
	// reach a subscription with message ordering enabled in the order they
	// were published. The subscription needs enable_message_ordering.
	Ordering        bool          `yaml:"ordering,omitempty"`
	MaxMessageBytes int           `yaml:"max_message_bytes,omitempty"`
	Timeout         time.Duration `yaml:"timeout,omitempty"`
}

// Validate implements hooks.KindConfig.
func (c *Config) Validate() error {
	if err := c.PublishConfig.Validate(); err != nil {
		return err
	}
	if !topicName.MatchString(c.Topic) {
		return errors.New("topic is required, as projects/<project>/topics/<topic>")
	}
	if c.MaxMessageBytes < 0 || c.Timeout < 0 {
		return errors.New("max_message_bytes and timeout can't be negative")
	}
	return nil
}

func init() {
	hooks.RegisterKind(Kind, hooks.Kind{
		Config:      func() hooks.KindConfig { return &Config{} },
		Build:       func(cfg hooks.KindConfig) (hooks.Handler, error) { return New(*cfg.(*Config)) },
		PublishOnly: true,
		Binary:      true,
	})
}

// Message is the Pub/Sub message of m. The hook, event ID and job ID are
// attributes; with ordering, the job ID is the ordering key. CloudEvents in
// binary mode follow the Pub/Sub protocol binding: `ce-`prefixed attributes,
// with the content type as the content-type attribute.
func Message(m hooks.Message, ordering bool) *gpubsub.Message {
	attrs := map[string]string{"content-type": m.ContentType}
	if m.Binary {
		for _, k := range slices.Sorted(maps.Keys(m.Attributes)) {
			attrs["ce-"+k] = m.Attributes[k]
		}
	} else {
		attrs["hook"], attrs["event_id"] = m.Hook, m.ID
		if m.JobID != "" {
			attrs["job_id"] = m.JobID
		}
	}
	msg := &gpubsub.Message{Data: m.Body, Attributes: attrs}
	if ordering && m.JobID != "" {
		msg.OrderingKey = m.JobID
	}
	return msg
}

// publisher is what the transport needs of a Pub/Sub publisher; tests
// replace it.
type publisher interface {
	// publish returns once Pub/Sub has accepted the message.
	publish(ctx context.Context, m *gpubsub.Message) error
	// resume lets an ordering key publish again after a failure.
	resume(key string)
	stop()
}

// Transport publishes hooks.Messages to a topic.
type Transport struct {
	p        publisher
	ordering bool
	max      int
	timeout  time.Duration
}

// MaxSize implements hooks.Transport.
func (t *Transport) MaxSize() int { return t.max }

// Publish implements hooks.Transport: it returns once Pub/Sub has accepted
// the message. A failure on an ordering key pauses it in the client, so
// nothing is published out of order; the key is resumed here, since the
// durable delivery redelivers the failed event before the next.
func (t *Transport) Publish(ctx context.Context, m hooks.Message) error {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	msg := Message(m, t.ordering)
	if err := t.p.publish(ctx, msg); err != nil {
		if msg.OrderingKey != "" {
			t.p.resume(msg.OrderingKey)
		}
		return fmt.Errorf("pubsub: %w", err)
	}
	return nil
}

// Close flushes and stops the publisher.
func (t *Transport) Close() error {
	t.p.stop()
	return nil
}

// NewTransport returns a Transport publishing through p as c says.
func NewTransport(p publisher, c Config) *Transport {
	t := &Transport{p: p, ordering: c.Ordering, max: c.MaxMessageBytes, timeout: c.Timeout}
	if t.max == 0 {
		t.max = defaultMaxBytes
	}
	if t.timeout == 0 {
		t.timeout = 30 * time.Second
	}
	return t
}

// New returns the handler c describes: a Publisher over a Transport. The
// client connects, with Application Default Credentials, when the first
// message is published, so credentials that aren't there yet (or a network
// that isn't) don't stop a run before its steps.
func New(c Config) (hooks.Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	parts := strings.Split(c.Topic, "/")
	lazy := &lazyPublisher{project: parts[1], topic: c.Topic, ordering: c.Ordering}
	return hooks.NewPublisher(NewTransport(lazy, c), c.PublishConfig), nil
}

// lazyPublisher is the publisher of the client library, created at its first
// use.
type lazyPublisher struct {
	project, topic string
	ordering       bool

	mu     sync.Mutex
	client *gpubsub.Client
	pub    *gpubsub.Publisher
}

func (l *lazyPublisher) get(ctx context.Context) (*gpubsub.Publisher, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pub != nil {
		return l.pub, nil
	}
	cl, err := gpubsub.NewClient(ctx, l.project)
	if err != nil {
		return nil, err
	}
	p := cl.Publisher(l.topic)
	p.EnableMessageOrdering = l.ordering
	// the caller waits for each message: don't hold it back to fill a batch
	p.PublishSettings.CountThreshold = 1
	p.PublishSettings.DelayThreshold = time.Millisecond
	l.client, l.pub = cl, p
	return p, nil
}

func (l *lazyPublisher) publish(ctx context.Context, m *gpubsub.Message) error {
	p, err := l.get(ctx)
	if err != nil {
		return err
	}
	_, err = p.Publish(ctx, m).Get(ctx)
	return err
}

func (l *lazyPublisher) resume(key string) {
	l.mu.Lock()
	p := l.pub
	l.mu.Unlock()
	if p != nil {
		p.ResumePublish(key)
	}
}

func (l *lazyPublisher) stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pub != nil {
		l.pub.Stop()
		_ = l.client.Close()
		l.pub, l.client = nil, nil
	}
}
