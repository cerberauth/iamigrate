// Package servicebus is the publish-only handler kind that publishes notify
// events to an Azure Service Bus queue or topic.
//
//	handlers:
//	  bus:
//	    servicebus: {namespace: acme.servicebus.windows.net, entity: iamigrate}
//
// Authentication is DefaultAzureCredential, or a connection string from the
// environment or a file. Importing the package registers the kind.
package servicebus

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azservicebus"
	"github.com/cerberauth/iamigrate/pkg/hooks"
)

// Kind is the key of the handler in hooks.yaml.
const Kind = "servicebus"

// defaultMaxBytes keeps a message, its properties included, under the
// standard tier's limit of 256 KB; raise it with max_message_bytes for a
// premium namespace.
const defaultMaxBytes = 200_000

// sessionID is the session of a standalone command's events, which has no
// job to group by.
const sessionID = "iamigrate"

// Config is the servicebus handler's configuration.
type Config struct {
	hooks.PublishConfig `yaml:",inline"`
	// Namespace is the fully qualified namespace, acme.servicebus.windows.net,
	// reached with DefaultAzureCredential.
	Namespace string `yaml:"namespace,omitempty"`
	// ConnectionStringEnv or ConnectionStringFile hold a connection string
	// instead: it is a credential, so never in hooks.yaml itself.
	ConnectionStringEnv  string `yaml:"connection_string_env,omitempty"`
	ConnectionStringFile string `yaml:"connection_string_file,omitempty"`
	// Entity is the queue or the topic published to.
	Entity string `yaml:"entity"`
	// Sessions is set for a session-enabled entity, which takes only
	// messages with a session ID: the job ID.
	Sessions        bool          `yaml:"sessions,omitempty"`
	MaxMessageBytes int           `yaml:"max_message_bytes,omitempty"`
	Timeout         time.Duration `yaml:"timeout,omitempty"`
}

func (c *Config) connectionString() bool {
	return c.ConnectionStringEnv != "" || c.ConnectionStringFile != ""
}

// Validate implements hooks.KindConfig.
func (c *Config) Validate() error {
	if err := c.PublishConfig.Validate(); err != nil {
		return err
	}
	switch {
	case c.Entity == "":
		return errors.New("entity is required")
	case c.connectionString() == (c.Namespace != ""):
		return errors.New("exactly one of namespace (with DefaultAzureCredential) and connection_string_env or connection_string_file is required")
	case c.ConnectionStringEnv != "" && c.ConnectionStringFile != "":
		return errors.New("at most one of connection_string_env and connection_string_file")
	case c.Namespace != "" && (strings.Contains(c.Namespace, "://") || strings.Contains(c.Namespace, "/")):
		return fmt.Errorf("namespace %q must be a host name such as acme.servicebus.windows.net", c.Namespace)
	case c.MaxMessageBytes < 0 || c.Timeout < 0:
		return errors.New("max_message_bytes and timeout can't be negative")
	}
	return nil
}

func init() {
	hooks.RegisterKind(Kind, hooks.Kind{
		Config:      func() hooks.KindConfig { return &Config{} },
		Build:       func(cfg hooks.KindConfig) (hooks.Handler, error) { return New(*cfg.(*Config)) },
		PublishOnly: true,
	})
}

// Message is the Service Bus message of m. The event ID is the MessageId,
// which the entity's duplicate detection drops a repeat of, and the hook is
// the subject and an application property, with the event ID, the job ID and
// the outcome, for subscription filters. A session-enabled entity gets the
// job ID as session ID, so a job's events are delivered in order.
func Message(m hooks.Message, sessions bool) *azservicebus.Message {
	props := map[string]any{"hook": m.Hook, "event_id": m.ID}
	if m.Outcome != "" {
		props["outcome"] = m.Outcome
	}
	if m.JobID != "" {
		props["job_id"] = m.JobID
	}
	msg := &azservicebus.Message{
		Body:                  m.Body,
		ContentType:           &m.ContentType,
		MessageID:             &m.ID,
		Subject:               &m.Hook,
		ApplicationProperties: props,
	}
	if sessions {
		s := m.JobID
		if s == "" {
			s = sessionID
		}
		msg.SessionID = &s
	}
	return msg
}

// sender is what the transport needs of a Service Bus sender; tests replace it.
type sender interface {
	send(ctx context.Context, m *azservicebus.Message) error
	close(ctx context.Context)
}

// Transport publishes hooks.Messages to an entity.
type Transport struct {
	s        sender
	sessions bool
	max      int
	timeout  time.Duration
}

// MaxSize implements hooks.Transport.
func (t *Transport) MaxSize() int { return t.max }

// Publish implements hooks.Transport: it returns once Service Bus has
// accepted the message.
func (t *Transport) Publish(ctx context.Context, m hooks.Message) error {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	if err := t.s.send(ctx, Message(m, t.sessions)); err != nil {
		return fmt.Errorf("servicebus: %w", err)
	}
	return nil
}

// Close closes the connection.
func (t *Transport) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t.s.close(ctx)
	return nil
}

// NewTransport returns a Transport sending through s as c says.
func NewTransport(s sender, c Config) *Transport {
	t := &Transport{s: s, sessions: c.Sessions, max: c.MaxMessageBytes, timeout: c.Timeout}
	if t.max == 0 {
		t.max = defaultMaxBytes
	}
	if t.timeout == 0 {
		t.timeout = 30 * time.Second
	}
	return t
}

// New returns the handler c describes: a Publisher over a Transport, its
// connection string read when it has one. It connects at the first message,
// so a namespace that is down when a run starts doesn't stop it.
func New(c Config) (hooks.Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	l := &lazySender{entity: c.Entity, namespace: c.Namespace, mu: make(chan struct{}, 1)}
	if c.connectionString() {
		cs, err := hooks.ReadSecret("servicebus connection string", c.ConnectionStringEnv, c.ConnectionStringFile)
		if err != nil {
			return nil, err
		}
		l.connectionString = cs
	}
	return hooks.NewPublisher(NewTransport(l, c), c.PublishConfig), nil
}

// lazySender is a Service Bus sender created at its first use.
type lazySender struct {
	entity, namespace, connectionString string

	mu     chan struct{} // a one-slot lock, so waiting for it can be cancelled
	client *azservicebus.Client
	sender *azservicebus.Sender
}

func (l *lazySender) lock(ctx context.Context) error {
	if l.mu == nil {
		return errors.New("servicebus: sender not initialised")
	}
	select {
	case l.mu <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *lazySender) unlock() { <-l.mu }

func (l *lazySender) get() (*azservicebus.Sender, error) {
	if l.sender != nil {
		return l.sender, nil
	}
	var (
		cl  *azservicebus.Client
		err error
	)
	if l.connectionString != "" {
		cl, err = azservicebus.NewClientFromConnectionString(l.connectionString, nil)
	} else {
		var cred *azidentity.DefaultAzureCredential
		if cred, err = azidentity.NewDefaultAzureCredential(nil); err == nil {
			cl, err = azservicebus.NewClient(l.namespace, cred, nil)
		}
	}
	if err != nil {
		return nil, err
	}
	s, err := cl.NewSender(l.entity, nil)
	if err != nil {
		_ = cl.Close(context.Background())
		return nil, err
	}
	l.client, l.sender = cl, s
	return s, nil
}

func (l *lazySender) send(ctx context.Context, m *azservicebus.Message) error {
	if err := l.lock(ctx); err != nil {
		return err
	}
	defer l.unlock()
	s, err := l.get()
	if err != nil {
		return err
	}
	return s.SendMessage(ctx, m, nil)
}

func (l *lazySender) close(ctx context.Context) {
	if l.lock(ctx) != nil {
		return
	}
	defer l.unlock()
	if l.sender != nil {
		_ = l.sender.Close(ctx)
		_ = l.client.Close(ctx)
		l.sender, l.client = nil, nil
	}
}
