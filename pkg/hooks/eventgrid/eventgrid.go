// Package eventgrid is the publish-only handler kind that publishes notify
// events to Azure Event Grid, as CloudEvents, which Event Grid takes
// natively: to a custom topic, or to a namespace topic.
//
//	handlers:
//	  bus:
//	    eventgrid: {endpoint: https://acme.westeurope-1.eventgrid.azure.net/api/events}
//
// Authentication is DefaultAzureCredential, or an access key from the
// environment or a file. Importing the package registers the kind.
package eventgrid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/messaging"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/messaging/eventgrid/azeventgrid"
	"github.com/Azure/azure-sdk-for-go/sdk/messaging/eventgrid/aznamespaces"
	"github.com/cerberauth/iamigrate/pkg/hooks"
)

// Kind is the key of the handler in hooks.yaml.
const Kind = "eventgrid"

// defaultMaxBytes keeps an event under Event Grid's limit of 1 MB.
const defaultMaxBytes = 800_000

// Config is the eventgrid handler's configuration. Event Grid takes
// CloudEvents, so that is the format of every message: `format` can only be
// cloudevents (or left out), and the mode is structured.
type Config struct {
	hooks.PublishConfig `yaml:",inline"`
	// Endpoint is the topic's endpoint (a custom topic's
	// https://<topic>.<region>-1.eventgrid.azure.net/api/events), or the
	// namespace's (https://<namespace>.<region>-1.eventgrid.azure.net) when
	// Topic is set.
	Endpoint string `yaml:"endpoint"`
	// Topic is the name of a namespace topic; leave it out for a custom topic.
	Topic string `yaml:"topic,omitempty"`
	// AccessKeyEnv or AccessKeyFile hold the topic's access key, instead of
	// DefaultAzureCredential: a credential, so never in hooks.yaml itself.
	AccessKeyEnv    string        `yaml:"access_key_env,omitempty"`
	AccessKeyFile   string        `yaml:"access_key_file,omitempty"`
	MaxMessageBytes int           `yaml:"max_message_bytes,omitempty"`
	Timeout         time.Duration `yaml:"timeout,omitempty"`
}

// Validate implements hooks.KindConfig.
func (c *Config) Validate() error {
	if err := c.PublishConfig.Validate(); err != nil {
		return err
	}
	if c.Format != "" && c.Format != hooks.FormatCloudEvents {
		return fmt.Errorf("format must be %q: Event Grid takes CloudEvents", hooks.FormatCloudEvents)
	}
	u, err := url.Parse(c.Endpoint)
	if c.Endpoint == "" || err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("endpoint is required, and must be the topic's https URL")
	}
	if c.AccessKeyEnv != "" && c.AccessKeyFile != "" {
		return errors.New("at most one of access_key_env and access_key_file")
	}
	if c.MaxMessageBytes < 0 || c.Timeout < 0 {
		return errors.New("max_message_bytes and timeout can't be negative")
	}
	return nil
}

func (c *Config) accessKey() bool { return c.AccessKeyEnv != "" || c.AccessKeyFile != "" }

func init() {
	hooks.RegisterKind(Kind, hooks.Kind{
		Config:      func() hooks.KindConfig { return &Config{} },
		Build:       func(cfg hooks.KindConfig) (hooks.Handler, error) { return New(*cfg.(*Config)) },
		PublishOnly: true,
	})
}

// sender is what the transport needs of an Event Grid client; tests replace
// it with one talking to a recorded server.
type sender interface {
	send(ctx context.Context, ev messaging.CloudEvent) error
}

// Transport publishes hooks.Messages, which are CloudEvents, to Event Grid.
type Transport struct {
	s       sender
	max     int
	timeout time.Duration
}

// MaxSize implements hooks.Transport.
func (t *Transport) MaxSize() int { return t.max }

// Publish implements hooks.Transport: it returns once Event Grid has
// accepted the event.
func (t *Transport) Publish(ctx context.Context, m hooks.Message) error {
	ev, err := cloudEvent(m.Body)
	if err != nil {
		return fmt.Errorf("eventgrid: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	if err := t.s.send(ctx, ev); err != nil {
		return fmt.Errorf("eventgrid: %w", err)
	}
	return nil
}

// cloudEvent builds the SDK's CloudEvent from a structured CloudEvents JSON
// body, as the publisher produces it: its own unmarshalling would turn the
// data into bytes the SDK then writes differently.
func cloudEvent(body []byte) (messaging.CloudEvent, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return messaging.CloudEvent{}, fmt.Errorf("the message is not a CloudEvent: %w", err)
	}
	str := func(k string) string {
		var v string
		_ = json.Unmarshal(raw[k], &v)
		return v
	}
	ev := messaging.CloudEvent{ID: str("id"), Source: str("source"), Type: str("type"), SpecVersion: str("specversion")}
	if ev.ID == "" || ev.Source == "" || ev.Type == "" {
		return ev, errors.New("the message is not a CloudEvent: id, source and type are required")
	}
	if ct := str("datacontenttype"); ct != "" {
		ev.DataContentType = &ct
	}
	if d, ok := raw["data"]; ok {
		ev.Data = d
	}
	for k, v := range raw {
		switch k {
		case "id", "source", "type", "specversion", "datacontenttype", "data":
			continue
		}
		if ev.Extensions == nil {
			ev.Extensions = map[string]any{}
		}
		var val any
		_ = json.Unmarshal(v, &val)
		ev.Extensions[k] = val
	}
	return ev, nil
}

// NewTransport returns the Transport sending through s as c says.
func NewTransport(s sender, c Config) *Transport {
	t := &Transport{s: s, max: c.MaxMessageBytes, timeout: c.Timeout}
	if t.max == 0 {
		t.max = defaultMaxBytes
	}
	if t.timeout == 0 {
		t.timeout = 30 * time.Second
	}
	return t
}

// New returns the handler c describes: a Publisher over a Transport, its
// access key read when it has one. It connects at the first message, so a
// run isn't stopped by a network that isn't there yet.
func New(c Config) (hooks.Handler, error) { return build(c, azcore.ClientOptions{}) }

// build is New with the options of the HTTP client, for tests to point it at
// a recorded server.
func build(c Config, opts azcore.ClientOptions) (hooks.Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	l := &lazySender{c: c, opts: opts}
	if c.accessKey() {
		key, err := hooks.ReadSecret("eventgrid access key", c.AccessKeyEnv, c.AccessKeyFile)
		if err != nil {
			return nil, err
		}
		l.key = key
	}
	pc := c.PublishConfig
	pc.Format, pc.Mode = hooks.FormatCloudEvents, hooks.ModeStructured
	return hooks.NewPublisher(NewTransport(l, c), pc), nil
}

// lazySender creates its client at the first use.
type lazySender struct {
	c    Config
	key  string
	opts azcore.ClientOptions

	mu        sync.Mutex
	custom    *azeventgrid.Client
	namespace *aznamespaces.SenderClient
}

func (l *lazySender) connect() error {
	if l.custom != nil || l.namespace != nil {
		return nil
	}
	var (
		cred   azcore.TokenCredential
		keyCrd *azcore.KeyCredential
	)
	if l.key != "" {
		keyCrd = azcore.NewKeyCredential(l.key)
	} else {
		c, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return err
		}
		cred = c
	}
	var err error
	switch {
	case l.c.Topic != "" && keyCrd != nil:
		l.namespace, err = aznamespaces.NewSenderClientWithSharedKeyCredential(l.c.Endpoint, l.c.Topic, keyCrd, &aznamespaces.SenderClientOptions{ClientOptions: l.opts})
	case l.c.Topic != "":
		l.namespace, err = aznamespaces.NewSenderClient(l.c.Endpoint, l.c.Topic, cred, &aznamespaces.SenderClientOptions{ClientOptions: l.opts})
	case keyCrd != nil:
		l.custom, err = azeventgrid.NewClientWithSharedKeyCredential(l.c.Endpoint, keyCrd, &azeventgrid.ClientOptions{ClientOptions: l.opts})
	default:
		l.custom, err = azeventgrid.NewClient(l.c.Endpoint, cred, &azeventgrid.ClientOptions{ClientOptions: l.opts})
	}
	return err
}

func (l *lazySender) send(ctx context.Context, ev messaging.CloudEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.connect(); err != nil {
		return err
	}
	if l.namespace != nil {
		_, err := l.namespace.SendEvent(ctx, &ev, nil)
		return err
	}
	_, err := l.custom.PublishCloudEvents(ctx, []messaging.CloudEvent{ev}, nil)
	return err
}
