// Package amqp is the publish-only handler kind that publishes notify events
// to RabbitMQ over AMQP 0-9-1.
//
//	handlers:
//	  bus:
//	    amqp: {url_env: AMQP_URL, exchange: iamigrate, routing_key: "{hook}"}
//
// A call succeeds only once the broker has confirmed the message. Importing
// the package registers the kind.
package amqp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/x/fsx"
	amqp091 "github.com/rabbitmq/amqp091-go"
)

// Kind is the key of the handler in hooks.yaml.
const Kind = "amqp"

const defaultMaxBytes = 900_000

// Config is the amqp handler's configuration. The URL holds the credentials
// (amqps://user:password@host/vhost), so it comes from the environment or a
// file, never from hooks.yaml.
type Config struct {
	hooks.PublishConfig `yaml:",inline"`
	URLEnv              string `yaml:"url_env,omitempty"`
	URLFile             string `yaml:"url_file,omitempty"`
	// Exchange is the exchange published to; "" is the default exchange,
	// which routes by queue name.
	Exchange string `yaml:"exchange,omitempty"`
	// RoutingKey is the routing key; {hook} is replaced by the hook point,
	// which is also the key when unset.
	RoutingKey string `yaml:"routing_key,omitempty"`
	// Mandatory, true when unset, makes the broker return a message no
	// queue takes, which is a failure here rather than a message lost.
	Mandatory *bool `yaml:"mandatory,omitempty"`
	// CAFile adds the CA certificates in the PEM file to the system roots,
	// for an amqps URL with a private CA.
	CAFile          string        `yaml:"ca_file,omitempty"`
	MaxMessageBytes int           `yaml:"max_message_bytes,omitempty"`
	Timeout         time.Duration `yaml:"timeout,omitempty"`
}

// Validate implements hooks.KindConfig.
func (c *Config) Validate() error {
	if err := c.PublishConfig.Validate(); err != nil {
		return err
	}
	if (c.URLEnv == "") == (c.URLFile == "") {
		return errors.New("exactly one of url_env and url_file is required")
	}
	if rest := strings.ReplaceAll(c.RoutingKey, "{hook}", ""); strings.ContainsAny(rest, "{}") {
		return fmt.Errorf("routing_key %q: the only placeholder is {hook}", c.RoutingKey)
	}
	if c.Exchange == "" && c.RoutingKey == "" {
		return errors.New("the default exchange routes by queue name: set routing_key to the queue, or an exchange")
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

// RoutingKeyFor is the routing key of a hook's messages.
func RoutingKeyFor(template, hook string) string {
	if template == "" {
		return hook
	}
	return strings.ReplaceAll(template, "{hook}", hook)
}

// Publishing is the AMQP message of m. The event ID is the message_id, the
// hook the type, and the metadata goes in the headers; CloudEvents in binary
// mode use `cloudEvents:`-prefixed headers, as the AMQP protocol binding
// names its application properties.
func Publishing(m hooks.Message) amqp091.Publishing {
	h := amqp091.Table{}
	p := amqp091.Publishing{
		ContentType:  m.ContentType,
		DeliveryMode: amqp091.Persistent,
		MessageId:    m.ID,
		Type:         m.Hook,
		AppId:        "iamigrate",
		Body:         m.Body,
		Headers:      h,
	}
	if m.Binary {
		for _, k := range slices.Sorted(maps.Keys(m.Attributes)) {
			h["cloudEvents:"+k] = m.Attributes[k]
		}
		return p
	}
	for _, k := range slices.Sorted(maps.Keys(m.Attributes)) {
		h[k] = m.Attributes[k]
	}
	return p
}

// channel is what the transport needs of an AMQP channel; tests replace it.
type channel interface {
	// publish sends the message and returns once the broker confirmed it,
	// with an error if it was refused or returned as unroutable.
	publish(ctx context.Context, exchange, key string, mandatory bool, p amqp091.Publishing) error
	close()
}

// Transport publishes hooks.Messages through a channel.
type Transport struct {
	exchange, key string
	mandatory     bool
	max           int
	timeout       time.Duration
	open          func() (channel, error)

	mu sync.Mutex
	ch channel
}

// MaxSize implements hooks.Transport.
func (t *Transport) MaxSize() int { return t.max }

// Publish implements hooks.Transport: it returns once the broker confirmed
// the message.
func (t *Transport) Publish(ctx context.Context, m hooks.Message) error {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ch == nil {
		ch, err := t.open()
		if err != nil {
			return fmt.Errorf("amqp: %w", err)
		}
		t.ch = ch
	}
	if err := t.ch.publish(ctx, t.exchange, RoutingKeyFor(t.key, m.Hook), t.mandatory, Publishing(m)); err != nil {
		// a refused or returned message leaves the channel usable; any other
		// failure may have closed it, so the next call opens a new one
		var re *refusedError
		if !errors.As(err, &re) {
			t.ch.close()
			t.ch = nil
		}
		return fmt.Errorf("amqp: %w", err)
	}
	return nil
}

// Close closes the connection.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ch != nil {
		t.ch.close()
		t.ch = nil
	}
	return nil
}

// refusedError is the broker answering, which says nothing about the
// channel being broken: a nack, or an unroutable message returned.
type refusedError struct{ msg string }

func (e *refusedError) Error() string { return e.msg }

// NewTransport returns a Transport opening channels with open.
func NewTransport(open func() (channel, error), c Config) *Transport {
	t := &Transport{exchange: c.Exchange, key: c.RoutingKey, mandatory: c.Mandatory == nil || *c.Mandatory, max: c.MaxMessageBytes, timeout: c.Timeout, open: open}
	if t.max == 0 {
		t.max = defaultMaxBytes
	}
	if t.timeout == 0 {
		t.timeout = 30 * time.Second
	}
	return t
}

// New returns the handler c describes: a Publisher over a Transport, its URL
// read. It connects at the first message, so a broker that is down when a run
// starts doesn't stop it.
func New(c Config) (hooks.Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	raw, err := hooks.ReadSecret("amqp url", c.URLEnv, c.URLFile)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "amqp" && u.Scheme != "amqps") || u.Host == "" {
		return nil, errors.New("amqp: the url must be an amqp:// or amqps:// URL")
	}
	var tlsCfg *tls.Config
	if c.CAFile != "" {
		pem, err := fsx.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("amqp: ca_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("amqp: ca_file %s holds no certificate", c.CAFile)
		}
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	}
	t := NewTransport(func() (channel, error) { return dial(raw, tlsCfg, c.Timeout) }, c)
	return hooks.NewPublisher(t, c.PublishConfig), nil
}

// conn is a connection and the channel in confirm mode publishing on it.
type conn struct {
	c       *amqp091.Connection
	ch      *amqp091.Channel
	returns chan amqp091.Return
}

func dial(raw string, tlsCfg *tls.Config, timeout time.Duration) (channel, error) {
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	c, err := amqp091.DialConfig(raw, amqp091.Config{TLSClientConfig: tlsCfg, Dial: amqp091.DefaultDial(timeout), Properties: amqp091.Table{"connection_name": "iamigrate"}})
	if err != nil {
		return nil, redact(err, raw)
	}
	ch, err := c.Channel()
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if err := ch.Confirm(false); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("publisher confirms: %w", err)
	}
	return &conn{c: c, ch: ch, returns: ch.NotifyReturn(make(chan amqp091.Return, 8))}, nil
}

// redact keeps the credentials of the URL out of an error.
func redact(err error, raw string) error {
	if u, perr := url.Parse(raw); perr == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			return errors.New(strings.ReplaceAll(err.Error(), pw, "xxxxx"))
		}
	}
	return err
}

func (c *conn) publish(ctx context.Context, exchange, key string, mandatory bool, p amqp091.Publishing) error {
	dc, err := c.ch.PublishWithDeferredConfirmWithContext(ctx, exchange, key, mandatory, false, p)
	if err != nil {
		return err
	}
	acked, err := dc.WaitContext(ctx)
	if err != nil {
		return err
	}
	if !acked {
		return &refusedError{"the broker refused the message (nack)"}
	}
	// the broker returns an unroutable message before it confirms it
	select {
	case r := <-c.returns:
		return &refusedError{fmt.Sprintf("no queue takes the message: exchange %q, routing key %q (%d %s)", r.Exchange, r.RoutingKey, r.ReplyCode, r.ReplyText)}
	default:
	}
	return nil
}

func (c *conn) close() { _ = c.c.Close() }
