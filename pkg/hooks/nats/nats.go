// Package nats is the publish-only handler kind that publishes notify events
// to NATS, as plain core messages or through JetStream.
//
//	handlers:
//	  bus:
//	    nats: {url: nats://nats:4222, subject: "iamigrate.{hook}"}
//
// Importing the package registers the kind.
package nats

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// Kind is the key of the handler in hooks.yaml.
const Kind = "nats"

// Header names of a message.
const (
	HeaderHook    = "X-Iamigrate-Hook"
	HeaderEventID = "X-Iamigrate-Event-Id"
	HeaderJobID   = "X-Iamigrate-Job-Id"
	// HeaderMsgID is what a JetStream stream deduplicates on.
	HeaderMsgID = "Nats-Msg-Id"
)

const defaultMaxBytes = 900_000

// headerMargin is kept free of the server's max_payload for the headers.
const headerMargin = 16 << 10

// Config is the nats handler's configuration.
type Config struct {
	hooks.PublishConfig `yaml:",inline"`
	URL                 string `yaml:"url"`
	// Subject is where messages go; {hook} is replaced by the hook point,
	// import.user.result say, to give each hook a subject of its own.
	Subject string `yaml:"subject"`
	// JetStream publishes through JetStream and waits for the stream's
	// acknowledgement: a stream must exist for the subject. Without it
	// messages are core NATS, at most once, with nobody listening losing them.
	JetStream bool `yaml:"jetstream,omitempty"`
	// At most one of the credentials: a credentials (JWT and NKey) file, an
	// NKey seed file, or a token from the environment or a file.
	CredsFile    string `yaml:"creds_file,omitempty"`
	NKeySeedFile string `yaml:"nkey_seed_file,omitempty"`
	TokenEnv     string `yaml:"token_env,omitempty"`
	TokenFile    string `yaml:"token_file,omitempty"`
	// CAFile adds the CA certificates in the PEM file to the system roots,
	// for a server with a private CA (tls:// URLs).
	CAFile string `yaml:"ca_file,omitempty"`
	// MaxMessageBytes is the largest body published; a batch over it is
	// split. 900000 when unset, or the server's max_payload if lower.
	MaxMessageBytes int           `yaml:"max_message_bytes,omitempty"`
	Timeout         time.Duration `yaml:"timeout,omitempty"`
}

// Validate implements hooks.KindConfig.
func (c *Config) Validate() error {
	if err := c.PublishConfig.Validate(); err != nil {
		return err
	}
	if c.URL == "" {
		return errors.New("url is required")
	}
	for _, u := range strings.Split(c.URL, ",") {
		pu, err := url.Parse(strings.TrimSpace(u))
		if err != nil || pu.Host == "" || !slices.Contains([]string{"nats", "tls", "ws", "wss"}, pu.Scheme) {
			return fmt.Errorf("url %q must be a nats:// or tls:// URL", u)
		}
	}
	if err := checkSubject(c.Subject); err != nil {
		return err
	}
	auth := 0
	for _, set := range []bool{c.CredsFile != "", c.NKeySeedFile != "", c.TokenEnv != "" || c.TokenFile != ""} {
		if set {
			auth++
		}
	}
	switch {
	case auth > 1:
		return errors.New("at most one of creds_file, nkey_seed_file and a token")
	case c.TokenEnv != "" && c.TokenFile != "":
		return errors.New("at most one of token_env and token_file")
	case c.MaxMessageBytes < 0 || c.Timeout < 0:
		return errors.New("max_message_bytes and timeout can't be negative")
	}
	return nil
}

// checkSubject reports a subject NATS can't publish to, whatever {hook} is
// replaced with.
func checkSubject(s string) error {
	if s == "" {
		return errors.New("subject is required")
	}
	if strings.ContainsAny(s, " \t\r\n*>") {
		return fmt.Errorf("subject %q can't hold spaces or the wildcards * and >", s)
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return fmt.Errorf("subject %q has an empty token", s)
	}
	if rest := strings.ReplaceAll(s, "{hook}", ""); strings.ContainsAny(rest, "{}") {
		return fmt.Errorf("subject %q: the only placeholder is {hook}", s)
	}
	return nil
}

// SubjectFor is the subject a hook's messages go to.
func SubjectFor(template, hook string) string {
	return strings.ReplaceAll(template, "{hook}", hook)
}

func init() {
	hooks.RegisterKind(Kind, hooks.Kind{
		Config:      func() hooks.KindConfig { return &Config{} },
		Build:       func(cfg hooks.KindConfig) (hooks.Handler, error) { return New(*cfg.(*Config)) },
		PublishOnly: true,
		Binary:      true,
	})
}

// Msg is the NATS message of m, for subject. The event ID is the message ID
// a JetStream stream deduplicates on. CloudEvents in binary mode follow the
// NATS protocol binding: ce-prefixed headers, with the content type as
// Content-Type.
func Msg(subject string, m hooks.Message) *nats.Msg {
	msg := nats.NewMsg(subject)
	msg.Data = m.Body
	msg.Header.Set(HeaderMsgID, m.ID)
	msg.Header.Set("Content-Type", m.ContentType)
	if m.Binary {
		for _, k := range slices.Sorted(maps.Keys(m.Attributes)) {
			msg.Header.Set("ce-"+k, m.Attributes[k])
		}
		return msg
	}
	msg.Header.Set(HeaderHook, m.Hook)
	msg.Header.Set(HeaderEventID, m.ID)
	if m.JobID != "" {
		msg.Header.Set(HeaderJobID, m.JobID)
	}
	return msg
}

// Transport publishes hooks.Messages to NATS.
type Transport struct {
	template string
	send     func(ctx context.Context, m *nats.Msg) error
	// limit returns the server's largest payload, 0 if not known yet.
	limit   func() int
	max     int
	timeout time.Duration
	closer  func()
}

// MaxSize implements hooks.Transport: the configured size, or the server's
// max_payload less room for headers when that is smaller.
func (t *Transport) MaxSize() int {
	if t.limit != nil {
		if l := t.limit(); l > 0 && l-headerMargin < t.max {
			return max(l-headerMargin, 1)
		}
	}
	return t.max
}

// Publish implements hooks.Transport.
func (t *Transport) Publish(ctx context.Context, m hooks.Message) error {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	if err := t.send(ctx, Msg(SubjectFor(t.template, m.Hook), m)); err != nil {
		return fmt.Errorf("nats: %w", err)
	}
	return nil
}

// Close drops the connection.
func (t *Transport) Close() error {
	if t.closer != nil {
		t.closer()
	}
	return nil
}

// NewTransport returns a Transport sending through send, which reports the
// broker having accepted the message.
func NewTransport(send func(ctx context.Context, m *nats.Msg) error, c Config) *Transport {
	t := &Transport{template: c.Subject, send: send, max: c.MaxMessageBytes, timeout: c.Timeout}
	if t.max == 0 {
		t.max = defaultMaxBytes
	}
	if t.timeout == 0 {
		t.timeout = 30 * time.Second
	}
	return t
}

// New returns the handler c describes: a Publisher over a Transport, its
// credentials read. It connects at the first message, so a server that is
// down when a run starts doesn't stop it.
func New(c Config) (hooks.Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	opts, err := options(c)
	if err != nil {
		return nil, err
	}
	var (
		mu sync.Mutex
		nc *nats.Conn
		js jetstream.JetStream
	)
	connect := func() (*nats.Conn, jetstream.JetStream, error) {
		mu.Lock()
		defer mu.Unlock()
		if nc != nil && !nc.IsClosed() {
			return nc, js, nil
		}
		conn, err := nats.Connect(c.URL, opts...)
		if err != nil {
			return nil, nil, err
		}
		var j jetstream.JetStream
		if c.JetStream {
			if j, err = jetstream.New(conn); err != nil {
				conn.Close()
				return nil, nil, err
			}
		}
		nc, js = conn, j
		return nc, js, nil
	}
	t := NewTransport(func(ctx context.Context, m *nats.Msg) error {
		conn, j, err := connect()
		if err != nil {
			return err
		}
		if j != nil {
			if _, err := j.PublishMsg(ctx, m); err != nil {
				if errors.Is(err, jetstream.ErrNoStreamResponse) {
					return fmt.Errorf("no stream takes the subject %s: create one (a JetStream stream must exist): %w", m.Subject, err)
				}
				return err
			}
			return nil
		}
		if err := conn.PublishMsg(m); err != nil {
			return err
		}
		return conn.FlushWithContext(ctx)
	}, c)
	t.limit = func() int {
		mu.Lock()
		defer mu.Unlock()
		if nc == nil {
			return 0
		}
		return int(nc.MaxPayload())
	}
	t.closer = func() {
		mu.Lock()
		defer mu.Unlock()
		if nc != nil {
			nc.Close()
			nc = nil
		}
	}
	return hooks.NewPublisher(t, c.PublishConfig), nil
}

// options are the connection options of c, its credentials read.
func options(c Config) ([]nats.Option, error) {
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	opts := []nats.Option{nats.Name("iamigrate"), nats.Timeout(timeout), nats.MaxReconnects(-1)}
	switch {
	case c.CredsFile != "":
		opts = append(opts, nats.UserCredentials(c.CredsFile))
	case c.NKeySeedFile != "":
		o, err := nats.NkeyOptionFromSeed(c.NKeySeedFile)
		if err != nil {
			return nil, fmt.Errorf("nats: nkey_seed_file: %w", err)
		}
		opts = append(opts, o)
	case c.TokenEnv != "" || c.TokenFile != "":
		tok, err := hooks.ReadSecret("nats token", c.TokenEnv, c.TokenFile)
		if err != nil {
			return nil, err
		}
		opts = append(opts, nats.Token(tok))
	}
	if c.CAFile != "" {
		opts = append(opts, nats.RootCAs(c.CAFile))
	}
	return opts, nil
}
