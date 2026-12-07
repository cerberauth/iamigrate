// Package kafka is the publish-only handler kind that publishes notify
// events to Apache Kafka.
//
//	handlers:
//	  bus:
//	    kafka: {brokers: [kafka:9092], topic: iamigrate.events}
//
// The producer is idempotent and waits for every in-sync replica, and the
// message key is the job ID, so a job's events stay in order on one
// partition. Importing the package registers the kind.
package kafka

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/x/fsx"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"
)

const maxProducerBatchBytes = int(^uint32(0)>>1) - 1<<16

// Kind is the key of the handler in hooks.yaml.
const Kind = "kafka"

// SASL mechanisms.
const (
	MechPlain       = "plain"
	MechScram256    = "scram-sha-256"
	MechScram512    = "scram-sha-512"
	defaultMaxBytes = 900_000
)

// SASLConfig authenticates to the brokers. The password comes from the
// environment or a file, never from hooks.yaml.
type SASLConfig struct {
	// Mechanism is plain, scram-sha-256 or scram-sha-512.
	Mechanism    string `yaml:"mechanism"`
	Username     string `yaml:"username"`
	PasswordEnv  string `yaml:"password_env,omitempty"`
	PasswordFile string `yaml:"password_file,omitempty"`
}

// TLSConfig turns TLS on for the connections to the brokers.
type TLSConfig struct {
	// CAFile adds the CA certificates in the PEM file to the system roots.
	CAFile string `yaml:"ca_file,omitempty"`
}

// Config is the kafka handler's configuration.
type Config struct {
	hooks.PublishConfig `yaml:",inline"`
	Brokers             []string `yaml:"brokers"`
	Topic               string   `yaml:"topic"`
	// TLS, when present, encrypts the connections; `tls: {}` uses the
	// system roots. SASL without TLS sends the password in the clear, which
	// is refused unless allow_plaintext_auth is set (for a local broker).
	TLS  *TLSConfig  `yaml:"tls,omitempty"`
	SASL *SASLConfig `yaml:"sasl,omitempty"`
	// AllowPlaintextAuth lets SASL credentials go over a connection without TLS.
	AllowPlaintextAuth bool   `yaml:"allow_plaintext_auth,omitempty"`
	ClientID           string `yaml:"client_id,omitempty"`
	// MaxMessageBytes is the largest body published: a batch over it is split.
	// 900000 when unset, under the default message.max.bytes of 1 MiB.
	MaxMessageBytes int           `yaml:"max_message_bytes,omitempty"`
	Timeout         time.Duration `yaml:"timeout,omitempty"`
}

// Validate implements hooks.KindConfig.
func (c *Config) Validate() error {
	if err := c.PublishConfig.Validate(); err != nil {
		return err
	}
	if len(c.Brokers) == 0 {
		return errors.New("brokers is required")
	}
	for _, b := range c.Brokers {
		if b == "" || strings.Contains(b, "://") {
			return fmt.Errorf("brokers: %q must be host:port", b)
		}
	}
	if c.Topic == "" {
		return errors.New("topic is required")
	}
	if c.MaxMessageBytes < 0 || c.MaxMessageBytes > maxProducerBatchBytes || c.Timeout < 0 {
		return fmt.Errorf("max_message_bytes must be between 0 and %d and timeout can't be negative", maxProducerBatchBytes)
	}
	if s := c.SASL; s != nil {
		switch s.Mechanism {
		case MechPlain, MechScram256, MechScram512:
		default:
			return fmt.Errorf("sasl.mechanism must be %q, %q or %q, got %q", MechPlain, MechScram256, MechScram512, s.Mechanism)
		}
		if s.Username == "" {
			return errors.New("sasl.username is required")
		}
		if (s.PasswordEnv == "") == (s.PasswordFile == "") {
			return errors.New("sasl: exactly one of password_env and password_file is required")
		}
		if c.TLS == nil && !c.AllowPlaintextAuth {
			return errors.New("sasl without tls would send the password in the clear: add tls, or allow_plaintext_auth for a local broker")
		}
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

// producer is what the transport needs of a Kafka client; tests replace it.
type producer interface {
	ProduceSync(ctx context.Context, rs ...*kgo.Record) kgo.ProduceResults
	Close()
}

// Transport publishes hooks.Messages to a Kafka topic.
type Transport struct {
	p       producer
	topic   string
	max     int
	timeout time.Duration
}

// MaxSize implements hooks.Transport.
func (t *Transport) MaxSize() int { return t.max }

// Publish implements hooks.Transport: it returns once every in-sync replica
// has the record.
func (t *Transport) Publish(ctx context.Context, m hooks.Message) error {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	if err := t.p.ProduceSync(ctx, Record(t.topic, m)).FirstErr(); err != nil {
		return fmt.Errorf("kafka: %w", err)
	}
	return nil
}

// Close stops the producer.
func (t *Transport) Close() error {
	t.p.Close()
	return nil
}

// Record is the Kafka record of m: keyed by the job ID so a job's events
// share a partition and keep their order (no key for a standalone command),
// with the metadata as headers. CloudEvents in binary mode follow the Kafka
// protocol binding: ce_-prefixed headers and content-type.
func Record(topic string, m hooks.Message) *kgo.Record {
	r := &kgo.Record{Topic: topic, Value: m.Body}
	if m.JobID != "" {
		r.Key = []byte(m.JobID)
	}
	add := func(k, v string) { r.Headers = append(r.Headers, kgo.RecordHeader{Key: k, Value: []byte(v)}) }
	add("content-type", m.ContentType)
	if m.Binary {
		for _, k := range sortedKeys(m.Attributes) {
			add("ce_"+k, m.Attributes[k])
		}
		return r
	}
	for _, k := range sortedKeys(m.Attributes) {
		add(k, m.Attributes[k])
	}
	return r
}

func sortedKeys(m map[string]string) []string {
	return slices.Sorted(maps.Keys(m))
}

// New returns the handler c describes: a Publisher over a Transport, its
// credentials read. It connects lazily, at the first message.
func New(c Config) (hooks.Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	opts := []kgo.Opt{
		kgo.SeedBrokers(c.Brokers...),
		kgo.DefaultProduceTopic(c.Topic),
		kgo.RecordPartitioner(kgo.StickyKeyPartitioner(nil)),
		// the producer is idempotent and waits for all in-sync replicas: kgo's
		// defaults, which DisableIdempotentWrite would turn off
		kgo.RequiredAcks(kgo.AllISRAcks()),
		// Config.Validate caps the value so the conversion and headroom fit int32.
		// #nosec G115 -- Config.Validate bounds MaxMessageBytes.
		kgo.ProducerBatchMaxBytes(int32(maxBytes(c) + 1<<16)),
	}
	if c.ClientID != "" {
		opts = append(opts, kgo.ClientID(c.ClientID))
	}
	if c.TLS != nil {
		cfg, err := tlsConfig(*c.TLS)
		if err != nil {
			return nil, err
		}
		opts = append(opts, kgo.DialTLSConfig(cfg))
	}
	if c.SASL != nil {
		mech, err := mechanism(*c.SASL)
		if err != nil {
			return nil, err
		}
		opts = append(opts, kgo.SASL(mech))
	}
	cl, err := kgo.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("kafka: %w", err)
	}
	return hooks.NewPublisher(NewTransport(cl, c), c.PublishConfig), nil
}

// NewTransport returns the Transport publishing through p as c says.
func NewTransport(p producer, c Config) *Transport {
	t := &Transport{p: p, topic: c.Topic, max: maxBytes(c), timeout: c.Timeout}
	if t.timeout == 0 {
		t.timeout = 30 * time.Second
	}
	return t
}

func maxBytes(c Config) int {
	if c.MaxMessageBytes > 0 {
		return c.MaxMessageBytes
	}
	return defaultMaxBytes
}

func tlsConfig(c TLSConfig) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		pem, err := fsx.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("kafka: tls.ca_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("kafka: tls.ca_file %s holds no certificate", c.CAFile)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

func mechanism(s SASLConfig) (sasl.Mechanism, error) {
	pw, err := hooks.ReadSecret("kafka sasl password", s.PasswordEnv, s.PasswordFile)
	if err != nil {
		return nil, err
	}
	switch s.Mechanism {
	case MechPlain:
		return plain.Auth{User: s.Username, Pass: pw}.AsMechanism(), nil
	case MechScram256:
		return scram.Auth{User: s.Username, Pass: pw}.AsSha256Mechanism(), nil
	default:
		return scram.Auth{User: s.Username, Pass: pw}.AsSha512Mechanism(), nil
	}
}
