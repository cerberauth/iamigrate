// Package sqs is the publish-only handler kind that publishes notify events
// to Amazon SQS.
//
//	handlers:
//	  bus:
//	    sqs: {queue_url: https://sqs.eu-west-1.amazonaws.com/123/iamigrate}
//
// Credentials are the AWS SDK's default chain. Importing the package
// registers the kind.
package sqs

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssqs "github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/awsutil"
)

// Kind is the key of the handler in hooks.yaml.
const Kind = "sqs"

// defaultMaxBytes keeps a message, its attributes included, under SQS's
// classic limit of 256 KiB; the limit can be raised with max_message_bytes for
// a queue configured for more.
const defaultMaxBytes = 250_000

// fifoGroup is the message group of a standalone command's events, which has
// no job to group by.
const fifoGroup = "iamigrate"

// Config is the sqs handler's configuration.
type Config struct {
	hooks.PublishConfig `yaml:",inline"`
	QueueURL            string `yaml:"queue_url"`
	// Region is where the queue is, taken from the queue URL when it is
	// an amazonaws.com one, and from the SDK's default chain otherwise.
	Region string `yaml:"region,omitempty"`
	// EndpointURL points the client at an emulator.
	EndpointURL     string        `yaml:"endpoint_url,omitempty"`
	MaxMessageBytes int           `yaml:"max_message_bytes,omitempty"`
	Timeout         time.Duration `yaml:"timeout,omitempty"`
}

// Validate implements hooks.KindConfig.
func (c *Config) Validate() error {
	if err := c.PublishConfig.Validate(); err != nil {
		return err
	}
	u, err := url.Parse(c.QueueURL)
	if c.QueueURL == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("queue_url is required, and must be the queue's http(s) URL")
	}
	if c.MaxMessageBytes < 0 || c.Timeout < 0 {
		return errors.New("max_message_bytes and timeout can't be negative")
	}
	return awsutil.CheckEndpoint(c.EndpointURL)
}

func (c *Config) fifo() bool { return strings.HasSuffix(strings.TrimSuffix(c.QueueURL, "/"), ".fifo") }

func init() {
	hooks.RegisterKind(Kind, hooks.Kind{
		Config:      func() hooks.KindConfig { return &Config{} },
		Build:       func(cfg hooks.KindConfig) (hooks.Handler, error) { return New(*cfg.(*Config)) },
		PublishOnly: true,
	})
}

// Input is the SQS message of m for the queue. The hook and the event ID go
// as message attributes, and a FIFO queue deduplicates on the event ID, in
// the message group of the job so a job's events stay in order.
func Input(queueURL string, fifo bool, m hooks.Message) *awssqs.SendMessageInput {
	attr := func(v string) types.MessageAttributeValue {
		return types.MessageAttributeValue{DataType: aws.String("String"), StringValue: aws.String(v)}
	}
	in := &awssqs.SendMessageInput{
		QueueUrl:          aws.String(queueURL),
		MessageBody:       aws.String(string(m.Body)),
		MessageAttributes: map[string]types.MessageAttributeValue{"hook": attr(m.Hook), "event_id": attr(m.ID)},
	}
	if m.JobID != "" {
		in.MessageAttributes["job_id"] = attr(m.JobID)
	}
	if fifo {
		in.MessageDeduplicationId = aws.String(m.ID)
		group := m.JobID
		if group == "" {
			group = fifoGroup
		}
		in.MessageGroupId = aws.String(group)
	}
	return in
}

// sender is what the transport needs of an SQS client; tests replace it.
type sender interface {
	SendMessage(ctx context.Context, in *awssqs.SendMessageInput, opts ...func(*awssqs.Options)) (*awssqs.SendMessageOutput, error)
}

// Transport publishes hooks.Messages to a queue.
type Transport struct {
	c       sender
	url     string
	fifo    bool
	max     int
	timeout time.Duration
}

// MaxSize implements hooks.Transport.
func (t *Transport) MaxSize() int { return t.max }

// Publish implements hooks.Transport: it returns once SQS has accepted the
// message.
func (t *Transport) Publish(ctx context.Context, m hooks.Message) error {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	if _, err := t.c.SendMessage(ctx, Input(t.url, t.fifo, m)); err != nil {
		return fmt.Errorf("sqs: %w", err)
	}
	return nil
}

// NewTransport returns the Transport sending through c as cfg says.
func NewTransport(c sender, cfg Config) *Transport {
	t := &Transport{c: c, url: cfg.QueueURL, fifo: cfg.fifo(), max: cfg.MaxMessageBytes, timeout: cfg.Timeout}
	if t.max == 0 {
		t.max = defaultMaxBytes
	}
	if t.timeout == 0 {
		t.timeout = 30 * time.Second
	}
	return t
}

// New returns the handler c describes: a Publisher over a Transport. The
// credentials are resolved at the first message.
func New(c Config) (hooks.Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	region := c.Region
	if region == "" {
		region = awsutil.RegionFromURL(c.QueueURL)
	}
	cfg, err := awsutil.Load(context.Background(), region)
	if err != nil {
		return nil, fmt.Errorf("sqs: %w", err)
	}
	client := awssqs.NewFromConfig(cfg, func(o *awssqs.Options) {
		if c.EndpointURL != "" {
			o.BaseEndpoint = aws.String(c.EndpointURL)
		}
	})
	return hooks.NewPublisher(NewTransport(client, c), c.PublishConfig), nil
}
