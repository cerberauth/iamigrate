// Package sns is the publish-only handler kind that publishes notify events
// to Amazon SNS.
//
//	handlers:
//	  bus:
//	    sns: {topic_arn: "arn:aws:sns:eu-west-1:123:iamigrate"}
//
// Credentials are the AWS SDK's default chain. Importing the package
// registers the kind.
package sns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssns "github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sns/types"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/awsutil"
)

// Kind is the key of the handler in hooks.yaml.
const Kind = "sns"

// defaultMaxBytes keeps a message under SNS's classic limit of 256 KiB.
const defaultMaxBytes = 250_000

// fifoGroup is the message group of a standalone command's events.
const fifoGroup = "iamigrate"

// Config is the sns handler's configuration.
type Config struct {
	hooks.PublishConfig `yaml:",inline"`
	TopicARN            string `yaml:"topic_arn"`
	// Region is where the topic is, taken from its ARN when unset.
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
	if !strings.HasPrefix(c.TopicARN, "arn:") || strings.Count(c.TopicARN, ":") < 5 {
		return errors.New("topic_arn is required, and must be the topic's ARN")
	}
	if c.MaxMessageBytes < 0 || c.Timeout < 0 {
		return errors.New("max_message_bytes and timeout can't be negative")
	}
	return awsutil.CheckEndpoint(c.EndpointURL)
}

func (c *Config) fifo() bool { return strings.HasSuffix(c.TopicARN, ".fifo") }

func init() {
	hooks.RegisterKind(Kind, hooks.Kind{
		Config:      func() hooks.KindConfig { return &Config{} },
		Build:       func(cfg hooks.KindConfig) (hooks.Handler, error) { return New(*cfg.(*Config)) },
		PublishOnly: true,
	})
}

// Input is the SNS publish of m to the topic. The hook, the outcome (when
// the event has one), the event ID and the job ID go as message attributes,
// which subscriptions can filter on; a FIFO topic deduplicates on the event
// ID, in the message group of the job so a job's events stay in order.
func Input(topicARN string, fifo bool, m hooks.Message) *awssns.PublishInput {
	attr := func(v string) types.MessageAttributeValue {
		return types.MessageAttributeValue{DataType: aws.String("String"), StringValue: aws.String(v)}
	}
	in := &awssns.PublishInput{
		TopicArn:          aws.String(topicARN),
		Message:           aws.String(string(m.Body)),
		MessageAttributes: map[string]types.MessageAttributeValue{"hook": attr(m.Hook), "event_id": attr(m.ID)},
	}
	if m.Outcome != "" {
		in.MessageAttributes["outcome"] = attr(m.Outcome)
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

// publisher is what the transport needs of an SNS client; tests replace it.
type publisher interface {
	Publish(ctx context.Context, in *awssns.PublishInput, opts ...func(*awssns.Options)) (*awssns.PublishOutput, error)
}

// Transport publishes hooks.Messages to a topic.
type Transport struct {
	c       publisher
	arn     string
	fifo    bool
	max     int
	timeout time.Duration
}

// MaxSize implements hooks.Transport.
func (t *Transport) MaxSize() int { return t.max }

// Publish implements hooks.Transport: it returns once SNS has accepted the
// message.
func (t *Transport) Publish(ctx context.Context, m hooks.Message) error {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	if _, err := t.c.Publish(ctx, Input(t.arn, t.fifo, m)); err != nil {
		return fmt.Errorf("sns: %w", err)
	}
	return nil
}

// NewTransport returns the Transport publishing through c as cfg says.
func NewTransport(c publisher, cfg Config) *Transport {
	t := &Transport{c: c, arn: cfg.TopicARN, fifo: cfg.fifo(), max: cfg.MaxMessageBytes, timeout: cfg.Timeout}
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
		region = awsutil.RegionFromARN(c.TopicARN)
	}
	cfg, err := awsutil.Load(context.Background(), region)
	if err != nil {
		return nil, fmt.Errorf("sns: %w", err)
	}
	client := awssns.NewFromConfig(cfg, func(o *awssns.Options) {
		if c.EndpointURL != "" {
			o.BaseEndpoint = aws.String(c.EndpointURL)
		}
	})
	return hooks.NewPublisher(NewTransport(client, c), c.PublishConfig), nil
}
