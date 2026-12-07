// Package eventbridge is the publish-only handler kind that publishes notify
// events to Amazon EventBridge.
//
//	handlers:
//	  bus:
//	    eventbridge: {event_bus: iamigrate}
//
// Each event has `source` iamigrate, `detail-type` the hook and `detail` the
// envelope (or CloudEvent), so rules can match on all three. Credentials are
// the AWS SDK's default chain. Importing the package registers the kind.
package eventbridge

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awseb "github.com/aws/aws-sdk-go-v2/service/eventbridge"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge/types"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/awsutil"
	"github.com/cerberauth/iamigrate/pkg/httpx"
)

// Kind is the key of the handler in hooks.yaml.
const Kind = "eventbridge"

// Source is the `source` of every event published.
const Source = "iamigrate"

// defaultMaxBytes keeps an entry under EventBridge's limit of 256 KB.
const defaultMaxBytes = 240_000

// Config is the eventbridge handler's configuration.
type Config struct {
	hooks.PublishConfig `yaml:",inline"`
	// EventBus is the name or ARN of the bus; the account's default bus
	// when unset.
	EventBus string `yaml:"event_bus,omitempty"`
	// Region is where the bus is, taken from an ARN when EventBus is one.
	Region string `yaml:"region,omitempty"`
	// EndpointURL points the client at an emulator.
	EndpointURL     string        `yaml:"endpoint_url,omitempty"`
	MaxMessageBytes int           `yaml:"max_message_bytes,omitempty"`
	Timeout         time.Duration `yaml:"timeout,omitempty"`
	// Retries is how many times an entry PutEvents reported failed
	// (throttling, an internal error) is sent again; 3 when unset.
	Retries *int `yaml:"retries,omitempty"`
}

// Validate implements hooks.KindConfig.
func (c *Config) Validate() error {
	if err := c.PublishConfig.Validate(); err != nil {
		return err
	}
	if c.MaxMessageBytes < 0 || c.Timeout < 0 || (c.Retries != nil && *c.Retries < 0) {
		return errors.New("max_message_bytes, timeout and retries can't be negative")
	}
	return awsutil.CheckEndpoint(c.EndpointURL)
}

func init() {
	hooks.RegisterKind(Kind, hooks.Kind{
		Config:      func() hooks.KindConfig { return &Config{} },
		Build:       func(cfg hooks.KindConfig) (hooks.Handler, error) { return New(*cfg.(*Config)) },
		PublishOnly: true,
	})
}

// Entry is the EventBridge event of m: `source` iamigrate, `detail-type` the
// hook, `detail` the message body, which is the envelope or the CloudEvent.
func Entry(bus string, m hooks.Message) types.PutEventsRequestEntry {
	e := types.PutEventsRequestEntry{
		Source:     aws.String(Source),
		DetailType: aws.String(m.Hook),
		Detail:     aws.String(string(m.Body)),
	}
	if bus != "" {
		e.EventBusName = aws.String(bus)
	}
	return e
}

// putter is what the transport needs of an EventBridge client; tests replace it.
type putter interface {
	PutEvents(ctx context.Context, in *awseb.PutEventsInput, opts ...func(*awseb.Options)) (*awseb.PutEventsOutput, error)
}

// Transport publishes hooks.Messages to an event bus.
type Transport struct {
	c       putter
	bus     string
	max     int
	timeout time.Duration
	retries int
	// backoff spaces the retries of a failed entry.
	backoff httpx.Backoff
}

// MaxSize implements hooks.Transport.
func (t *Transport) MaxSize() int { return t.max }

// entryError is one entry PutEvents reported failed.
type entryError struct{ code, message string }

func (e *entryError) Error() string { return fmt.Sprintf("%s: %s", e.code, e.message) }

// retryable: EventBridge asks to retry a throttled or internally failed entry.
func (e *entryError) retryable() bool {
	return e.code == "ThrottlingException" || e.code == "InternalFailure" || e.code == "InternalException" || strings.Contains(e.code, "Throttl")
}

// Publish implements hooks.Transport. PutEvents answers per entry: a failed
// one (throttled, an internal failure) is sent again, up to the retries, and
// any other is an error.
func (t *Transport) Publish(ctx context.Context, m hooks.Message) error {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	entry := Entry(t.bus, m)
	b := t.backoff
	b.Retries = t.retries
	err := httpx.Retry(ctx, b, func(err error) bool {
		var ee *entryError
		return errors.As(err, &ee) && ee.retryable()
	}, func() error {
		out, err := t.c.PutEvents(ctx, &awseb.PutEventsInput{Entries: []types.PutEventsRequestEntry{entry}})
		if err != nil {
			return err
		}
		if out.FailedEntryCount > 0 {
			for _, r := range out.Entries {
				if r.ErrorCode != nil {
					return &entryError{code: aws.ToString(r.ErrorCode), message: aws.ToString(r.ErrorMessage)}
				}
			}
			return &entryError{code: "Unknown", message: "PutEvents reported a failed entry"}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("eventbridge: %w", err)
	}
	return nil
}

// NewTransport returns the Transport putting events through c as cfg says.
func NewTransport(c putter, cfg Config) *Transport {
	t := &Transport{c: c, bus: cfg.EventBus, max: cfg.MaxMessageBytes, timeout: cfg.Timeout, retries: 3,
		backoff: httpx.Backoff{Initial: time.Second, Max: 10 * time.Second}}
	if cfg.Retries != nil {
		t.retries = *cfg.Retries
	}
	if t.max == 0 {
		t.max = defaultMaxBytes
	}
	if t.timeout == 0 {
		t.timeout = 60 * time.Second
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
		region = awsutil.RegionFromARN(c.EventBus)
	}
	cfg, err := awsutil.Load(context.Background(), region)
	if err != nil {
		return nil, fmt.Errorf("eventbridge: %w", err)
	}
	client := awseb.NewFromConfig(cfg, func(o *awseb.Options) {
		if c.EndpointURL != "" {
			o.BaseEndpoint = aws.String(c.EndpointURL)
		}
	})
	return hooks.NewPublisher(NewTransport(client, c), c.PublishConfig), nil
}
