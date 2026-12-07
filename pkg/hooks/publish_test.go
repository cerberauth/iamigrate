package hooks_test

import (
	"context"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/publishtest"
	"github.com/stretchr/testify/require"
)

func TestPublisherConforms(t *testing.T) {
	publishtest.Run(t, publishtest.Harness{
		New: func(t *testing.T, pc hooks.PublishConfig) (hooks.Handler, func() []publishtest.Received) {
			mem := &publishtest.Memory{Max: 64 << 10}
			return hooks.NewPublisher(mem, pc), mem.Received
		},
		MessageID:  true,
		Binary:     true,
		MaxSize:    64 << 10,
		Attributes: true,
	})
}

func TestPublisherRefusesAnUnsplittableMessage(t *testing.T) {
	mem := &publishtest.Memory{Max: 10}
	p := hooks.NewPublisher(mem, hooks.PublishConfig{})
	_, err := p.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, EventID: "e", Data: map[string]any{"x": 1}})
	require.ErrorContains(t, err, "over the transport's limit")
	require.Empty(t, mem.Sent)
}

func TestPublishConfigValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		c    hooks.PublishConfig
		want string
	}{
		"bad format":     {hooks.PublishConfig{Format: "xml"}, "format must be"},
		"bad mode":       {hooks.PublishConfig{Format: "cloudevents", Mode: "x"}, "mode must be"},
		"mode no format": {hooks.PublishConfig{Mode: "binary"}, "only for format cloudevents"},
		"negative batch": {hooks.PublishConfig{Batch: -1}, "can't be negative"},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorContains(t, tc.c.Validate(), tc.want)
		})
	}
	require.NoError(t, hooks.PublishConfig{Format: "cloudevents", Mode: "binary"}.Validate())
}

// bus is a publish-only kind for the validation tests: it only exists in
// this test binary.
type busConfig struct {
	hooks.PublishConfig `yaml:",inline"`
	Topic               string `yaml:"topic"`
}

func (c *busConfig) Validate() error {
	if c.Topic == "" {
		return errTopic
	}
	return c.PublishConfig.Validate()
}

var errTopic = &topicError{}

type topicError struct{}

func (*topicError) Error() string { return "topic is required" }

func init() {
	hooks.RegisterKind("testbus", hooks.Kind{
		Config: func() hooks.KindConfig { return &busConfig{} },
		Build: func(cfg hooks.KindConfig) (hooks.Handler, error) {
			return hooks.NewPublisher(&publishtest.Memory{}, cfg.(*busConfig).PublishConfig), nil
		},
		PublishOnly: true,
		Binary:      true,
	})
	hooks.RegisterKind("testchat", hooks.Kind{
		Config: func() hooks.KindConfig { return &busConfig{} },
		Build: func(cfg hooks.KindConfig) (hooks.Handler, error) {
			return hooks.NewPublisher(&publishtest.Memory{}, cfg.(*busConfig).PublishConfig), nil
		},
		PublishOnly:   true,
		JobEventsOnly: true,
	})
}

func TestPublishOnlyHandlersOnlyServeNotifyEvents(t *testing.T) {
	const handlers = "version: 1\nhandlers: {bus: {testbus: {topic: t}}, chat: {testchat: {topic: t}}, hook: {webhook: {url: 'http://x', secret_env: X}}}\n"
	for name, tc := range map[string]struct{ events, want string }{
		"notify":       {"events: {job.done: [{handler: bus}, {handler: hook}]}", ""},
		"per-user":     {"events: {import.user.result: {handler: bus}}", ""},
		"veto":         {"events: {import.before: {handler: bus}}", `handler "bus" (testbus) only publishes and can't answer: veto event import.before needs an answer`},
		"decide":       {"events: {validate.after: {handler: bus}}", `decide event validate.after needs an answer`},
		"veto in list": {"events: {import.before: [{handler: hook}, {handler: bus}]}", `handler "bus" (testbus)`},
		"chat job":     {"events: {job.done: {handler: chat}}", ""},
		"chat user":    {"events: {import.user.result: {handler: chat}}", `handler "chat" (testchat) can't take import.user.result`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte(handlers + tc.events))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestStrategyRefusesAPublishOnlyHandler(t *testing.T) {
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {bus: {testbus: {topic: t}}, hook: {webhook: {url: 'http://x', secret_env: X}}}"))
	require.NoError(t, err)
	require.NoError(t, cfg.CheckStrategyRef("id.target", hooks.Ref{Handler: "hook"}))
	err = cfg.CheckStrategyRef("id.target", hooks.Ref{Handler: "bus"})
	require.ErrorContains(t, err, `handler "bus" (testbus) only publishes and can't answer: strategy id.target needs an answer`)
}

func TestKindConfigIsChecked(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"unknown kind":    {"version: 1\nhandlers: {h: {nope: {}}}", "field nope not found: the handler kinds are webhook, cel, exec, testbus, testchat"},
		"two kinds":       {"version: 1\nhandlers: {h: {testbus: {topic: t}, webhook: {url: 'http://x'}}}", "exactly one kind"},
		"unknown key":     {"version: 1\nhandlers: {h: {testbus: {topic: t, topik: x}}}", "field topik not found"},
		"kind validation": {"version: 1\nhandlers: {h: {testbus: {}}}", "testbus: topic is required"},
		"bad format":      {"version: 1\nhandlers: {h: {testbus: {topic: t, format: xml}}}", "format must be"},
		"no binary":       {"version: 1\nhandlers: {h: {testchat: {topic: t, format: cloudevents, mode: binary}}}", "mode binary isn't available"},
		"not a mapping":   {"version: 1\nhandlers: {h: [a]}", "a handler is a mapping"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte(tc.yaml))
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestDispatcherBuildsAKindWithItsBatchSize(t *testing.T) {
	cfg, err := hooks.Parse([]byte(strings.Join([]string{
		"version: 1",
		"handlers: {bus: {testbus: {topic: t, batch_size: 2}}}",
		"events: {import.user.result: {handler: bus}}",
	}, "\n")))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)
	require.NoError(t, d.Notify(context.Background(), hooks.ImportUserResult, []any{"a", "b", "c"}))
}

func TestReadSecret(t *testing.T) {
	t.Setenv("BUS_PW", "pw")
	s, err := hooks.ReadSecret("kafka password", "BUS_PW", "")
	require.NoError(t, err)
	require.Equal(t, "pw", s)
	_, err = hooks.ReadSecret("kafka password", "BUS_UNSET", "")
	require.ErrorContains(t, err, "$BUS_UNSET is not set")
	_, err = hooks.ReadSecret("kafka password", "", "")
	require.ErrorContains(t, err, "exactly one")
}
