// Package teams is the handler kind that tells a Microsoft Teams channel how
// a migration is going: job.done, job.failed, import.after and verify.after,
// as an Adaptive Card with counts, never users.
//
//	handlers:
//	  team:
//	    teams: {webhook_url_env: TEAMS_WEBHOOK_URL}
//
// The URL is that of a Workflows (Power Automate) webhook, the "Post to a
// channel when a webhook request is received" workflow, which takes a
// message with an Adaptive Card attachment. Importing the package registers
// the kind.
package teams

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/notice"
)

const (
	cardElementTypeKey = "type"
	cardTextKey        = "text"
)

// Kind is the key of the handler in hooks.yaml.
const Kind = "teams"

// Config is the teams handler's configuration. The webhook URL is a
// credential: it comes from the environment or a file, never from hooks.yaml.
type Config struct {
	WebhookURLEnv  string        `yaml:"webhook_url_env,omitempty"`
	WebhookURLFile string        `yaml:"webhook_url_file,omitempty"`
	Timeout        time.Duration `yaml:"timeout,omitempty"`
	Retries        *int          `yaml:"retries,omitempty"`
}

// Validate implements hooks.KindConfig.
func (c *Config) Validate() error {
	if (c.WebhookURLEnv == "") == (c.WebhookURLFile == "") {
		return errors.New("exactly one of webhook_url_env and webhook_url_file is required")
	}
	if c.Timeout < 0 || (c.Retries != nil && *c.Retries < 0) {
		return errors.New("timeout and retries can't be negative")
	}
	return nil
}

// BatchSize implements hooks.KindConfig.
func (c *Config) BatchSize() int { return 0 }

// CheckHook implements the check of the hooks a kind takes.
func (c *Config) CheckHook(hook string) error { return notice.CheckHook(Kind, hook) }

func init() {
	hooks.RegisterKind(Kind, hooks.Kind{
		Config:        func() hooks.KindConfig { return &Config{} },
		Build:         func(cfg hooks.KindConfig) (hooks.Handler, error) { return New(*cfg.(*Config)) },
		PublishOnly:   true,
		Notifier:      true,
		JobEventsOnly: true,
	})
}

// Handler posts notices to a Teams workflow webhook.
type Handler struct {
	post *notice.Poster
	url  string
}

// PublishOnly marks the handler as unable to answer.
func (*Handler) PublishOnly() {}

// New returns the Handler c describes, its webhook URL read.
func New(c Config) (*Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	u, err := hooks.ReadSecret("teams webhook URL", c.WebhookURLEnv, c.WebhookURLFile)
	if err != nil {
		return nil, err
	}
	if pu, err := url.Parse(u); err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
		return nil, errors.New("teams: the webhook URL must be an absolute http(s) URL")
	}
	retries := notice.DefaultRetries
	if c.Retries != nil {
		retries = *c.Retries
		if retries == 0 {
			retries = -1
		}
	}
	return &Handler{post: notice.NewPoster(c.Timeout, retries, 0), url: u}, nil
}

// Call posts the notice of env. It answers nothing.
func (h *Handler) Call(ctx context.Context, env hooks.Envelope) (json.RawMessage, error) {
	n, err := notice.From(env)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(Message(n))
	if err != nil {
		return nil, err
	}
	if _, err := h.post.PostJSON(ctx, h.url, nil, body); err != nil {
		return nil, fmt.Errorf("teams: %w", err)
	}
	return nil, nil
}

// cardColor is the Adaptive Card color of a level.
var cardColor = map[notice.Level]string{notice.Good: "Good", notice.Bad: "Attention", notice.Info: "Default"}

// Message lays n out as the message a Workflows webhook takes: an Adaptive
// Card attachment with a title, the counts as a fact set, and the pointer to
// the detail underneath.
func Message(n notice.Notice) map[string]any {
	body := []any{map[string]any{
		cardElementTypeKey: "TextBlock", cardTextKey: n.Title, "weight": "Bolder", "size": "Medium", "wrap": true, "color": cardColor[n.Level],
	}}
	if len(n.Fields) > 0 {
		facts := make([]any, len(n.Fields))
		for i, f := range n.Fields {
			facts[i] = map[string]any{"title": f.Label, "value": f.Value}
		}
		body = append(body, map[string]any{cardElementTypeKey: "FactSet", "facts": facts})
	}
	if n.Footer != "" {
		body = append(body, map[string]any{cardElementTypeKey: "TextBlock", cardTextKey: n.Footer, "isSubtle": true, "size": "Small", "wrap": true})
	}
	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard",
				"version": "1.4",
				"body":    body,
			},
		}},
	}
}
