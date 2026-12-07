// Package slack is the handler kind that tells a Slack channel how a
// migration is going: job.done, job.failed, import.after and verify.after,
// as a Block Kit message with counts, never users.
//
//	handlers:
//	  team:
//	    slack: {webhook_url_env: SLACK_WEBHOOK_URL}
//
// Importing the package registers the kind.
package slack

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

// Kind is the key of the handler in hooks.yaml.
const Kind = "slack"

// defaultAPIURL is where a bot token's messages go.
const defaultAPIURL = "https://slack.com/api"

// minInterval spaces messages: an incoming webhook takes about one a second.
var minInterval = time.Second

// Config is the slack handler's configuration. Either an incoming webhook
// URL, or a bot token and a channel; each from the environment or a file,
// never from hooks.yaml, since the URL and the token are credentials.
type Config struct {
	WebhookURLEnv  string `yaml:"webhook_url_env,omitempty"`
	WebhookURLFile string `yaml:"webhook_url_file,omitempty"`
	TokenEnv       string `yaml:"token_env,omitempty"`
	TokenFile      string `yaml:"token_file,omitempty"`
	// Channel is the channel (ID or name) a bot token posts to.
	Channel string `yaml:"channel,omitempty"`
	// APIURL is the Web API a bot token posts to, https://slack.com/api
	// when unset.
	APIURL  string        `yaml:"api_url,omitempty"`
	Timeout time.Duration `yaml:"timeout,omitempty"`
	Retries *int          `yaml:"retries,omitempty"`
}

func (c *Config) webhook() bool { return c.WebhookURLEnv != "" || c.WebhookURLFile != "" }
func (c *Config) bot() bool     { return c.TokenEnv != "" || c.TokenFile != "" }

// Validate implements hooks.KindConfig.
func (c *Config) Validate() error {
	switch {
	case c.webhook() == c.bot():
		return errors.New("exactly one of an incoming webhook (webhook_url_env or webhook_url_file) or a bot token (token_env or token_file with channel) is required")
	case c.webhook() && (c.WebhookURLEnv != "") == (c.WebhookURLFile != ""):
		return errors.New("exactly one of webhook_url_env and webhook_url_file is required")
	case c.webhook() && (c.Channel != "" || c.APIURL != ""):
		return errors.New("channel and api_url are for a bot token")
	case c.bot() && (c.TokenEnv != "") == (c.TokenFile != ""):
		return errors.New("exactly one of token_env and token_file is required")
	case c.bot() && c.Channel == "":
		return errors.New("a bot token needs a channel")
	case c.Timeout < 0 || (c.Retries != nil && *c.Retries < 0):
		return errors.New("timeout and retries can't be negative")
	}
	if c.APIURL != "" {
		if u, err := url.Parse(c.APIURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("api_url %q must be an absolute http(s) URL", c.APIURL)
		}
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

// Handler posts notices to Slack.
type Handler struct {
	post    *notice.Poster
	url     string
	headers map[string]string
	channel string
}

// PublishOnly marks the handler as unable to answer.
func (*Handler) PublishOnly() {}

// New returns the Handler c describes, its credential read.
func New(c Config) (*Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	retries := notice.DefaultRetries
	if c.Retries != nil {
		retries = *c.Retries
		if retries == 0 {
			retries = -1
		}
	}
	h := &Handler{post: notice.NewPoster(c.Timeout, retries, minInterval)}
	if c.webhook() {
		u, err := hooks.ReadSecret("slack webhook URL", c.WebhookURLEnv, c.WebhookURLFile)
		if err != nil {
			return nil, err
		}
		pu, err := url.Parse(u)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			return nil, errors.New("slack: the webhook URL must be an absolute http(s) URL")
		}
		h.url = u
		return h, nil
	}
	token, err := hooks.ReadSecret("slack bot token", c.TokenEnv, c.TokenFile)
	if err != nil {
		return nil, err
	}
	api := c.APIURL
	if api == "" {
		api = defaultAPIURL
	}
	h.url = api + "/chat.postMessage"
	h.headers = map[string]string{"Authorization": "Bearer " + token}
	h.channel = c.Channel
	return h, nil
}

// Call posts the notice of env. It answers nothing.
func (h *Handler) Call(ctx context.Context, env hooks.Envelope) (json.RawMessage, error) {
	n, err := notice.From(env)
	if err != nil {
		return nil, err
	}
	msg := Message(n)
	if h.channel != "" {
		msg["channel"] = h.channel
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	resp, err := h.post.PostJSON(ctx, h.url, h.headers, body)
	if err != nil {
		return nil, fmt.Errorf("slack: %w", err)
	}
	if h.channel != "" {
		// the Web API answers 200 with {"ok": false, "error": ...}
		var r struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(resp, &r); err != nil {
			return nil, fmt.Errorf("slack: reading the answer: %w", err)
		}
		if !r.OK {
			return nil, fmt.Errorf("slack: chat.postMessage: %s", r.Error)
		}
	}
	return nil, nil
}

// Slack's limits: a header is 150 characters, a section has at most 10
// fields of 2000 characters.
const (
	maxHeader        = 150
	maxSectionFields = 10
	maxFieldText     = 2000
	blockTypeKey     = "type"
	blockTextKey     = "text"
)

var emoji = map[notice.Level]string{notice.Good: ":white_check_mark: ", notice.Bad: ":x: ", notice.Info: ":information_source: "}

// Message lays n out in Block Kit: a header, the counts as fields of
// sections, and the footer as context. text is the fallback a notification
// shows.
func Message(n notice.Notice) map[string]any {
	blocks := []any{map[string]any{
		blockTypeKey: "header",
		blockTextKey: map[string]any{blockTypeKey: "plain_text", "emoji": true, blockTextKey: clip(emoji[n.Level]+n.Title, maxHeader)},
	}}
	for start := 0; start < len(n.Fields); start += maxSectionFields {
		fields := []any{}
		for _, f := range n.Fields[start:min(start+maxSectionFields, len(n.Fields))] {
			fields = append(fields, map[string]any{blockTypeKey: "mrkdwn", blockTextKey: clip("*"+escape(f.Label)+"*\n"+escape(f.Value), maxFieldText)})
		}
		blocks = append(blocks, map[string]any{blockTypeKey: "section", "fields": fields})
	}
	if n.Footer != "" {
		blocks = append(blocks, map[string]any{
			blockTypeKey: "context",
			"elements":   []any{map[string]any{blockTypeKey: "mrkdwn", blockTextKey: escape(n.Footer)}},
		})
	}
	return map[string]any{blockTextKey: n.Title, "blocks": blocks}
}

// escape makes text safe in mrkdwn: Slack reads &, < and > as control
// characters.
func escape(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			out = append(out, "&amp;"...)
		case '<':
			out = append(out, "&lt;"...)
		case '>':
			out = append(out, "&gt;"...)
		default:
			out = append(out, s[i])
		}
	}
	return string(out)
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
