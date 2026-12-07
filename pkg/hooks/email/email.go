// Package email is the handler kind that mails the people running a
// migration how it is going: job.done, job.failed, import.after and
// verify.after, as a message with a plain-text and an HTML part, counts only,
// never users.
//
//	handlers:
//	  team:
//	    email: {smtp: {host: smtp.example.com, port: 587}, from: iamigrate@example.com, to: [ops@example.com]}
//
// Importing the package registers the kind.
package email

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/notice"
	"github.com/cerberauth/iamigrate/pkg/httpx"
)

// Kind is the key of the handler in hooks.yaml.
const Kind = "email"

// Transport security: a message is never sent over a plain connection.
const (
	// StartTLS upgrades a plain connection, usually on port 587, before
	// anything is sent, and fails if the server can't.
	StartTLS = "starttls"
	// Implicit is TLS from the first byte, usually on port 465.
	Implicit = "implicit"
)

// SMTPConfig is the mail server.
type SMTPConfig struct {
	Host string `yaml:"host"`
	// Port is 587 for starttls and 465 for implicit when unset.
	Port int `yaml:"port,omitempty"`
	// TLS is starttls (the default) or implicit. There is no plain mode.
	TLS string `yaml:"tls,omitempty"`
	// Username and the password authenticate, when the server asks; the
	// password comes from the environment or a file, never from hooks.yaml.
	Username     string `yaml:"username,omitempty"`
	PasswordEnv  string `yaml:"password_env,omitempty"`
	PasswordFile string `yaml:"password_file,omitempty"`
}

// Config is the email handler's configuration.
type Config struct {
	SMTP SMTPConfig `yaml:"smtp"`
	// From is the sender address, "Name <addr>" allowed.
	From string `yaml:"from"`
	// To are the recipients.
	To []string `yaml:"to"`
	// SubjectPrefix goes before every subject, "[iamigrate] " when unset.
	SubjectPrefix *string       `yaml:"subject_prefix,omitempty"`
	Timeout       time.Duration `yaml:"timeout,omitempty"`
	Retries       *int          `yaml:"retries,omitempty"`
}

// Validate implements hooks.KindConfig.
func (c *Config) Validate() error {
	s := c.SMTP
	switch {
	case s.Host == "":
		return errors.New("smtp.host is required")
	case strings.ContainsAny(s.Host, "/ "):
		return fmt.Errorf("smtp.host %q must be a host name", s.Host)
	case s.Port < 0 || s.Port > 65535:
		return errors.New("smtp.port is out of range")
	case s.TLS != "" && s.TLS != StartTLS && s.TLS != Implicit:
		return fmt.Errorf("smtp.tls must be %q or %q, got %q: a message is never sent in the clear", StartTLS, Implicit, s.TLS)
	case s.PasswordEnv != "" && s.PasswordFile != "":
		return errors.New("smtp: at most one of password_env and password_file")
	case s.Username != "" && s.PasswordEnv == "" && s.PasswordFile == "":
		return errors.New("smtp.username needs password_env or password_file")
	case s.Username == "" && (s.PasswordEnv != "" || s.PasswordFile != ""):
		return errors.New("smtp: a password needs a username")
	case c.From == "":
		return errors.New("from is required")
	case len(c.To) == 0:
		return errors.New("to is required")
	case c.Timeout < 0 || (c.Retries != nil && *c.Retries < 0):
		return errors.New("timeout and retries can't be negative")
	}
	if _, err := mail.ParseAddress(c.From); err != nil {
		return fmt.Errorf("from: %w", err)
	}
	for _, to := range c.To {
		if _, err := mail.ParseAddress(to); err != nil {
			return fmt.Errorf("to: %w", err)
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

// Handler mails notices.
type Handler struct {
	addr     string
	host     string
	implicit bool
	auth     smtp.Auth
	from     *mail.Address
	to       []*mail.Address
	prefix   string
	timeout  time.Duration
	retries  int
	// tlsConfig is the TLS configuration of the connection; tests trust a
	// self-signed server through it.
	tlsConfig *tls.Config
	now       func() time.Time
}

// PublishOnly marks the handler as unable to answer.
func (*Handler) PublishOnly() {}

// New returns the Handler c describes, its password read.
func New(c Config) (*Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	h := &Handler{
		host: c.SMTP.Host, implicit: c.SMTP.TLS == Implicit, prefix: "[iamigrate] ",
		timeout: c.Timeout, retries: 3, now: time.Now,
	}
	port := c.SMTP.Port
	if port == 0 {
		port = 587
		if h.implicit {
			port = 465
		}
	}
	h.addr = net.JoinHostPort(c.SMTP.Host, strconv.Itoa(port))
	if h.timeout == 0 {
		h.timeout = 30 * time.Second
	}
	if c.Retries != nil {
		h.retries = *c.Retries
	}
	if c.SubjectPrefix != nil {
		h.prefix = *c.SubjectPrefix
	}
	h.from, _ = mail.ParseAddress(c.From)
	for _, to := range c.To {
		a, _ := mail.ParseAddress(to)
		h.to = append(h.to, a)
	}
	if c.SMTP.Username != "" {
		pw, err := hooks.ReadSecret("smtp password", c.SMTP.PasswordEnv, c.SMTP.PasswordFile)
		if err != nil {
			return nil, err
		}
		h.auth = smtp.PlainAuth("", c.SMTP.Username, pw, c.SMTP.Host)
	}
	return h, nil
}

// Call mails the notice of env. It answers nothing.
func (h *Handler) Call(ctx context.Context, env hooks.Envelope) (json.RawMessage, error) {
	n, err := notice.From(env)
	if err != nil {
		return nil, err
	}
	msg, err := h.compose(n, env.EventID)
	if err != nil {
		return nil, err
	}
	err = httpx.Retry(ctx, httpx.Backoff{Initial: time.Second, Max: 30 * time.Second, Retries: h.retries}, retryable, func() error {
		return h.send(ctx, msg)
	})
	if err != nil {
		return nil, fmt.Errorf("email: %w", err)
	}
	return nil, nil
}

// retryable reports a failure worth another try: a network error, or the
// server answering with a 4xx (a temporary failure).
func retryable(err error) bool {
	var te *textproto.Error
	if errors.As(err, &te) {
		return te.Code >= 400 && te.Code < 500
	}
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}

func (h *Handler) send(ctx context.Context, msg []byte) error {
	ctx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", h.addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	cfg := h.tlsConfig
	if cfg == nil {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg = cfg.Clone()
	cfg.ServerName = h.host
	if h.implicit {
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return err
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, h.host)
	if err != nil {
		return err
	}
	defer c.Close()
	if !h.implicit {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("%s doesn't offer STARTTLS: a message is never sent in the clear", h.host)
		}
		if err := c.StartTLS(cfg); err != nil {
			return err
		}
	}
	if h.auth != nil {
		if err := c.Auth(h.auth); err != nil {
			return err
		}
	}
	if err := c.Mail(h.from.Address); err != nil {
		return err
	}
	for _, to := range h.to {
		if err := c.Rcpt(to.Address); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// compose builds the message: headers, then a multipart/alternative of a
// plain-text and an HTML part, both quoted-printable.
func (h *Handler) compose(n notice.Notice, eventID string) ([]byte, error) {
	var b strings.Builder
	subject := h.prefix + n.Title
	to := make([]string, len(h.to))
	for i, a := range h.to {
		to[i] = a.String()
	}
	mp := multipart.NewWriter(&b)
	// the headers first, then the body the multipart writer produces
	hdr := textproto.MIMEHeader{}
	hdr.Set("From", h.from.String())
	hdr.Set("To", strings.Join(to, ", "))
	hdr.Set("Subject", mime.QEncoding.Encode("utf-8", clean(subject)))
	hdr.Set("Date", h.now().UTC().Format(time.RFC1123Z))
	if eventID != "" {
		hdr.Set("Message-ID", "<"+clean(eventID)+"@"+h.host+">")
	}
	hdr.Set("MIME-Version", "1.0")
	hdr.Set("Content-Type", "multipart/alternative; boundary="+mp.Boundary())
	var out strings.Builder
	for _, k := range []string{"From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type"} {
		if v := hdr.Get(k); v != "" {
			out.WriteString(k + ": " + v + "\r\n")
		}
	}
	out.WriteString("\r\n")

	for _, part := range []struct{ ctype, body string }{
		{"text/plain; charset=utf-8", n.Text() + "\r\n"},
		{"text/html; charset=utf-8", HTML(n)},
	} {
		ph := textproto.MIMEHeader{}
		ph.Set("Content-Type", part.ctype)
		ph.Set("Content-Transfer-Encoding", "quoted-printable")
		w, err := mp.CreatePart(ph)
		if err != nil {
			return nil, err
		}
		qp := quotedprintable.NewWriter(w)
		if _, err := qp.Write([]byte(part.body)); err != nil {
			return nil, err
		}
		if err := qp.Close(); err != nil {
			return nil, err
		}
	}
	if err := mp.Close(); err != nil {
		return nil, err
	}
	return []byte(out.String() + b.String()), nil
}

// clean drops what could end a header line.
func clean(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// HTML renders n as an HTML document: a heading, the counts as a table, and
// the pointer to the detail.
func HTML(n notice.Notice) string {
	color := map[notice.Level]string{notice.Good: "#1a7f37", notice.Bad: "#cf222e", notice.Info: "#0969da"}[n.Level]
	var b strings.Builder
	b.WriteString("<!doctype html><html><body style=\"font-family:sans-serif\">")
	b.WriteString("<h2 style=\"color:" + color + "\">" + html.EscapeString(n.Title) + "</h2>")
	if len(n.Fields) > 0 {
		b.WriteString("<table cellpadding=\"4\" style=\"border-collapse:collapse\">")
		for _, f := range n.Fields {
			b.WriteString("<tr><th align=\"left\">" + html.EscapeString(f.Label) + "</th><td>" + html.EscapeString(f.Value) + "</td></tr>")
		}
		b.WriteString("</table>")
	}
	if n.Footer != "" {
		b.WriteString("<p style=\"color:#57606a\"><code>" + html.EscapeString(n.Footer) + "</code></p>")
	}
	b.WriteString("</body></html>\r\n")
	return b.String()
}

func tlsConfigFor(pool *x509.CertPool) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
}
