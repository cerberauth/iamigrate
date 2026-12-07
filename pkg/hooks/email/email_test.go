package email_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/hooks/email"
	"github.com/stretchr/testify/require"
)

type received struct {
	from string
	to   []string
	data string
	auth string
}

// smtpServer is a small SMTP server with TLS, to check what a client sends.
type smtpServer struct {
	ln       net.Listener
	cert     tls.Certificate
	pool     *x509.CertPool
	implicit bool
	// noStartTLS makes the server not offer STARTTLS.
	noStartTLS bool
	// tempFail is how many connections are answered 421 before one works.
	tempFail int

	mu    sync.Mutex
	conns int
	got   []received
}

func newSMTP(t *testing.T, implicit bool) *smtpServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s := &smtpServer{ln: ln, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool: pool, implicit: implicit}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *smtpServer) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *smtpServer) messages() []received {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]received(nil), s.got...)
}

func (s *smtpServer) serve(raw net.Conn) {
	defer raw.Close()
	s.mu.Lock()
	s.conns++
	n := s.conns
	s.mu.Unlock()
	var conn net.Conn = raw
	tlsOn := false
	if s.implicit {
		conn = tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{s.cert}})
		tlsOn = true
	}
	r := bufio.NewReader(conn)
	say := func(f string, a ...any) { fmt.Fprintf(conn, f+"\r\n", a...) }
	if n <= s.tempFail {
		say("421 try again later")
		return
	}
	say("220 test ESMTP")
	var cur received
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
			say("250-test")
			if !tlsOn && !s.noStartTLS {
				say("250-STARTTLS")
			}
			say("250 AUTH PLAIN")
		case up == "STARTTLS":
			say("220 go ahead")
			conn = tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{s.cert}})
			r = bufio.NewReader(conn)
			tlsOn = true
		case strings.HasPrefix(up, "AUTH PLAIN"):
			if !tlsOn {
				say("538 encryption required")
				continue
			}
			b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH PLAIN"):]))
			cur.auth = strings.ReplaceAll(string(b), "\x00", "|")
			say("235 ok")
		case strings.HasPrefix(up, "MAIL FROM:"):
			cur.from = strings.Trim(line[len("MAIL FROM:"):], "<> ")
			say("250 ok")
		case strings.HasPrefix(up, "RCPT TO:"):
			cur.to = append(cur.to, strings.Trim(line[len("RCPT TO:"):], "<> "))
			say("250 ok")
		case up == "DATA":
			say("354 go")
			var sb strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				sb.WriteString(l)
			}
			cur.data = sb.String()
			s.mu.Lock()
			s.got = append(s.got, cur)
			s.mu.Unlock()
			cur = received{}
			say("250 queued")
		case up == "QUIT":
			say("221 bye")
			return
		default:
			say("500 what")
		}
	}
}

func handler(t *testing.T, s *smtpServer, extra string) *email.Handler {
	t.Helper()
	tlsMode := ""
	if s.implicit {
		tlsMode = ", tls: implicit"
	}
	cfg, err := hooks.Parse([]byte(fmt.Sprintf(
		"version: 1\nhandlers: {team: {email: {smtp: {host: 127.0.0.1, port: %d%s}, from: 'iamigrate <iamigrate@example.com>', to: [ops@example.com, \"Lead <lead@example.com>\"]%s}}}\n",
		s.port(), tlsMode, extra)))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)
	h := d.Handler("team").(*email.Handler)
	h.TrustForTest(s.pool)
	h.SetNowForTest(time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
	return h
}

func env(hook string, data any) hooks.Envelope {
	return hooks.Envelope{Version: hooks.Version, Hook: hook, EventID: "ev1", JobID: "job1", Data: data}
}

type parsed struct {
	hdr  mail.Header
	text string
	html string
}

func parse(t *testing.T, raw string) parsed {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(raw))
	require.NoError(t, err)
	mt, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	require.NoError(t, err)
	require.Equal(t, "multipart/alternative", mt)
	mr := multipart.NewReader(m.Body, params["boundary"])
	p := parsed{hdr: m.Header}
	for {
		part, err := mr.NextRawPart()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		require.Equal(t, "quoted-printable", part.Header.Get("Content-Transfer-Encoding"))
		b, err := io.ReadAll(quotedprintable.NewReader(part))
		require.NoError(t, err)
		switch {
		case strings.HasPrefix(part.Header.Get("Content-Type"), "text/plain"):
			p.text = string(b)
		case strings.HasPrefix(part.Header.Get("Content-Type"), "text/html"):
			p.html = string(b)
		}
	}
	return p
}

func TestStartTLSMessageHasPlainAndHTMLParts(t *testing.T) {
	s := newSMTP(t, false)
	h := handler(t, s, "")
	_, err := h.Call(context.Background(), env(hooks.JobDone, map[string]any{
		"summary": map[string]any{"duration_seconds": 90, "succeeded": 7, "failed": 0, "skipped": 1,
			"follow_ups": map[string]any{"password_reset": 7, "reenrollment": 0, "recovery_code_regen": 0}},
	}))
	require.NoError(t, err)
	got := s.messages()
	require.Len(t, got, 1)
	require.Equal(t, "iamigrate@example.com", got[0].from)
	require.Equal(t, []string{"ops@example.com", "lead@example.com"}, got[0].to)

	p := parse(t, got[0].data)
	subject, err := new(mime.WordDecoder).DecodeHeader(p.hdr.Get("Subject"))
	require.NoError(t, err)
	require.Equal(t, "[iamigrate] Migration job job1 is done", subject)
	require.Equal(t, "<ev1@127.0.0.1>", p.hdr.Get("Message-Id"))
	require.Contains(t, p.hdr.Get("To"), "lead@example.com")
	require.Contains(t, p.text, "Succeeded: 7")
	require.Contains(t, p.text, "Duration: 1m30s")
	require.Contains(t, p.text, "iamigrate job report job1")
	require.Contains(t, p.html, "<th align=\"left\">Succeeded</th><td>7</td>")
	require.Contains(t, p.html, "<h2")
}

func TestImplicitTLSAndAuthentication(t *testing.T) {
	s := newSMTP(t, true)
	t.Setenv("EMAIL_TEST_PW", "hunter2")
	h := handler(t, s, "")
	_ = h
	cfg, err := hooks.Parse([]byte(fmt.Sprintf(
		"version: 1\nhandlers: {team: {email: {smtp: {host: 127.0.0.1, port: %d, tls: implicit, username: bot, password_env: EMAIL_TEST_PW}, from: a@example.com, to: [b@example.com], subject_prefix: ''}}}\n", s.port())))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)
	h2 := d.Handler("team").(*email.Handler)
	h2.TrustForTest(s.pool)
	_, err = h2.Call(context.Background(), env(hooks.JobFailed, map[string]any{"failed_in": "importing"}))
	require.NoError(t, err)
	got := s.messages()
	require.Len(t, got, 1)
	require.Equal(t, "|bot|hunter2", got[0].auth)
	p := parse(t, got[0].data)
	require.Equal(t, "Migration job job1 failed", p.hdr.Get("Subject"), "an empty prefix is honored")
	require.Contains(t, p.text, "Failed while: importing")
}

func TestNeverSentInTheClear(t *testing.T) {
	s := newSMTP(t, false)
	s.noStartTLS = true
	h := handler(t, s, ", retries: 0")
	_, err := h.Call(context.Background(), env(hooks.JobDone, map[string]any{}))
	require.ErrorContains(t, err, "doesn't offer STARTTLS")
	require.Empty(t, s.messages())

	// a certificate the client doesn't trust is a failure too
	s2 := newSMTP(t, false)
	cfg, err := hooks.Parse([]byte(fmt.Sprintf("version: 1\nhandlers: {team: {email: {smtp: {host: 127.0.0.1, port: %d}, from: a@example.com, to: [b@example.com], retries: 0}}}\n", s2.port())))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)
	_, err = d.Handler("team").Call(context.Background(), env(hooks.JobDone, map[string]any{}))
	require.ErrorContains(t, err, "certificate")
	require.Empty(t, s2.messages())
}

func TestRetriesATemporaryFailure(t *testing.T) {
	s := newSMTP(t, false)
	s.tempFail = 1
	h := handler(t, s, "")
	start := time.Now()
	_, err := h.Call(context.Background(), env(hooks.JobDone, map[string]any{}))
	require.NoError(t, err)
	require.Len(t, s.messages(), 1)
	require.Less(t, time.Since(start), 10*time.Second)
}

func TestMessagesHoldCountsNeverUsers(t *testing.T) {
	s := newSMTP(t, false)
	h := handler(t, s, "")
	_, err := h.Call(context.Background(), env(hooks.ImportAfter, map[string]any{"report": connector.ImportReport{
		Succeeded: []string{"ada@example.org"}, Failed: []connector.ImportError{{SourceID: "bob@example.org", Message: "bob@example.org exists <b>"}},
	}}))
	require.NoError(t, err)
	_, err = h.Call(context.Background(), env(hooks.JobFailed, map[string]any{"error": "import: ada@example.org: boom", "failed_in": "importing"}))
	require.NoError(t, err)
	for _, m := range s.messages() {
		p := parse(t, m.data)
		for _, leaked := range []string{"example.org", "boom"} {
			require.NotContains(t, p.text, leaked)
			require.NotContains(t, p.html, leaked)
		}
	}
}

func TestHTMLIsEscapedAndHeadersCantBeInjected(t *testing.T) {
	s := newSMTP(t, false)
	h := handler(t, s, "")
	_, err := h.Call(context.Background(), hooks.Envelope{Hook: hooks.JobDone, EventID: "x\r\nBcc: evil@example.com", JobID: "j\r\nBcc: evil@example.com", Data: map[string]any{}})
	require.NoError(t, err)
	p := parse(t, s.messages()[0].data)
	require.Empty(t, p.hdr.Get("Bcc"))
	headers, _, _ := strings.Cut(s.messages()[0].data, "\r\n\r\n")
	for _, line := range strings.Split(headers, "\r\n") {
		require.False(t, strings.HasPrefix(line, "Bcc:"), "no header line of its own: %q", line)
	}
	require.NotContains(t, p.html, "<script")
}

func TestConfigAndEventsAreChecked(t *testing.T) {
	const smtp = "smtp: {host: smtp.example.com}, from: a@example.com, to: [b@example.com]"
	h := "version: 1\nhandlers: {team: {email: {" + smtp + "}}}\n"
	for name, tc := range map[string]struct{ yaml, want string }{
		"no host":        {"version: 1\nhandlers: {t: {email: {smtp: {}, from: a@example.com, to: [b@example.com]}}}", "smtp.host is required"},
		"plain mode":     {"version: 1\nhandlers: {t: {email: {smtp: {host: h, tls: none}, from: a@example.com, to: [b@example.com]}}}", "never sent in the clear"},
		"no from":        {"version: 1\nhandlers: {t: {email: {smtp: {host: h}, to: [b@example.com]}}}", "from is required"},
		"no to":          {"version: 1\nhandlers: {t: {email: {smtp: {host: h}, from: a@example.com}}}", "to is required"},
		"bad address":    {"version: 1\nhandlers: {t: {email: {smtp: {host: h}, from: a@example.com, to: [nope]}}}", "to:"},
		"user no pw":     {"version: 1\nhandlers: {t: {email: {smtp: {host: h, username: u}, from: a@example.com, to: [b@example.com]}}}", "needs password_env or password_file"},
		"pw no user":     {"version: 1\nhandlers: {t: {email: {smtp: {host: h, password_env: X}, from: a@example.com, to: [b@example.com]}}}", "needs a username"},
		"inline pw":      {"version: 1\nhandlers: {t: {email: {smtp: {host: h, password: x}, from: a@example.com, to: [b@example.com]}}}", "field password not found"},
		"per-user event": {h + "events: {import.user.result: {handler: team}}", "can't take import.user.result"},
		"other event":    {h + "events: {job.before_run: {handler: team}}", "email only sends job.done"},
		"job events":     {h + "events: {job.done: {handler: team}, job.failed: {handler: team}, import.after: {handler: team}, verify.after: {handler: team}}", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte(tc.yaml))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
	t.Setenv("EMAIL_TEST_UNSET_PW", "")
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {t: {email: {smtp: {host: h, username: u, password_env: EMAIL_TEST_UNSET_PW}, from: a@example.com, to: [b@example.com]}}}"))
	require.NoError(t, err)
	_, err = hooks.New(cfg)
	require.ErrorContains(t, err, "$EMAIL_TEST_UNSET_PW is not set")
}
