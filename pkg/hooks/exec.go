package hooks

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ExecConfig is a handler running a local program that reads one envelope
// per line on its standard input and writes one answer per line on its
// standard output, so a migration can be customized without an HTTP service.
//
// It is a program of the operator: it can only be declared in hooks.yaml,
// which a job's params and mapping can't touch. The program is run without
// a shell, and only with the environment listed in Env, so it doesn't get
// the credentials iamigrate's connectors read from theirs.
type ExecConfig struct {
	// Command is the program and its arguments, run without a shell.
	Command []string `yaml:"command"`
	// Env lists what the program's environment holds: NAME passes iamigrate's
	// own value of NAME, NAME=value sets one. Nothing else is passed (PATH
	// included), so say what the program needs.
	Env []string `yaml:"env,omitempty"`
	// Timeout is how long one call waits for its answer; 10s when unset.
	Timeout time.Duration `yaml:"timeout,omitempty"`
	// Retries is how many times a call is retried, on a freshly started
	// program, when it crashed, closed its output or timed out; 3 when
	// unset, none when 0.
	Retries *int `yaml:"retries,omitempty"`
	// BatchSize is how many users one call of a per-user strategy carries.
	BatchSize int `yaml:"batch_size,omitempty"`
}

// Validate implements KindConfig.
func (c *ExecConfig) Validate() error {
	if len(c.Command) == 0 || c.Command[0] == "" {
		return errors.New("command is required")
	}
	if c.Timeout < 0 || c.BatchSize < 0 || (c.Retries != nil && *c.Retries < 0) {
		return errors.New("timeout, retries and batch_size can't be negative")
	}
	for _, e := range c.Env {
		if name, _, _ := strings.Cut(e, "="); name == "" {
			return fmt.Errorf("env: %q has no name", e)
		}
	}
	return nil
}

func init() {
	RegisterKind("exec", Kind{
		Config: func() KindConfig { return &execKindConfig{} },
		Build: func(cfg KindConfig) (Handler, error) {
			return NewExec(cfg.(*execKindConfig).ExecConfig)
		},
	})
}

// execKindConfig adapts ExecConfig to KindConfig, whose BatchSize method
// would clash with the field of the same name.
type execKindConfig struct {
	ExecConfig `yaml:",inline"`
}

func (c *execKindConfig) BatchSize() int { return c.ExecConfig.BatchSize }

// Exec is a Handler talking JSONL to one long-lived program, started at
// its first call and again after it dies. Calls are one at a time: the
// protocol is a line in, a line out.
type Exec struct {
	cfg     ExecConfig
	path    string
	env     []string
	timeout time.Duration
	retries int
	// Stderr receives the program's standard error, a line at a time,
	// prefixed with the program's name; os.Stderr when nil.
	Stderr io.Writer

	mu   sync.Mutex
	proc *execProc
}

// NewExec returns the Exec c describes, its program looked up, so a typo
// stops a run before any step.
func NewExec(c ExecConfig) (*Exec, error) {
	path, err := exec.LookPath(c.Command[0])
	if err != nil {
		return nil, fmt.Errorf("exec: %w", err)
	}
	e := &Exec{cfg: c, path: path, timeout: c.Timeout, retries: defaultRetries}
	if e.timeout == 0 {
		e.timeout = defaultTimeout
	}
	if c.Retries != nil {
		e.retries = *c.Retries
	}
	for _, v := range c.Env {
		if strings.Contains(v, "=") {
			e.env = append(e.env, v)
		} else if val, ok := os.LookupEnv(v); ok {
			e.env = append(e.env, v+"="+val)
		}
	}
	return e, nil
}

// execProc is one run of the program.
type execProc struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	lines chan execLine
	// done is closed by stop, to release the readers; exited once the
	// program has been waited for.
	done   chan struct{}
	exited chan struct{}
}

type execLine struct {
	b   []byte
	err error
}

func (e *Exec) start() (*execProc, error) {
	// The command comes from operator-owned hooks.yaml and runs without a shell.
	// #nosec G204 -- job data cannot change this configured executable or its arguments.
	cmd := exec.Command(e.path, e.cfg.Command[1:]...)
	cmd.Env = e.env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting %s: %w", e.cfg.Command[0], err)
	}
	p := &execProc{cmd: cmd, stdin: stdin, lines: make(chan execLine, 1), done: make(chan struct{}), exited: make(chan struct{})}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64<<10), maxResponseBytes)
		for sc.Scan() {
			line := append([]byte(nil), sc.Bytes()...)
			select {
			case p.lines <- execLine{b: line}:
			case <-p.done:
				return
			}
		}
		err := sc.Err()
		if err == nil {
			err = io.EOF
		}
		select {
		case p.lines <- execLine{err: err}:
		case <-p.done:
		}
	}()
	go func() {
		defer wg.Done()
		w := e.Stderr
		if w == nil {
			w = os.Stderr
		}
		prefix := "hook exec " + filepath.Base(e.cfg.Command[0]) + ": "
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			fmt.Fprintln(w, prefix+sc.Text())
		}
	}()
	go func() {
		wg.Wait()
		_ = cmd.Wait()
		close(p.exited)
	}()
	return p, nil
}

// stop ends the program, closing its input first so one that reads to EOF
// can finish what it was doing, and killing it after grace.
func (p *execProc) stop(grace time.Duration) {
	close(p.done)
	_ = p.stdin.Close()
	select {
	case <-p.exited:
	case <-time.After(grace):
		_ = p.cmd.Process.Kill()
		<-p.exited
	}
}

// Call sends env as one line and returns the line the program answers with.
// An empty line, or null, is an empty answer; {"error": "..."} fails the
// call, and isn't retried since the program answered.
func (e *Exec) Call(ctx context.Context, env Envelope) (json.RawMessage, error) {
	line, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for attempt := 0; ; attempt++ {
		ans, retry, err := e.roundTrip(ctx, line)
		if err == nil {
			return ans, nil
		}
		if !retry || ctx.Err() != nil || attempt >= e.retries {
			return nil, err
		}
	}
}

// roundTrip does one try. retry says the program died or didn't answer, so
// another try on a fresh program may succeed.
func (e *Exec) roundTrip(ctx context.Context, line []byte) (ans json.RawMessage, retry bool, err error) {
	if e.proc == nil {
		if e.proc, err = e.start(); err != nil {
			return nil, true, err
		}
	}
	p := e.proc
	fail := func(err error) (json.RawMessage, bool, error) {
		e.proc = nil
		p.stop(time.Second)
		return nil, true, err
	}
	if _, err := p.stdin.Write(append(line, '\n')); err != nil {
		return fail(fmt.Errorf("exec %s: writing: %w", e.cfg.Command[0], err))
	}
	timer := time.NewTimer(e.timeout)
	defer timer.Stop()
	select {
	case l := <-p.lines:
		if l.err != nil {
			if l.err == io.EOF {
				return fail(fmt.Errorf("exec %s: the program exited without answering", e.cfg.Command[0]))
			}
			return fail(fmt.Errorf("exec %s: reading its answer: %w", e.cfg.Command[0], l.err))
		}
		return decodeExecAnswer(l.b)
	case <-timer.C:
		return fail(fmt.Errorf("exec %s: no answer within %s", e.cfg.Command[0], e.timeout))
	case <-ctx.Done():
		return fail(ctx.Err())
	}
}

func decodeExecAnswer(b []byte) (json.RawMessage, bool, error) {
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) == 0 || string(b) == "null" {
		return nil, false, nil
	}
	if !json.Valid(b) {
		return nil, false, errors.New("exec: the answer is not JSON")
	}
	var probe struct {
		Error *string `json:"error"`
	}
	if json.Unmarshal(b, &probe) == nil && probe.Error != nil {
		return nil, false, fmt.Errorf("exec: the program answered an error: %s", *probe.Error)
	}
	return b, false, nil
}

// Close stops the program, if it is running.
func (e *Exec) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.proc != nil {
		e.proc.stop(2 * time.Second)
		e.proc = nil
	}
	return nil
}
