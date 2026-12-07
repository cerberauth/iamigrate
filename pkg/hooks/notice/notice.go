// Package notice turns the job-level notify events into a short message for
// people, for the handler kinds that tell a chat channel or a mailbox how a
// migration is going (slack, teams, email).
//
// A notice holds counts, never users: no identifiers, no per-user lists, and
// not the job's error text, which a connector may build from a record. It
// points at `iamigrate job report` for the detail.
package notice

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/hooks"
)

// Hooks are the events a notification handler can send.
var Hooks = []string{hooks.JobDone, hooks.JobFailed, hooks.ImportAfter, hooks.VerifyAfter}

// CheckHook reports an event a notification kind doesn't send, naming the
// kind: the per-user events carry users, and the others have nothing worth a
// message.
func CheckHook(kind, hook string) error {
	for _, h := range Hooks {
		if h == hook {
			return nil
		}
	}
	return fmt.Errorf("%s only sends %s, not %s", kind, strings.Join(Hooks, ", "), hook)
}

// Level is how a notice reads: good news, bad news, or neither.
type Level string

const (
	Info Level = "info"
	Good Level = "good"
	Bad  Level = "bad"
)

// Field is one labelled line of a notice.
type Field struct{ Label, Value string }

// Notice is a message about a job.
type Notice struct {
	Hook  string
	JobID string
	Level Level
	Title string
	// Fields are the counts, in the order they read best.
	Fields []Field
	// Footer says where the detail is.
	Footer string
}

// Text renders n as plain text, one line per field.
func (n Notice) Text() string {
	var b strings.Builder
	b.WriteString(n.Title)
	for _, f := range n.Fields {
		fmt.Fprintf(&b, "\n%s: %s", f.Label, f.Value)
	}
	if n.Footer != "" {
		b.WriteString("\n" + n.Footer)
	}
	return b.String()
}

// payload is the part of an envelope's data a notice reads.
type payload struct {
	// job events
	ID       string `json:"id"`
	State    string `json:"state"`
	FailedIn string `json:"failed_in"`
	Summary  *struct {
		DurationSeconds *int64 `json:"duration_seconds"`
		Exported        *int   `json:"exported"`
		Succeeded       *int   `json:"succeeded"`
		Failed          *int   `json:"failed"`
		Skipped         *int   `json:"skipped"`
		FollowUps       *struct {
			PasswordReset     int `json:"password_reset"`
			Reenrollment      int `json:"reenrollment"`
			RecoveryCodeRegen int `json:"recovery_code_regen"`
		} `json:"follow_ups"`
		Verify *struct {
			SourceCount int `json:"source_count"`
			TargetCount int `json:"target_count"`
			Missing     int `json:"missing"`
			Drift       int `json:"drift"`
		} `json:"verify"`
	} `json:"summary"`
	// import.after
	Report *connector.ImportReport `json:"report"`
	// verify.after
	Diff *connector.DiffReport `json:"diff"`
}

// From builds the notice of env, an event CheckHook accepts.
func From(env hooks.Envelope) (Notice, error) {
	if err := CheckHook("notice", env.Hook); err != nil {
		return Notice{}, err
	}
	b, err := json.Marshal(env.Data)
	if err != nil {
		return Notice{}, err
	}
	var p payload
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&p); err != nil {
		return Notice{}, fmt.Errorf("notice: reading %s: %w", env.Hook, err)
	}
	n := Notice{Hook: env.Hook, JobID: env.JobID}
	job := "A migration"
	if env.JobID != "" {
		job = "Migration job " + env.JobID
		n.Footer = fmt.Sprintf("Details: iamigrate job report %s", env.JobID)
	}
	switch env.Hook {
	case hooks.JobDone:
		n.Level, n.Title = Good, job+" is done"
		n.addSummary(p)
	case hooks.JobFailed:
		n.Level, n.Title = Bad, job+" failed"
		if p.FailedIn != "" {
			n.Fields = append(n.Fields, Field{"Failed while", p.FailedIn})
		}
		n.addSummary(p)
		if env.JobID != "" {
			n.Footer = fmt.Sprintf("Details: iamigrate job status %s", env.JobID)
		}
	case hooks.ImportAfter:
		n.Level, n.Title = Info, job+": import finished"
		if r := p.Report; r != nil {
			n.Level = levelOf(len(r.Failed))
			n.Fields = append(n.Fields,
				Field{"Succeeded", itoa(len(r.Succeeded))}, Field{"Failed", itoa(len(r.Failed))}, Field{"Skipped", itoa(len(r.Skipped))})
			n.Fields = append(n.Fields, followUps(len(r.RequiresPasswordReset), len(r.RequiresReenrollment), len(r.RequiresRecoveryCodeRegen))...)
		}
	case hooks.VerifyAfter:
		n.Level, n.Title = Info, job+": verification finished"
		if d := p.Diff; d != nil {
			n.Level = levelOf(len(d.MissingInTarget) + len(d.AttributeDrift))
			n.Fields = append(n.Fields,
				Field{"In the source", itoa(d.SourceCount)}, Field{"Found in the target", itoa(d.TargetCount)},
				Field{"Missing", itoa(len(d.MissingInTarget))}, Field{"With drift", itoa(len(d.AttributeDrift))})
		}
	}
	return n, nil
}

func (n *Notice) addSummary(p payload) {
	s := p.Summary
	if s == nil {
		return
	}
	if s.Exported != nil {
		n.Fields = append(n.Fields, Field{"Exported", itoa(*s.Exported)})
	}
	if s.Succeeded != nil {
		n.Fields = append(n.Fields, Field{"Succeeded", itoa(*s.Succeeded)}, Field{"Failed", itoa(deref(s.Failed))}, Field{"Skipped", itoa(deref(s.Skipped))})
		if n.Level == Good && deref(s.Failed) > 0 {
			n.Level = Bad
		}
	}
	if s.FollowUps != nil {
		n.Fields = append(n.Fields, followUps(s.FollowUps.PasswordReset, s.FollowUps.Reenrollment, s.FollowUps.RecoveryCodeRegen)...)
	}
	if v := s.Verify; v != nil {
		n.Fields = append(n.Fields, Field{"Verified", fmt.Sprintf("%d of %d found, %d missing, %d with drift", v.TargetCount, v.SourceCount, v.Missing, v.Drift)})
	}
	if s.DurationSeconds != nil {
		n.Fields = append(n.Fields, Field{"Duration", (time.Duration(*s.DurationSeconds) * time.Second).String()})
	}
}

func followUps(reset, reenroll, regen int) []Field {
	if reset+reenroll+regen == 0 {
		return nil
	}
	return []Field{{"Follow-ups", fmt.Sprintf("%d password reset, %d re-enrollment, %d recovery code regeneration", reset, reenroll, regen)}}
}

func levelOf(problems int) Level {
	if problems > 0 {
		return Bad
	}
	return Good
}

func deref(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func itoa(n int) string { return fmt.Sprint(n) }
