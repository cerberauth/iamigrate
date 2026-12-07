// Package exportrecord applies the export.record strategy to the raw
// records a source returns, before they are mapped to CMF: a handler sees
// each record and answers keep, drop (with a reason, recorded in the
// export's manifest) or replace (with a fixed record).
//
// The flatfile source has its own, since its records are rows of strings.
// The sources of the Kratos, Keycloak, Firebase and Auth0 kinds share this
// one: their records are structs with JSON tags, keyed by their native ID.
//
// Credentials in a raw record (password hashes, MFA secrets) are not sent
// to the handler: the source names the top-level fields that hold them, they
// are removed before the record is sent, and they are put back on a record
// the handler replaces (unless the replacement sets them itself), like
// export.user does.
package exportrecord

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/strategy"
)

// Filter applies export.record to the records of one export. Build one per
// export, so the batches the handler gets are numbered in order across the
// whole export and their event IDs are the same on every run.
type Filter struct {
	set *strategy.Set
	// strip are the top-level fields never sent to the handler.
	strip []string
}

// New returns the Filter of mapping m, or nil when it delegates export.record
// to no handler, which Apply handles. strip lists the top-level JSON fields of
// the source's records that hold credentials.
func New(ctx context.Context, m mapping.Mapping, strip ...string) (*Filter, error) {
	if m.Strategies[strategy.ExportRecord].Handler == "" {
		return nil, nil
	}
	set, err := strategy.New(strategy.Only(m, strategy.ExportRecord), hooks.FromContext(ctx))
	if err != nil {
		return nil, err
	}
	return &Filter{set: set, strip: strip}, nil
}

// Apply sends recs, keyed by key (the record's native ID), through the
// handler and returns the records to go on with, in order, and those it
// dropped. With a nil Filter every record is kept.
func Apply[T any](ctx context.Context, f *Filter, recs []T, key func(T) string) (kept []T, dropped []connector.SkippedRecord, err error) {
	if f == nil || len(recs) == 0 {
		return recs, nil, nil
	}
	items := make([]hooks.Item, len(recs))
	originals := make([]map[string]json.RawMessage, len(recs))
	for i, r := range recs {
		b, err := json.Marshal(r)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: encoding record %q: %w", strategy.ExportRecord, key(r), err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(b, &fields); err != nil {
			return nil, nil, fmt.Errorf("%s: record %q is not an object: %w", strategy.ExportRecord, key(r), err)
		}
		originals[i] = fields
		sent := make(map[string]json.RawMessage, len(fields))
		for k, v := range fields {
			sent[k] = v
		}
		for _, k := range f.strip {
			delete(sent, k)
		}
		items[i] = hooks.Item{Key: key(r), Data: map[string]any{"record": sent}}
	}
	res, err := f.set.Resolve(ctx, strategy.ExportRecord, items)
	if err != nil {
		return nil, nil, err
	}
	if res == nil {
		// the handler failed and its on_failure is ignore: the built-in
		// behavior is to keep everything
		return recs, nil, nil
	}
	for i, r := range recs {
		k := key(r)
		var a struct {
			Action string          `json:"action"`
			Reason string          `json:"reason"`
			Record json.RawMessage `json:"record"`
		}
		if err := strategy.Decode(strategy.ExportRecord, k, res[k], &a); err != nil {
			return nil, nil, err
		}
		switch a.Action {
		case "", strategy.ActionKeep:
			kept = append(kept, r)
		case strategy.ActionReplace:
			rep, err := replace[T](originals[i], a.Record, f.strip)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %s: %w", strategy.ExportRecord, k, err)
			}
			kept = append(kept, rep)
		case strategy.ActionDrop:
			reason := a.Reason
			if reason == "" {
				reason = "dropped by the " + strategy.ExportRecord + " hook"
			}
			dropped = append(dropped, connector.SkippedRecord{SourceID: k, Reason: reason})
		default:
			return nil, nil, fmt.Errorf("%s: %s: unknown action %q (keep, drop or replace)", strategy.ExportRecord, k, a.Action)
		}
	}
	return kept, dropped, nil
}

// replace decodes the handler's replacement record, with the credential
// fields of the original put back where it doesn't set them.
func replace[T any](original map[string]json.RawMessage, raw json.RawMessage, strip []string) (T, error) {
	var zero T
	if len(raw) == 0 || string(raw) == "null" {
		return zero, fmt.Errorf("replace needs a record")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return zero, fmt.Errorf("the replacement is not an object: %w", err)
	}
	for _, k := range strip {
		if _, set := fields[k]; !set {
			if v, ok := original[k]; ok {
				fields[k] = v
			}
		}
	}
	b, err := json.Marshal(fields)
	if err != nil {
		return zero, err
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		return zero, fmt.Errorf("the replacement doesn't fit the source's record: %w", err)
	}
	return out, nil
}
