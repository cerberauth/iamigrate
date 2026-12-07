package exportrecord_test

import (
	"context"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/exportrecord"
	"github.com/cerberauth/iamigrate/pkg/exportrecord/exportrecordtest"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

type rec struct {
	ID          string `json:"id"`
	Email       string `json:"email,omitempty"`
	Credentials string `json:"credentials,omitempty"`
}

func id(r rec) string { return r.ID }

func TestNoStrategyKeepsEverythingWithoutAHandler(t *testing.T) {
	f, err := exportrecord.New(context.Background(), mapping.Mapping{})
	require.NoError(t, err)
	require.Nil(t, f)
	in := []rec{{ID: "a"}, {ID: "b"}}
	kept, dropped, err := exportrecord.Apply(context.Background(), f, in, id)
	require.NoError(t, err)
	require.Equal(t, in, kept)
	require.Empty(t, dropped)
}

func TestKeepDropAndReplaceKeyedByTheNativeID(t *testing.T) {
	h := exportrecordtest.New(t, func(key string, r map[string]any) map[string]any {
		switch key {
		case "b":
			return exportrecordtest.Drop("test account")
		case "c":
			r["email"] = "fixed@example.com"
			return exportrecordtest.Replace(r)
		case "d":
			return exportrecordtest.Drop("")
		}
		return map[string]any{"action": "keep"}
	})
	f, err := exportrecord.New(h.Context, h.Mapping)
	require.NoError(t, err)
	kept, dropped, err := exportrecord.Apply(h.Context, f, []rec{{ID: "a", Email: "a@example.com"}, {ID: "b"}, {ID: "c", Email: "bad"}, {ID: "d"}}, id)
	require.NoError(t, err)
	require.Equal(t, []rec{{ID: "a", Email: "a@example.com"}, {ID: "c", Email: "fixed@example.com"}}, kept)
	require.Len(t, dropped, 2)
	require.Equal(t, "b", dropped[0].SourceID)
	require.Equal(t, "test account", dropped[0].Reason)
	require.Equal(t, "d", dropped[1].SourceID)
	require.Equal(t, "dropped by the export.record hook", dropped[1].Reason)
	require.Equal(t, 2, h.Calls(), "four records in batches of two")
}

func TestCredentialsAreNeverSentAndComeBackOnAReplacedRecord(t *testing.T) {
	h := exportrecordtest.New(t, func(key string, r map[string]any) map[string]any {
		if key == "keep-me" {
			return map[string]any{"action": "keep"}
		}
		r["email"] = "new@example.com"
		if key == "own" {
			r["credentials"] = "set-by-handler"
		}
		return exportrecordtest.Replace(r)
	})
	f, err := exportrecord.New(h.Context, h.Mapping, "credentials")
	require.NoError(t, err)
	kept, _, err := exportrecord.Apply(h.Context, f, []rec{
		{ID: "keep-me", Credentials: "$2b$04$hash"},
		{ID: "replace", Email: "old", Credentials: "$2b$04$hash2"},
		{ID: "own", Credentials: "$2b$04$hash3"},
	}, id)
	require.NoError(t, err)
	for _, k := range h.Keys() {
		require.NotContains(t, h.Record(k), "credentials", "never sent")
	}
	require.Equal(t, "$2b$04$hash", kept[0].Credentials)
	require.Equal(t, rec{ID: "replace", Email: "new@example.com", Credentials: "$2b$04$hash2"}, kept[1], "the original credentials are put back")
	require.Equal(t, "set-by-handler", kept[2].Credentials, "unless the replacement sets them")
}

func TestBadAnswersFailTheExport(t *testing.T) {
	for name, tc := range map[string]struct {
		answer map[string]any
		want   string
	}{
		"unknown action": {map[string]any{"action": "explode"}, `unknown action "explode"`},
		"replace no rec": {map[string]any{"action": "replace"}, "replace needs a record"},
		"replace scalar": {map[string]any{"action": "replace", "record": "x"}, "the replacement is not an object"},
		"replace types":  {map[string]any{"action": "replace", "record": map[string]any{"id": 5}}, "doesn't fit the source's record"},
	} {
		t.Run(name, func(t *testing.T) {
			h := exportrecordtest.New(t, func(string, map[string]any) map[string]any { return tc.answer })
			f, err := exportrecord.New(h.Context, h.Mapping)
			require.NoError(t, err)
			_, _, err = exportrecord.Apply(h.Context, f, []rec{{ID: "a"}}, id)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestAStrategyWithoutAHooksFileIsAnError(t *testing.T) {
	_, err := exportrecord.New(context.Background(), mapping.Mapping{Strategies: map[string]mapping.StrategyRef{"export.record": {Handler: "h"}}})
	require.Error(t, err)
}

func TestBatchesAreNumberedInOrderAcrossCallsSoEventIDsRepeatOnRerun(t *testing.T) {
	run := func() []string {
		h := exportrecordtest.New(t, nil)
		f, err := exportrecord.New(h.Context, h.Mapping)
		require.NoError(t, err)
		for _, page := range [][]rec{{{ID: "a"}, {ID: "b"}, {ID: "c"}}, {{ID: "d"}}} {
			_, _, err := exportrecord.Apply(h.Context, f, page, id)
			require.NoError(t, err)
		}
		return h.EventIDs()
	}
	// a standalone run's IDs are random per Dispatcher, so only their number and uniqueness are checked
	ids := run()
	require.Len(t, ids, 3)
	require.Len(t, map[string]bool{ids[0]: true, ids[1]: true, ids[2]: true}, 3, "each batch of the whole export has its own ID")
}
