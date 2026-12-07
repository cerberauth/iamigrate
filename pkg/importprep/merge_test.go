package importprep_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/stretchr/testify/require"
)

func TestDeepMergeKeepsWhatIncomingDoesntSayAndRecursesIntoObjects(t *testing.T) {
	existing := map[string]any{
		"plan": "free", "keep": 1,
		"prefs": map[string]any{"theme": "dark", "lang": "fr"},
		"tags":  []any{"a", "b"},
	}
	incoming := map[string]any{
		"plan": "pro", "new": true,
		"prefs": map[string]any{"theme": "light"},
		"tags":  []any{"c"},
		"nil":   nil,
	}
	got := importprep.DeepMerge(existing, incoming)
	require.Equal(t, map[string]any{
		"plan": "pro", "keep": 1, "new": true,
		"prefs": map[string]any{"theme": "light", "lang": "fr"},
		"tags":  []any{"c"},
	}, got)
	require.Equal(t, "free", existing["plan"], "the arguments are not changed")
	require.Equal(t, "dark", existing["prefs"].(map[string]any)["theme"])
	require.Equal(t, map[string]any{"a": 1}, importprep.DeepMerge(nil, map[string]any{"a": 1}))
	require.Equal(t, map[string]any{"a": 1}, importprep.DeepMerge(map[string]any{"a": 1}, nil))
}
