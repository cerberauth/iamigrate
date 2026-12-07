package importprep

// DeepMerge returns existing with incoming merged in: the keys of incoming
// win, and a key both hold as objects is merged in turn, so a metadata key
// the incoming user doesn't mention is kept. A nil value in incoming says
// nothing and leaves what existing has. Neither argument is changed.
//
// This is what `merge` means for the free-form parts of a user (traits,
// metadata, attributes); the rest of the definition is in the import docs.
func DeepMerge(existing, incoming map[string]any) map[string]any {
	out := make(map[string]any)
	for k, v := range existing {
		out[k] = v
	}
	for k, v := range incoming {
		if v == nil {
			continue
		}
		if in, ok := v.(map[string]any); ok {
			if ex, ok := out[k].(map[string]any); ok {
				out[k] = DeepMerge(ex, in)
				continue
			}
		}
		out[k] = v
	}
	return out
}
