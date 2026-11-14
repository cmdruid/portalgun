package grant

import "testing"

// Proves SPEC §6 ("Proposed for phase K": `mode` is one of four texts, and
// no other spelling is valid): each mode's ways in, and that `key,link` and
// other spellings are no mode.
func TestModeWaysIn(t *testing.T) {
	for _, tc := range []struct {
		m                           Mode
		known, link, key, protected bool
	}{
		{ModeOpen, true, false, false, false},
		{ModeLink, true, true, false, true},
		{ModeKey, true, false, true, true},
		{ModeLinkKey, true, true, true, true},
		{"key,link", false, false, false, false},
		{"link, key", false, false, false, false},
		{"", false, false, false, false},
		{"Link", false, false, false, false},
	} {
		if tc.m.Known() != tc.known || tc.m.HasLink() != tc.link || tc.m.HasKey() != tc.key || tc.m.Protected() != tc.protected {
			t.Errorf("%q: known %v link %v key %v protected %v", tc.m, tc.m.Known(), tc.m.HasLink(), tc.m.HasKey(), tc.m.Protected())
		}
	}
}
