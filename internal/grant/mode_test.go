package grant

import "testing"

// Proves SPEC §6 ("Proposed for phase O"): a portal is open or restricted,
// spelled "open" and "restricted", and no other text is an access.
func TestAccessWords(t *testing.T) {
	for _, tc := range []struct {
		a                 Access
		known, restricted bool
	}{
		{AccessOpen, true, false},
		{AccessRestricted, true, true},
		{"link", false, false},
		{"key", false, false},
		{"link,key", false, false},
		{"public", false, false},
		{"Restricted", false, false},
		{"restricted ", false, false},
		{"", false, false},
	} {
		if tc.a.Known() != tc.known || tc.a.Restricted() != tc.restricted {
			t.Errorf("%q: known %v restricted %v", tc.a, tc.a.Known(), tc.a.Restricted())
		}
	}
	if AccessOpen != "open" || AccessRestricted != "restricted" {
		t.Fatal("the wire values changed")
	}
}
