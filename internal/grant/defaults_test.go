package grant

import "testing"

// Proves SPEC §6 ("Proposed for phase O"): a grant is at most 512,000 bytes (O-11).
// Proves SPEC §10: a tunnel statement is at most 4 kB, a report at most 256 kB, and a pushed file at most 16 MB.
func TestSizeLimitsAreTheTable(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"grant", MaxGrant, 512_000},
		{"statement", MaxStatement, 4_000},
		{"report", MaxReport, 256_000},
		{"pushed file", MaxPushed, 16_000_000},
	} {
		if c.got != c.want {
			t.Errorf("%s limit is %d; the specification says %d", c.name, c.got, c.want)
		}
	}
}
