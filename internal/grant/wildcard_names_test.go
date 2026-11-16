package grant

import "testing"

// Proves SPEC §8: a wildcard with no entries is accepted.
func TestGrantWildcardEdgesAccepted(t *testing.T) {
	rows := []struct {
		name   string
		mutate func(g *Grant)
	}{
		{"wildcard with no entries", func(g *Grant) { g.Entries = []Entry{} }},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			g := validGrant(t)
			r.mutate(g)
			p, err := g.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseGrant(p); err != nil {
				t.Fatal(err)
			}
		})
	}
}
