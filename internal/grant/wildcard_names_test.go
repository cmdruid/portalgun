package grant

import (
	"fmt"
	"testing"
)

// manyRandom returns n random names under the wildcard "w", in ascending
// order.
func manyRandom(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%c%c.w.example.test", "aaaaaaaaaaaaaa", 'a'+byte(i/26), 'a'+byte(i%26))
	}
	return out
}

// Proves SPEC §8: a wildcard's limits are accepted at their edge: 256 random
// names, a block of 1024 ports, a block from 1024 and one ending at 65535,
// and a block next to the ports other entries lead to.
func TestGrantWildcardEdgesAccepted(t *testing.T) {
	rows := []struct {
		name   string
		mutate func(g *Grant)
	}{
		{"256 random names", func(g *Grant) { g.Entries[4].Names = manyRandom(256) }},
		{"block of 1024", func(g *Grant) { g.Entries[4].FirstPort, g.Entries[4].LastPort = 20000, 21023 }},
		{"block from 1024", func(g *Grant) { g.Entries[4].FirstPort, g.Entries[4].LastPort = 1024, 2047 }},
		{"block to 65535", func(g *Grant) { g.Entries[4].FirstPort, g.Entries[4].LastPort = 64512, 65535 }},
		{"block of one port", func(g *Grant) { g.Entries[4].FirstPort, g.Entries[4].LastPort = 65535, 65535 }},
		{"block beside the ports of others", func(g *Grant) {
			g.Entries[0].Port, g.Entries[1].Port = 20011, 19999
		}},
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

// Proves SPEC §8: the account that owns an entry is the entry's own for a
// static name and the wildcard's for a fixed or random one.
func TestOwner(t *testing.T) {
	g := validGrant(t)
	rows := []struct {
		name string
		e    *Entry
		want *Account
	}{
		{"static with account", &g.Entries[1], g.Entries[1].Account},
		{"static without account", &g.Entries[3], nil},
		{"fixed", &g.Entries[0], g.WildcardAccount},
		{"another fixed", &g.Entries[2], g.WildcardAccount},
		{"random", &g.Entries[4], g.WildcardAccount},
		{"no entry", nil, nil},
		{"unknown kind", &Entry{Kind: "weird"}, nil},
	}
	for _, r := range rows {
		if got := g.Owner(r.e); got != r.want {
			t.Errorf("%s: got %v, want %v", r.name, got, r.want)
		}
	}
	if g.Entries[1].Account == nil || g.Entries[3].Account != nil {
		t.Fatal("fixture changed")
	}
	var none *Grant
	if none.Owner(&g.Entries[1]) != nil {
		t.Error("a nil grant has an owner")
	}
}

// Proves SPEC §8: the wildcard's account is part of the signed payload and
// reads back whole.
func TestWildcardAccountRoundTrip(t *testing.T) {
	g := validGrant(t)
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseGrant(p)
	if err != nil {
		t.Fatal(err)
	}
	if back.WildcardAccount == nil || *back.WildcardAccount != *g.WildcardAccount {
		t.Fatal("wildcard account lost")
	}
}
