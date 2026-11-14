package grant

import (
	"testing"

	"github.com/cmdruid/portalgun/internal/names"
)

func TestLookup(t *testing.T) {
	g := &Grant{
		Wildcard: "hive",
		Entries: []Entry{
			{Kind: KindStatic, Name: "app.example.test", Mode: ModeOpen, Port: 3000},
			{Kind: KindFixed, Name: "grafana.hive.example.test", Mode: ModeOpen, Port: 3001},
			{Kind: KindRandom, Names: []string{"amberotterk7m2xyz.hive.example.test"}, FirstPort: 20000, LastPort: 20010},
		},
	}
	rows := []struct {
		name string
		kind EntryKind
		ok   bool
	}{
		// Proves SPEC §5: a static name is served by the entry that names it.
		{"app.example.test", KindStatic, true},
		// Proves SPEC §5: a fixed name under the wildcard is served by its entry.
		{"grafana.hive.example.test", KindFixed, true},
		// Proves SPEC §5: a random name in the list is served.
		{"amberotterk7m2xyz.hive.example.test", KindRandom, true},
		// Proves SPEC §5: a name under the wildcard that was not provisioned is refused.
		{"other.hive.example.test", "", false},
		// Proves SPEC §5: a deeper name is not served.
		{"a.grafana.hive.example.test", "", false},
		// Proves SPEC §5: the wildcard's own label is not a name.
		{"hive.example.test", "", false},
		// Proves SPEC §5: a name nobody holds is refused.
		{"nobody.example.test", "", false},
		// Proves SPEC §5: a name is matched whole, not by its ending.
		{"xapp.example.test", "", false},
	}
	for _, r := range rows {
		n, err := names.Parse(r.name)
		if err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		e, ok := g.Lookup(n)
		if ok != r.ok || (ok && e.Kind != r.kind) {
			t.Errorf("Lookup(%s) = %v, %v; want kind %q, %v", r.name, e, ok, r.kind, r.ok)
		}
	}
	// Proves SPEC §5: no grant and no name cover nothing.
	if _, ok := (*Grant)(nil).Lookup(names.Name{}); ok {
		t.Error("a nil grant covered the zero name")
	}
	if _, ok := g.Lookup(names.Name{}); ok {
		t.Error("the zero name was covered")
	}
}
