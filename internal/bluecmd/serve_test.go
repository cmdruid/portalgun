package bluecmd

import (
	"testing"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/grant"
)

// Proves SPEC §9 ("Proposed for phase L"): the names answer blue gives
// carries, for an unlisted name, the unlisted flag, and the answer
// validates (L-27).
func TestNamesAnswerCarriesUnlisted(t *testing.T) {
	o := blue.Overview{TunnelUp: true, Self: 900, Names: []blue.NameState{
		{Name: "a.example.test", Mode: grant.ModeLink, Port: 8080},
		{Name: "b.example.test", Mode: grant.ModeKey, Port: 8081, Door: true, HasOwner: true, OwnerUID: 1001},
	}}
	n := namesAnswer(o, 1001)
	if _, err := n.Marshal(); err != nil {
		t.Fatal(err)
	}
	if n.Names[0].Unlisted || !n.Names[1].Unlisted {
		t.Fatalf("names %+v", n.Names)
	}
	if got := namesAnswer(o, 1002); len(got.Names) != 1 || got.Names[0].Unlisted {
		t.Fatalf("another account's answer: %+v", got.Names)
	}
}
