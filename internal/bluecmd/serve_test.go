package bluecmd

import (
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/grant"
	pending "github.com/cmdruid/portalgun/internal/request"
)

// Proves SPEC §9 ("Proposed for phase L"): the names answer blue gives
// carries the zone and, for an unlisted name, the unlisted flag, and the
// answer validates (L-27).
func TestNamesAnswerCarriesZoneAndUnlisted(t *testing.T) {
	o := blue.Overview{TunnelUp: true, Self: 900, Zone: "example.test", Names: []blue.NameState{
		{Name: "a.example.test", Mode: grant.ModeLink, Port: 8080},
		{Name: "b.example.test", Mode: grant.ModeKey, Port: 8081, Door: true, HasOwner: true, OwnerUID: 1001},
	}}
	n := namesAnswer(o, 1001)
	if _, err := n.Marshal(); err != nil {
		t.Fatal(err)
	}
	if n.Zone != "example.test" || n.Names[0].Unlisted || !n.Names[1].Unlisted {
		t.Fatalf("zone %q, names %+v", n.Zone, n.Names)
	}
	if got := namesAnswer(o, 1002); len(got.Names) != 1 || got.Names[0].Unlisted {
		t.Fatalf("another account's answer: %+v", got.Names)
	}
}

// The names answer carries the request identifier of a portal granted from
// a request only to the accounts RequestFor admits.
func TestNamesAnswerRequestOnlyToItsOwner(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	o := blue.Overview{TunnelUp: true, Self: 900, Zone: "example.test", Names: []blue.NameState{
		// A name every account sees, carrying an id as a hostile or mistaken
		// grant could: the field is still shown only to its owner.
		{Name: "a.example.test", Mode: grant.ModeLink, Port: 8080, HasOwner: true, OwnerUID: 1001, Request: id},
		{Name: "b.example.test", Mode: grant.ModeKey, Socket: "alice-api", Door: true, HasOwner: true, OwnerUID: 1001, Request: id},
	}}
	for _, c := range []struct {
		caller uint32
		want   string
		names  int
	}{
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal's request id is shown to its owner.
		{1001, id, 2},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal's request id is shown to root.
		{0, id, 2},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal's request id is shown to blue's own account.
		{900, id, 2},
		// Proves SPEC §6 ("Proposed for phase M"): another account is never shown a portal's request id.
		{1002, "", 1},
	} {
		n := namesAnswer(o, c.caller)
		if _, err := n.Marshal(); err != nil {
			t.Fatal(err)
		}
		if len(n.Names) != c.names {
			t.Fatalf("caller %d: %d names, want %d", c.caller, len(n.Names), c.names)
		}
		for _, e := range n.Names {
			if e.Request != c.want {
				t.Errorf("caller %d, %s: request %q, want %q", c.caller, e.Name, e.Request, c.want)
			}
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the pending answer lists the
// requests ascending by name, each lapsing a lapse after it was made, and
// an empty list is [] (L-24).
func TestPendingAnswerFromRequests(t *testing.T) {
	qs := []grant.Request{
		{ID: "0123456789abcdef0123456789abcdef", Name: "b.example.test", Port: 8081, Mode: grant.ModeOpen, Made: 1_800_000_000},
		{ID: "1123456789abcdef0123456789abcdef", Name: "a.example.test", Port: 8080, Mode: grant.ModeLink, Made: 1_800_000_100},
	}
	p := pendingAnswer(qs)
	if _, err := p.Marshal(); err != nil {
		t.Fatal(err)
	}
	lapse := int64(pending.Lapse / time.Second)
	if len(p.Requests) != 2 || p.Requests[0].Name != "a.example.test" || p.Requests[0].Expires != 1_800_000_100+lapse ||
		p.Requests[1].Name != "b.example.test" || p.Requests[1].Mode != "open" {
		t.Fatalf("%+v", p.Requests)
	}
	if e := pendingAnswer(nil); e.Requests == nil || len(e.Requests) != 0 {
		t.Fatal("an empty answer is not an empty list")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the pending answer carries each
// request's identifier, socket and route, and lists them ascending by
// (name, identifier), an unlisted request first.
func TestPendingAnswerCarriesTheNewFields(t *testing.T) {
	route := &grant.Route{Path: "/hook", Methods: []string{"GET"}, MaxBody: 5}
	qs := []grant.Request{
		{ID: "2123456789abcdef0123456789abcdef", Name: "", Socket: "notes", Mode: grant.ModeKey, Route: route, Made: 1_800_000_000},
		{ID: "1123456789abcdef0123456789abcdef", Name: "", Port: 8080, Mode: grant.ModeLink, Made: 1_800_000_000},
	}
	p := pendingAnswer(qs)
	if _, err := p.Marshal(); err != nil {
		t.Fatal(err)
	}
	if len(p.Requests) != 2 || p.Requests[0].ID[0] != '1' || p.Requests[1].Socket != "notes" || p.Requests[1].Route != route {
		t.Fatalf("%+v", p.Requests)
	}
}
