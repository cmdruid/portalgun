package blue

import (
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Proves SPEC §6 ("Proposed for phase M"): the id of the request an
// unlisted portal was granted from is shown to its owner, root and blue's
// own account, to nobody else; pending requests carry their id, socket and
// route, each account's own (all of them for root and blue's own account).
func TestRequestIDVisibility(t *testing.T) {
	const self = 900
	s := NameState{HasOwner: true, OwnerUID: otherUID, Request: strings.Repeat("a", 32)}
	for _, tc := range []struct {
		caller uint32
		s      NameState
		shown  bool
	}{
		// Proves SPEC §6 ("Proposed for phase M"): the owner sees the id.
		{otherUID, s, true},
		// Proves SPEC §6 ("Proposed for phase M"): root and blue's own account see the id.
		{0, s, true},
		{self, s, true},
		// Proves SPEC §6 ("Proposed for phase M"): another account, the wildcard's among them, does not.
		{ownerUID, s, false},
		// Proves SPEC §6 ("Proposed for phase M"): an entry with no owner shows its id to root and self alone.
		{otherUID, NameState{Request: s.Request}, false},
	} {
		want := ""
		if tc.shown {
			want = tc.s.Request
		}
		if got := tc.s.RequestFor(tc.caller, self); got != want {
			t.Errorf("caller %d, %+v: %q; want %q", tc.caller, tc.s, got, want)
		}
	}

	w := startWildRequests(t)
	w.listen(8081, otherUID)
	id, err := w.blue.Ask(otherUID, AskSpec{Port: 8081, Mode: grant.ModeKey, Route: askRoute()})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		caller uint32
		n      int
	}{{otherUID, 1}, {0, 1}, {selfUID, 1}, {ownerUID, 0}} {
		l := w.blue.MyRequests(tc.caller)
		if len(l) != tc.n || (tc.n == 1 && (l[0].ID != id || l[0].Route == nil || l[0].Port != 8081)) {
			t.Errorf("pending for %d: %+v", tc.caller, l)
		}
	}
	e := doorEntry(grant.ModeKey, 8081, &doorAcct)
	e.Request = id
	w.sendAccepted(t, []grant.Entry{static(linkHost, grant.ModeLink, 8080), e}, asFormat(&wildAcct))
	o := w.blue.Overview()
	i := slices.IndexFunc(o.Names, func(n NameState) bool { return n.Name == doorFixed })
	if i < 0 || o.Names[i].RequestFor(otherUID, o.Self) != id || o.Names[i].RequestFor(ownerUID, o.Self) != "" {
		t.Fatalf("the overview's unlisted portal: %+v", o.Names)
	}
}
