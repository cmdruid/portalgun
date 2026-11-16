package registry

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// Proves SPEC §6 ("Proposed for phase M"): once a request of a machine has been approved, it is never approved again for that machine, also after the portal it made is closed; the memory goes when the machine is removed.
func TestApprovedRequestRemembered(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcard(wName, "blue1", &wAcct, nil, 0, 0, 10); err != nil {
		t.Fatal(err)
	}
	door := func() string { return randomLabel(t, names.DoorNameLen) + ".apps.example.test" }
	unl := grant.Request{ID: rid1, Socket: "other-api", Mode: grant.ModeLink, Account: otherAcct, Made: 9}
	named := grant.Request{ID: rid2, Name: "s.example.test", Port: 7100, Mode: grant.ModeLink, Account: wAcct, Made: 9}
	for _, q := range []grant.Request{unl, named} {
		if _, err := r.RememberRequest("blue1", q, true, 10); err != nil {
			t.Fatal(err)
		}
	}
	unlOpts := func(port int) NameOptions {
		o := fixedDoorOpts(port, grant.ModeLink, &otherAcct)
		o.RequestID, o.Approves = rid1, rid1
		return o
	}
	namedOpts := NameOptions{Mode: grant.ModeLink, Port: 7100, Account: &wAcct, Approves: rid2}
	first := door()
	if err := r.AddFixedWith(first, unlOpts(7000), 11); err != nil {
		t.Fatal(err)
	}
	if err := r.AddNameWith("s.example.test", "blue1", namedOpts, 11); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{first, "s.example.test"} {
		if err := r.RemoveName(n, 12); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{rid1, rid2} {
		if ok, err := r.HasRequest("blue1", id); err != nil || !ok {
			t.Errorf("%s after close: %v %v", id, ok, err)
		}
	}
	approvedAlready := func(err error) bool {
		return errors.Is(err, ErrExists) && strings.Contains(err.Error(), "the request was approved already")
	}
	if err := r.AddFixedWith(door(), unlOpts(7001), 13); !approvedAlready(err) {
		t.Errorf("unlisted again after close: %v", err)
	}
	if err := r.AddNameWith("s.example.test", "blue1", namedOpts, 13); !approvedAlready(err) {
		t.Errorf("named again after close: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): a request is marked approved only if the registry remembers it as listed.
	rid3 := strings.Repeat("0", 31) + "3"
	seenOnly := grant.Request{ID: rid3, Name: "t.example.test", Port: 7200, Mode: grant.ModeLink, Account: wAcct, Made: 9}
	if _, err := r.RememberRequest("blue1", seenOnly, false, 10); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{rid3, strings.Repeat("0", 31) + "4"} {
		o := NameOptions{Mode: grant.ModeLink, Port: 7200, Account: &wAcct, Approves: id}
		if err := r.AddNameWith("t.example.test", "blue1", o, 14); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", id, err)
		}
	}
	if err := CheckOptions(KindStatic, NameOptions{Mode: grant.ModeLink, Port: 7200, Approves: "abc"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad identifier: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): the admin can list every request identifier it remembers for a machine, ascending.
	if got, err := r.RememberedRequests("blue1"); err != nil || !slices.Equal(got, []string{rid1, rid2, rid3}) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := r.RememberedRequests("nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): removing a machine removes the memory of its approved requests.
	if err := r.RemoveName(wName, 15); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveBlue("blue1", 16); err != nil {
		t.Fatal(err)
	}
	addBlue(t, r, "blue1", "red1")
	if ok, err := r.HasRequest("blue1", rid1); err != nil || ok {
		t.Fatalf("%v %v", ok, err)
	}
	if got, err := r.RememberedRequests("blue1"); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}
