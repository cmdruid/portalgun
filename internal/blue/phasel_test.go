package blue

import (
	"slices"
	"testing"

	"github.com/cmdruid/portalgun/internal/names"

	"github.com/cmdruid/portalgun/internal/grant"
)

func requestOf(name string, uid uint32) grant.Request {
	return grant.Request{ID: "0123456789abcdef0123456789abcdef", Name: name, Port: 8080, Mode: grant.ModeLink,
		Account: grant.Account{Name: "svc", UID: uid}, Made: 1}
}

// Proves SPEC §9 ("Proposed for phase L"), L-24: the pending requests a
// caller may see are its own, and all of them for root and blue's own
// account; an account with none sees an empty list, never another
// account's request.
func TestVisibleRequests(t *testing.T) {
	a, b := requestOf("a.example.test", 1001), requestOf("b.example.test", 1002)
	all := []grant.Request{a, b, requestOf("c.example.test", 1001)}
	for _, tc := range []struct {
		what   string
		caller uint32
		want   []string
	}{
		{"account A sees its own and never B's", 1001, []string{"a.example.test", "c.example.test"}},
		{"account B sees its own and never A's", 1002, []string{"b.example.test"}},
		{"root sees all", 0, []string{"a.example.test", "b.example.test", "c.example.test"}},
		{"blue's own account sees all", 900, []string{"a.example.test", "b.example.test", "c.example.test"}},
		{"an account with none gets an empty list", 1003, nil},
	} {
		got := visibleRequests(all, tc.caller, 900)
		if got == nil {
			t.Errorf("%s: nil, not empty", tc.what)
		}
		var names []string
		for _, q := range got {
			names = append(names, q.Name)
		}
		if !slices.Equal(names, tc.want) {
			t.Errorf("%s: %v; want %v", tc.what, names, tc.want)
		}
	}
	if got := visibleRequests(nil, 0, 900); got == nil || len(got) != 0 {
		t.Errorf("no requests: %v", got)
	}
}

// Proves SPEC §9 ("Proposed for phase L"), L-27: the zone blue offers is
// the zone it judges a request's name by: the tunnel's name without its
// first label "tunnel", and none for a tunnel name that is not tunnel.<zone>.
func TestRequestZone(t *testing.T) {
	for in, want := range map[string]string{
		"tunnel.example.test":    "example.test",
		"tunnel.eu.example.test": "eu.example.test",
		"other.example.test":     "",
		"tunnel.example.test.":   "",
	} {
		n, err := names.Parse(in)
		if err != nil {
			if want != "" {
				t.Errorf("%q does not parse", in)
			}
			continue
		}
		if got := requestZone(n); got != want {
			t.Errorf("requestZone(%q) = %q; want %q", in, got, want)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"), L-24 and L-27: blue lists a
// caller's own pending requests (MyRequests) by the account the kernel
// reported, and its overview carries the zone.
func TestMyRequestsAndZone(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	w.listen(8081, otherUID)
	if z := w.blue.Overview().Zone; z != "example.test" {
		t.Fatalf("zone %q", z)
	}
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != nil {
		t.Fatal(err)
	}
	if _, err := w.blue.Register(otherUID, mustName(t, "b2.example.test"), 8081, grant.ModeOpen); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		caller uint32
		want   []string
	}{
		{ownerUID, []string{"a.example.test"}},
		{otherUID, []string{"b2.example.test"}},
		{0, []string{"a.example.test", "b2.example.test"}},
		{selfUID, []string{"a.example.test", "b2.example.test"}},
		{1500, nil},
	} {
		var got []string
		for _, q := range w.blue.MyRequests(tc.caller) {
			got = append(got, q.Name)
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("caller %d: %v; want %v", tc.caller, got, tc.want)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"), L-25: a key just made carries the
// path of its name's route, which follows the key in the address.
func TestKeyMadeCarriesRoutePath(t *testing.T) {
	w := startKeys(t)
	for host, want := range map[string]string{keySock: sockRoute, keyPort: portRoute} {
		if m := w.newKey(t, host, 0, ""); m.Path != want || !grant.PlainPath(m.Path) {
			t.Errorf("%s: path %q; want %q", host, m.Path, want)
		}
	}
}
