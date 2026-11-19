package registry

import (
	"errors"
	"reflect"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

const (
	setSockA = "/run/svc/a.sock"
	setSockB = "/run/svc/b.sock"
)

// setReg is wildReg with an active wildcard *.apps.example.test on blue1
// and, on blue1: an active restricted named portal r.example.test on socket
// A with a route, holding a key and a link; an active open named portal
// o.example.test on port 9000; a pending restricted portal p.example.test on
// port 9100; an unlisted portal under the wildcard on port 9200; and, on
// blue2, an open portal on socket B. The red's pending mark is cleared.
func setReg(t *testing.T) *Registry {
	t.Helper()
	r := wildReg(t)
	addBlue(t, r, "blue2", "red1")
	if err := r.AddWildcard(wName, "blue1", 10); err != nil {
		t.Fatal(err)
	}
	add := func(name, blue string, o NameOptions, activate bool) {
		t.Helper()
		if err := r.AddNameWith(name, blue, o, 10); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if activate {
			if err := r.ActivateName(name, 11); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("r.example.test", "blue1", NameOptions{Access: grant.AccessRestricted, Socket: setSockA, Route: &grant.Route{Path: "/", Methods: []string{"GET"}, MaxBody: 10}}, true)
	add("o.example.test", "blue1", NameOptions{Access: grant.AccessOpen, Port: 9000}, true)
	add("p.example.test", "blue1", NameOptions{Access: grant.AccessRestricted, Port: 9100}, false)
	add("b.example.test", "blue2", NameOptions{Access: grant.AccessOpen, Socket: setSockB}, true)
	if err := r.ActivateName(wName, 11); err != nil {
		t.Fatal(err)
	}
	if err := r.AddFixedWith(setUnlisted, NameOptions{Access: grant.AccessRestricted, Port: 9200, Unlisted: true}, 12); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Credential{credKey(t, "r.example.test", credID('1')), credLink(t, "r.example.test", credID('2'))} {
		if err := r.AddCredential(c); err != nil {
			t.Fatal(err)
		}
	}
	clearPending(t, r, "red1")
	return r
}

const setUnlisted = "abcdefghijklmnopqrstuvwxyz.apps.example.test"

// optionsOf is the options a name holds.
func optionsOf(n Name) NameOptions {
	return NameOptions{Access: n.Access, Port: n.Port, Socket: n.Socket, Route: n.Route, Unlisted: n.Unlisted}
}

// Proves SPEC §6 ("Proposed for phase P"): SetOptions changes only the destination and the route of a named, unlisted or pending portal, keeping its name, access, unlisted mark, state, keys and links with their since, and history; an active portal's change makes its gateway pending, a pending one's does not (P-B1, P-B7, P-B8).
func TestSetOptions(t *testing.T) {
	rows := []struct {
		proof   string
		name    string
		edit    func(o *NameOptions)
		pending bool
	}{
		// Proves SPEC §6 ("Proposed for phase P"): a named portal's destination changes from a socket to another socket (P-B1).
		{"socket to socket", "r.example.test", func(o *NameOptions) { o.Socket = "/run/svc/c.sock" }, true},
		// Proves SPEC §6 ("Proposed for phase P"): a named portal's destination changes from a socket to a port, its route kept (P-B1).
		{"socket to port", "r.example.test", func(o *NameOptions) { o.Socket, o.Port = "", 9300 }, true},
		// Proves SPEC §6 ("Proposed for phase P"): a portal's route changes, its methods stored ascending (P-B1, P-B3).
		{"route changed", "r.example.test", func(o *NameOptions) {
			o.Route = &grant.Route{Path: "/api", Methods: []string{"POST", "GET"}, MaxBody: 5}
		}, true},
		// Proves SPEC §6 ("Proposed for phase P"): a portal's route is removed (P-B3).
		{"route removed", "r.example.test", func(o *NameOptions) { o.Route = nil }, true},
		// Proves SPEC §6 ("Proposed for phase P"): an open portal gains a route (P-B1).
		{"open gains a route", "o.example.test", func(o *NameOptions) { o.Route = &grant.Route{Path: "/", Methods: []string{"GET"}} }, true},
		// Proves SPEC §6 ("Proposed for phase P"): a pending portal changes without making its gateway pending (P-B7).
		{"pending", "p.example.test", func(o *NameOptions) { o.Port = 9101 }, false},
		// Proves SPEC §6 ("Proposed for phase P"): an unlisted portal under a wildcard changes, still unlisted (P-B1).
		{"unlisted", setUnlisted, func(o *NameOptions) { o.Port = 9201 }, true},
	}
	for _, row := range rows {
		t.Run(row.proof, func(t *testing.T) {
			r := setReg(t)
			was, err := r.GetName(row.name)
			if err != nil {
				t.Fatal(err)
			}
			hist, _ := r.History(row.name)
			creds, _ := r.Credentials(was.Blue)
			o := optionsOf(was)
			row.edit(&o)
			changed, err := r.SetOptions(row.name, o, 50)
			if err != nil || !changed {
				t.Fatalf("%v %v", changed, err)
			}
			got, err := r.GetName(row.name)
			if err != nil {
				t.Fatal(err)
			}
			want := withOptions(was, o)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v\nwant %+v", got, want)
			}
			if got.Name != was.Name || got.Access != was.Access || got.Unlisted != was.Unlisted || got.State != was.State ||
				got.Kind != was.Kind || got.Added != was.Added || got.Blue != was.Blue {
				t.Fatalf("a kept value changed: %+v", got)
			}
			if h, _ := r.History(row.name); !reflect.DeepEqual(h, hist) {
				t.Fatalf("history: %+v", h)
			}
			if c, _ := r.Credentials(was.Blue); !reflect.DeepEqual(c, creds) {
				t.Fatalf("credentials: %+v", c)
			}
			if p := pending(t, r, "red1"); p != row.pending {
				t.Fatalf("pending %v", p)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase P"): options equal to the ones held change nothing and leave the gateway as it was; methods in another order are the same route (P-B6).
func TestSetOptionsUnchanged(t *testing.T) {
	r := setReg(t)
	was, _ := r.GetName("r.example.test")
	o := optionsOf(was)
	changed, err := r.SetOptions("r.example.test", o, 50)
	if err != nil || changed {
		t.Fatalf("%v %v", changed, err)
	}
	if pending(t, r, "red1") {
		t.Fatal("the gateway is pending")
	}
	if got, _ := r.GetName("r.example.test"); !reflect.DeepEqual(got, was) {
		t.Fatalf("%+v", got)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): SetOptions refuses a machine's wildcard, a name not registered, options of a portal that are not valid, and another access or unlisted mark (P-B1, P-B4).
func TestSetOptionsRefusals(t *testing.T) {
	r := setReg(t)
	rest, _ := r.GetName("r.example.test")
	ro := optionsOf(rest)
	with := func(edit func(o *NameOptions)) NameOptions { o := ro; edit(&o); return o }
	rows := []struct {
		proof string
		name  string
		o     NameOptions
		want  error
	}{
		// Proves SPEC §6 ("Proposed for phase P"): a machine's wildcard has no destination to change (P-B4).
		{"wildcard", wName, NameOptions{Access: grant.AccessOpen, Port: 9000}, ErrInvalid},
		{"not registered", "x.example.test", ro, ErrNotFound},
		// Proves SPEC §6 ("Proposed for phase P"): set keeps the access: another one is refused (P-B1).
		{"another access", "r.example.test", with(func(o *NameOptions) { o.Access = grant.AccessOpen }), ErrInvalid},
		// Proves SPEC §6 ("Proposed for phase P"): set keeps the unlisted mark (P-B1).
		{"unlisted mark", setUnlisted, NameOptions{Access: grant.AccessRestricted, Port: 9200}, ErrInvalid},
		{"bad port", "r.example.test", with(func(o *NameOptions) { o.Socket, o.Port = "", 70000 }), ErrInvalid},
		{"bad route", "r.example.test", with(func(o *NameOptions) { o.Route = &grant.Route{Path: "/", Methods: []string{"TRACE"}} }), ErrInvalid},
	}
	for _, row := range rows {
		t.Run(row.proof, func(t *testing.T) {
			if _, err := r.SetOptions(row.name, row.o, 50); !errors.Is(err, row.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
	if pending(t, r, "red1") {
		t.Fatal("a refusal made the gateway pending")
	}
	if got, _ := r.GetName("r.example.test"); !reflect.DeepEqual(got, rest) {
		t.Fatalf("a refusal changed the portal: %+v", got)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a new destination is judged by the shared-destination rule against every other portal of the machine, the portal itself excluded: a restricted portal may not move to an open one's destination, an open one may not move to a restricted one's, a portal may stay on its own destination while its route changes, and another machine's portals are not compared (P-B5).
func TestSetOptionsSharedDestination(t *testing.T) {
	r := setReg(t)
	set := func(name string, edit func(o *NameOptions)) error {
		n, err := r.GetName(name)
		if err != nil {
			t.Fatal(err)
		}
		o := optionsOf(n)
		edit(&o)
		_, err = r.SetOptions(name, o, 50)
		return err
	}
	// Restricted onto open.
	if err := set("r.example.test", func(o *NameOptions) { o.Socket, o.Port = "", 9000 }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("restricted onto open: %v", err)
	}
	// Open onto restricted.
	if err := set("o.example.test", func(o *NameOptions) { o.Port, o.Socket = 0, setSockA }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("open onto restricted: %v", err)
	}
	// Open onto a pending restricted one.
	if err := set("o.example.test", func(o *NameOptions) { o.Port = 9100 }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("open onto pending restricted: %v", err)
	}
	// Restricted onto restricted is allowed.
	if err := set("p.example.test", func(o *NameOptions) { o.Port, o.Socket = 0, setSockA }); err != nil {
		t.Fatalf("restricted onto restricted: %v", err)
	}
	// Itself excluded: an open portal keeps its port while its route changes,
	// and a restricted one its socket.
	if err := set("o.example.test", func(o *NameOptions) { o.Route = &grant.Route{Path: "/", Methods: []string{"GET"}} }); err != nil {
		t.Fatalf("itself: %v", err)
	}
	if err := set("r.example.test", func(o *NameOptions) { o.Route = nil }); err != nil {
		t.Fatalf("itself, restricted: %v", err)
	}
	// Another machine's open socket is not compared.
	if err := set("r.example.test", func(o *NameOptions) { o.Socket = setSockB }); err != nil {
		t.Fatalf("another machine's destination: %v", err)
	}
}
