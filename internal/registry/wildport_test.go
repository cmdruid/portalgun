package registry

import (
	"errors"
	"fmt"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

const (
	wpName = "*.sites.example.test"
	wpSock = "/run/router/http.sock"
)

var wpOpen = NameOptions{Access: grant.AccessOpen, Socket: wpSock}

// addSocketsOnly registers a machine whose pairing string said it was set up
// without --allow-ports.
func addSocketsOnly(t *testing.T, r *Registry, name, red string) {
	t.Helper()
	p := newPair(t)
	p.AllowPorts = false
	if err := r.AddBlueAt(name, red, p, 1); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal is registered
// with its label, machine and destination, open only, no route, never the
// label of a name or of a machine's wildcard, and several to a machine (P-C1,
// P-C3).
func TestAddWildcardPortalRules(t *testing.T) {
	type row struct {
		proof string
		name  string
		o     NameOptions
		want  error // nil, or the class
		setup func(t *testing.T, r *Registry)
	}
	rows := []row{
		{proof: "a socket", name: wpName, o: wpOpen},
		{proof: "a port, on a machine that allows ports", name: wpName, o: NameOptions{Access: grant.AccessOpen, Port: 8080}},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal is open (P-C3).
		{proof: "restricted", name: wpName, o: NameOptions{Access: grant.AccessRestricted, Socket: wpSock}, want: ErrInvalid},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal has no route (P-C3, P-C14).
		{proof: "a route", name: wpName, o: NameOptions{Access: grant.AccessOpen, Socket: wpSock, Route: &grant.Route{Path: "/", Methods: []string{"GET"}}}, want: ErrInvalid},
		{proof: "unlisted", name: wpName, o: NameOptions{Access: grant.AccessOpen, Socket: wpSock, Unlisted: true}, want: ErrInvalid},
		{proof: "no destination", name: wpName, o: NameOptions{Access: grant.AccessOpen}, want: ErrInvalid},
		{proof: "both destinations", name: wpName, o: NameOptions{Access: grant.AccessOpen, Socket: wpSock, Port: 80}, want: ErrInvalid},
		{proof: "no access", name: wpName, o: NameOptions{Socket: wpSock}, want: ErrInvalid},
		// Proves SPEC §6 ("Proposed for phase P"): its label is one label directly under the zone and not reserved (P-C1).
		{proof: "no star", name: "sites.example.test", o: wpOpen, want: ErrInvalid},
		{proof: "the zone itself", name: "*.example.test", o: wpOpen, want: ErrInvalid},
		{proof: "two labels", name: "*.a.sites.example.test", o: wpOpen, want: ErrInvalid},
		{proof: "another zone", name: "*.sites.other.test", o: wpOpen, want: ErrInvalid},
		{proof: "capitals", name: "*.Sites.example.test", o: wpOpen, want: ErrInvalid},
		{proof: "reserved label", name: "*.tunnel.example.test", o: wpOpen, want: ErrInvalid},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal's label is never one that is registered as a wildcard portal, as a machine's wildcard, or as a name (P-C1).
		{proof: "registered already", name: wpName, o: wpOpen, want: ErrExists, setup: func(t *testing.T, r *Registry) {
			if err := r.AddWildcardPortal(wpName, "blue1", wpOpen, 5); err != nil {
				t.Fatal(err)
			}
		}},
		{proof: "registered on another machine", name: wpName, o: wpOpen, want: ErrExists, setup: func(t *testing.T, r *Registry) {
			if err := r.AddWildcardPortal(wpName, "blue2", wpOpen, 5); err != nil {
				t.Fatal(err)
			}
		}},
		{proof: "the machine's wildcard has the label", name: wpName, o: wpOpen, want: ErrExists, setup: func(t *testing.T, r *Registry) {
			if err := r.AddWildcard(wpName, "blue1", 5); err != nil {
				t.Fatal(err)
			}
		}},
		{proof: "a static name has the label", name: wpName, o: wpOpen, want: ErrExists, setup: func(t *testing.T, r *Registry) {
			if err := r.AddName("sites.example.test", "blue1", grant.AccessOpen, 80, 5); err != nil {
				t.Fatal(err)
			}
		}},
		// Proves SPEC §6 ("Proposed for phase P"): a machine may hold several wildcard portals, beside its wildcard (P-C3).
		{proof: "a second portal and a wildcard beside it", name: wpName, o: wpOpen, setup: func(t *testing.T, r *Registry) {
			if err := r.AddWildcardPortal("*.other.example.test", "blue1", wpOpen, 5); err != nil {
				t.Fatal(err)
			}
			if err := r.AddWildcard("*.apps.example.test", "blue1", 5); err != nil {
				t.Fatal(err)
			}
		}},
		// Proves SPEC §6 ("Proposed for phase P"): the shared-destination rule holds against the machine's other portals (P-C3).
		{proof: "a restricted portal leads to the socket", name: wpName, o: wpOpen, want: ErrInvalid, setup: func(t *testing.T, r *Registry) {
			if err := r.AddName("r.example.test", "blue1", grant.AccessRestricted, 0, 5); err == nil {
				t.Fatal("a port of 0 was accepted")
			}
			if err := r.AddNameWith("r.example.test", "blue1", NameOptions{Access: grant.AccessRestricted, Socket: wpSock}, 5); err != nil {
				t.Fatal(err)
			}
		}},
		{proof: "an open portal leads to the socket", name: wpName, o: wpOpen, setup: func(t *testing.T, r *Registry) {
			if err := r.AddNameWith("o.example.test", "blue1", wpOpen, 5); err != nil {
				t.Fatal(err)
			}
		}},
		{proof: "another machine's restricted portal leads to the socket", name: wpName, o: wpOpen, setup: func(t *testing.T, r *Registry) {
			if err := r.AddNameWith("r.example.test", "blue2", NameOptions{Access: grant.AccessRestricted, Socket: wpSock}, 5); err != nil {
				t.Fatal(err)
			}
		}},
		// Proves SPEC §6 ("Proposed for phase P"): the label is held back like any name: from the wildcard's and from the static name's (P-C1).
		{proof: "the wildcard was held back from this machine", name: wpName, o: wpOpen, want: ErrHeldBack, setup: func(t *testing.T, r *Registry) {
			heldBy(t, r, "blue2", func() error { return r.AddWildcard(wpName, "blue2", 5) })
		}},
		{proof: "the label as a static name was held back from this machine", name: wpName, o: wpOpen, want: ErrHeldBack, setup: func(t *testing.T, r *Registry) {
			heldBy(t, r, "blue2", func() error { return r.AddName("sites.example.test", "blue2", grant.AccessOpen, 80, 5) })
		}},
		{proof: "the wildcard portal was held back from this machine", name: wpName, o: wpOpen, want: ErrHeldBack, setup: func(t *testing.T, r *Registry) {
			heldBy(t, r, "blue2", func() error { return r.AddWildcardPortal(wpName, "blue2", wpOpen, 5) })
		}},
		{proof: "the wildcard portal was held back from this same machine", name: wpName, o: wpOpen, setup: func(t *testing.T, r *Registry) {
			heldBy(t, r, "blue1", func() error { return r.AddWildcardPortal(wpName, "blue1", wpOpen, 5) })
		}},
	}
	for _, row := range rows {
		r := wildReg(t)
		addBlue(t, r, "blue2", "red1")
		if row.setup != nil {
			row.setup(t, r)
		}
		err := r.AddWildcardPortal(row.name, "blue1", row.o, 20)
		switch {
		case row.want == nil && err != nil:
			t.Errorf("%s: %v", row.proof, err)
		case row.want != nil && !errors.Is(err, row.want):
			t.Errorf("%s: got %v, want %v", row.proof, err, row.want)
		case row.want != nil:
			if _, gerr := r.GetName(row.name); row.want != ErrExists && !errors.Is(gerr, ErrNotFound) {
				t.Errorf("%s: a refused portal was saved: %v", row.proof, gerr)
			}
		}
	}
	// A machine that is not registered.
	r := wildReg(t)
	if err := r.AddWildcardPortal(wpName, "nobody", wpOpen, 20); !errors.Is(err, ErrNotFound) {
		t.Errorf("no machine: %v", err)
	}
	if err := r.AddWildcardPortal(wpName, "blue1", wpOpen, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("no time: %v", err)
	}
}

// heldBy runs add for machine blue (a machine that holds the name once),
// activates it and removes it, so that it is held back from any other
// machine.
func heldBy(t *testing.T, r *Registry, blue string, add func() error) {
	t.Helper()
	_ = blue
	if err := add(); err != nil {
		t.Fatal(err)
	}
	name := ""
	all, err := r.ListNames(blue)
	if err != nil || len(all) == 0 {
		t.Fatalf("%v %v", all, err)
	}
	name = all[len(all)-1].Name
	if err := r.ActivateName(name, 6); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(name, 7); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a static name or a machine's
// wildcard is refused the label of a wildcard portal, and no fixed name stands
// under one (P-C1).
func TestWildcardPortalLabelIsItsOwn(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcardPortal(wpName, "blue1", wpOpen, 5); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("sites.example.test", "blue1", grant.AccessOpen, 80, 6); !errors.Is(err, ErrExists) {
		t.Errorf("static name: %v", err)
	}
	if err := r.AddWildcard(wpName, "blue1", 6); !errors.Is(err, ErrExists) {
		t.Errorf("wildcard: %v", err)
	}
	if err := r.AddFixedWith("a.sites.example.test", NameOptions{Access: grant.AccessOpen, Socket: wpSock}, 6); !errors.Is(err, ErrInvalid) {
		t.Errorf("fixed name under a wildcard portal: %v", err)
	}
	if _, err := r.WildcardFor("a.sites.example.test"); !errors.Is(err, ErrNotFound) {
		t.Errorf("WildcardFor: %v", err)
	}
	if _, err := r.GetWildcard("blue1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetWildcard: %v", err)
	}
	// A static name held back its label as a wildcard portal's.
	r = wildReg(t)
	addBlue(t, r, "blue2", "red1")
	heldBy(t, r, "blue2", func() error { return r.AddWildcardPortal(wpName, "blue2", wpOpen, 5) })
	if err := r.AddName("sites.example.test", "blue1", grant.AccessOpen, 80, 20); !errors.Is(err, ErrHeldBack) {
		t.Errorf("held back: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): every portal leading to a
// destination counts against the shared-destination rule in both directions,
// a wildcard portal's too (P-C3).
func TestWildcardPortalSharedDestination(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcardPortal(wpName, "blue1", wpOpen, 5); err != nil {
		t.Fatal(err)
	}
	// Name added after: an open one may share, a restricted one may not.
	if err := r.AddNameWith("r.example.test", "blue1", NameOptions{Access: grant.AccessRestricted, Socket: wpSock}, 6); !errors.Is(err, ErrInvalid) {
		t.Errorf("restricted after: %v", err)
	}
	if err := r.AddNameWith("o.example.test", "blue1", wpOpen, 6); err != nil {
		t.Errorf("open after: %v", err)
	}
	// A restricted name on another socket may be moved onto the portal's
	// socket by set only if it is open: it is not.
	if err := r.AddNameWith("q.example.test", "blue1", NameOptions{Access: grant.AccessRestricted, Socket: "/run/q.sock"}, 6); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SetOptions("q.example.test", NameOptions{Access: grant.AccessRestricted, Socket: wpSock}, 7); !errors.Is(err, ErrInvalid) {
		t.Errorf("set a restricted name onto the portal's socket: %v", err)
	}
	// Portal added after: a restricted name leads to the destination.
	if err := r.AddNameWith("z.example.test", "blue1", NameOptions{Access: grant.AccessRestricted, Socket: "/run/z.sock"}, 8); err != nil {
		t.Fatal(err)
	}
	if err := r.AddWildcardPortal("*.more.example.test", "blue1", NameOptions{Access: grant.AccessOpen, Socket: "/run/z.sock"}, 9); !errors.Is(err, ErrInvalid) {
		t.Errorf("portal onto a restricted name's socket: %v", err)
	}
	// And a set of the portal's destination is judged the same way.
	if _, err := r.SetOptions(wpName, NameOptions{Access: grant.AccessOpen, Socket: "/run/z.sock"}, 9); !errors.Is(err, ErrInvalid) {
		t.Errorf("set the portal onto a restricted name's socket: %v", err)
	}
}

// Proves SPEC §8 ("The most names a machine holds"), and SPEC §6 ("Proposed
// for phase P") P-C3: a wildcard portal counts toward the names of its
// machine, as one that is pending or active.
func TestWildcardPortalCountsTowardMaxNames(t *testing.T) {
	r := wildReg(t)
	for i := 0; i < grant.MaxNames-1; i++ {
		if err := r.AddName(fmt.Sprintf("s%d.example.test", i), "blue1", grant.AccessOpen, 3000+i, 10); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.AddWildcardPortal(wpName, "blue1", wpOpen, 11); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("extra.example.test", "blue1", grant.AccessOpen, 4000, 12); !errors.Is(err, ErrInvalid) {
		t.Errorf("a name beyond the most: %v", err)
	}
	if err := r.AddWildcardPortal("*.extra.example.test", "blue1", wpOpen, 12); !errors.Is(err, ErrInvalid) {
		t.Errorf("a portal beyond the most: %v", err)
	}
	// The wildcard itself is not counted.
	if err := r.AddWildcard("*.apps.example.test", "blue1", 12); err != nil {
		t.Errorf("wildcard: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal is listed with its
// kind, destination and open access; it is pending until activated, then its
// holding opens with the wildcard pair of its machine, as a wildcard's does
// (P-C3).
func TestWildcardPortalListedAndHeld(t *testing.T) {
	r := wildReg(t)
	if err := r.SetWildcardAccount("blue1", "letsencrypt.org", "https://acme-v02.api.letsencrypt.org/acme/acct/42"); err != nil {
		t.Fatal(err)
	}
	if err := r.AddWildcardPortal(wpName, "blue1", wpOpen, 5); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("o.example.test", "blue1", grant.AccessOpen, 80, 5); err != nil {
		t.Fatal(err)
	}
	all, err := r.ListNames("blue1")
	if err != nil || len(all) != 2 {
		t.Fatalf("%v %v", all, err)
	}
	var wp Name
	for _, n := range all {
		if n.Kind == KindWildPortal {
			wp = n
		}
	}
	if wp.Name != wpName || wp.State != StatePending || wp.Access != grant.AccessOpen || wp.Socket != wpSock ||
		wp.Dest != (Dest{Kind: DestSocket, Value: wpSock}) || wp.Route != nil || wp.Unlisted || wp.Blue != "blue1" {
		t.Fatalf("%+v", wp)
	}
	if err := r.ActivateName(wpName, 6); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName("o.example.test", 6); err != nil {
		t.Fatal(err)
	}
	act, err := r.ActiveNames("blue1")
	if err != nil || len(act) != 2 {
		t.Fatalf("%v %v", act, err)
	}
	h, err := r.History(wpName)
	if err != nil || len(h) != 1 || h[0].Authority != "letsencrypt.org" || h[0].Account != "https://acme-v02.api.letsencrypt.org/acme/acct/42" || h[0].To != nil {
		t.Fatalf("%+v %v", h, err)
	}
	// The machine's own pair is the other name's.
	if h, _ := r.History("o.example.test"); len(h) != 1 || h[0].Authority != "ca.example.test" {
		t.Fatalf("%+v", h)
	}
	// Proves SPEC §6 ("Proposed for phase P"): the wildcard account cannot change under a wildcard portal, whose CAA record names it.
	if err := r.SetWildcardAccount("blue1", "letsencrypt.org", "https://acme-v02.api.letsencrypt.org/acme/acct/43"); !errors.Is(err, ErrInvalid) {
		t.Errorf("set wildcard account: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal takes no keys or links: it is open (P-C1).
	if err := r.AddCredential(credKey(t, wpName, credID('1'))); !errors.Is(err, ErrInvalid) {
		t.Errorf("a key on a wildcard portal: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase P"): close holds a wildcard portal back from other machines, as a name is held back, and ends its holding (P-C2).
	if err := r.RemoveName(wpName, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetName(wpName); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	addBlue(t, r, "blue2", "red1")
	if err := r.AddWildcardPortal(wpName, "blue2", wpOpen, 8); !errors.Is(err, ErrHeldBack) {
		t.Errorf("another machine: %v", err)
	}
	if err := r.AddWildcard(wpName, "blue2", 8); !errors.Is(err, ErrHeldBack) {
		t.Errorf("another machine's wildcard: %v", err)
	}
	if h, _ := r.History(wpName); len(h) != 1 || h[0].To == nil || *h[0].To != 7 {
		t.Fatalf("%+v", h)
	}
	if held, err := r.HeldBackFor(wpName, "blue1", 8); err != nil || held {
		t.Errorf("held from its own machine: %v %v", held, err)
	}
	// And Release finds the holding's stored issuer: Let's Encrypt production.
	f, err := r.Release(wpName, false, 100)
	if err != nil || f.FreeAt <= 100+CAAReuse+89*86400 {
		t.Errorf("release: %+v %v", f, err)
	}
	// Opened again by its own machine.
	if err := r.AddWildcardPortal(wpName, "blue1", wpOpen, 9); err != nil {
		t.Errorf("its own machine: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a pending wildcard portal that is
// removed leaves no hold-back (P-C2).
func TestPendingWildcardPortalRemovalLeavesNoHold(t *testing.T) {
	r := wildReg(t)
	addBlue(t, r, "blue2", "red1")
	if err := r.AddWildcardPortal(wpName, "blue1", wpOpen, 5); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(wpName, 6); err != nil {
		t.Fatal(err)
	}
	if err := r.AddWildcardPortal(wpName, "blue2", wpOpen, 7); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): removing a machine closes and
// holds back each active wildcard portal it held (P-C3 machine rm), and
// pairing it again reopens the holding with the new fields.
func TestWildcardPortalWithMachineRemovalAndRePair(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcardPortal(wpName, "blue1", wpOpen, 5); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName(wpName, 6); err != nil {
		t.Fatal(err)
	}
	np := newPair(t)
	np.Authority, np.Account = "ca2.example.test", "https://ca2.example.test/acct/x"
	if err := r.RePair("blue1", np, 7); err != nil {
		t.Fatal(err)
	}
	h, err := r.History(wpName)
	if err != nil || len(h) != 2 || h[0].To == nil || h[1].To != nil || h[1].Authority != "ca2.example.test" || h[1].PortalKey != np.PortalKey {
		t.Fatalf("%+v %v", h, err)
	}
	if err := r.RemoveBlue("blue1", 8); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetName(wpName); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	h, _ = r.History(wpName)
	if len(h) != 2 || h[1].To == nil || *h[1].To != 8 {
		t.Fatalf("%+v", h)
	}
	held, err := r.HeldBack()
	if err != nil || len(held) != 1 || held[0].Name != wpName || held[0].PortalKey != np.PortalKey || held[0].Released {
		t.Fatalf("%+v %v", held, err)
	}
	addBlue(t, r, "blue2", "red1")
	if err := r.AddWildcardPortal(wpName, "blue2", wpOpen, 9); !errors.Is(err, ErrHeldBack) {
		t.Errorf("%v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): set changes a wildcard portal's
// destination in place, keeps it open, and refuses a route (P-C14).
func TestSetWildcardPortal(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcardPortal(wpName, "blue1", wpOpen, 5); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName(wpName, 6); err != nil {
		t.Fatal(err)
	}
	clearPending(t, r, "red1")
	o := NameOptions{Access: grant.AccessOpen, Socket: "/run/router/other.sock"}
	if changed, err := r.SetOptions(wpName, o, 7); err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	if n, _ := r.GetName(wpName); n.Socket != o.Socket || n.Kind != KindWildPortal || n.Route != nil || !pending(t, r, "red1") {
		t.Fatalf("%+v", n)
	}
	if changed, err := r.SetOptions(wpName, o, 8); err != nil || changed {
		t.Fatalf("same: %v %v", changed, err)
	}
	if _, err := r.SetOptions(wpName, NameOptions{Access: grant.AccessOpen, Port: 8080}, 8); err != nil {
		t.Errorf("port on a machine that allows ports: %v", err)
	}
	bad := []NameOptions{
		{Access: grant.AccessOpen, Socket: o.Socket, Route: &grant.Route{Path: "/", Methods: []string{"GET"}}},
		{Access: grant.AccessRestricted, Socket: o.Socket},
		{Access: grant.AccessOpen, Socket: o.Socket, Unlisted: true},
	}
	for i, b := range bad {
		if _, err := r.SetOptions(wpName, b, 9); !errors.Is(err, ErrInvalid) {
			t.Errorf("row %d: %v", i, err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a portal whose destination is a
// port is refused on a machine set up without --allow-ports, at every entry
// point that sets a destination, with a fixed error, and a socket is not
// (D-6).
func TestSocketsOnlyMachine(t *testing.T) {
	r := wildReg(t)
	addSocketsOnly(t, r, "sock1", "red1")
	port := NameOptions{Access: grant.AccessOpen, Port: 8080}
	sock := NameOptions{Access: grant.AccessOpen, Socket: wpSock}
	if err := r.AddNameWith("p.example.test", "sock1", port, 5); !errors.Is(err, ErrSocketsOnly) {
		t.Errorf("open a named portal on a port: %v", err)
	}
	if err := r.AddWildcardPortal(wpName, "sock1", port, 5); !errors.Is(err, ErrSocketsOnly) {
		t.Errorf("wildcard portal on a port: %v", err)
	}
	if err := r.AddWildcard("*.apps.example.test", "sock1", 5); err != nil {
		t.Fatal(err)
	}
	if err := r.AddFixedWith("a.apps.example.test", port, 5); !errors.Is(err, ErrSocketsOnly) {
		t.Errorf("fixed name on a port: %v", err)
	}
	for _, n := range []string{"p.example.test", "a.apps.example.test"} {
		if _, err := r.GetName(n); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s was saved: %v", n, err)
		}
	}
	if err := r.AddNameWith("s.example.test", "sock1", sock, 5); err != nil {
		t.Fatal(err)
	}
	if err := r.AddWildcardPortal(wpName, "sock1", sock, 5); err != nil {
		t.Fatal(err)
	}
	if err := r.AddFixedWith("a.apps.example.test", NameOptions{Access: grant.AccessOpen, Socket: "/run/a.sock"}, 5); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"s.example.test", wpName, "a.apps.example.test"} {
		o := NameOptions{Access: grant.AccessOpen, Port: 9000}
		if _, err := r.SetOptions(n, o, 6); !errors.Is(err, ErrSocketsOnly) {
			t.Errorf("set %s to a port: %v", n, err)
		}
		if got, _ := r.GetName(n); got.Port != 0 {
			t.Errorf("set %s changed it: %+v", n, got)
		}
		if _, err := r.SetOptions(n, NameOptions{Access: grant.AccessOpen, Socket: "/run/new.sock"}, 6); err != nil {
			t.Errorf("set %s to a socket: %v", n, err)
		}
	}
	// A machine that allows ports is not affected.
	if err := r.AddNameWith("p.example.test", "blue1", port, 5); err != nil {
		t.Errorf("a machine that allows ports: %v", err)
	}
	// The error is the package's own and fixed.
	if !isOurs(ErrSocketsOnly) || ErrSocketsOnly.Error() != "registry: this machine takes sockets only; it was set up without --allow-ports" {
		t.Errorf("%v", ErrSocketsOnly)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): the rule of a machine that takes
// sockets only is a pure function of the machine's choice and the
// destination (D-6).
func TestCheckPortsAllowed(t *testing.T) {
	for _, c := range []struct {
		allow bool
		o     NameOptions
		want  error
	}{
		{false, NameOptions{Port: 80}, ErrSocketsOnly},
		{false, NameOptions{Socket: wpSock}, nil},
		{true, NameOptions{Port: 80}, nil},
		{true, NameOptions{Socket: wpSock}, nil},
	} {
		if err := CheckPortsAllowed(c.allow, c.o); err != c.want {
			t.Errorf("%v %+v: %v", c.allow, c.o, err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a machine's two choices, as its
// pairing string carried them, are stored, read back as given, and replaced
// when the machine is paired again (D-2).
func TestMachineChoicesStored(t *testing.T) {
	r := wildReg(t)
	for i, c := range []struct{ ports, confines bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		p := newPair(t)
		p.AllowPorts, p.HostConfines = c.ports, c.confines
		name := fmt.Sprintf("m%d", i)
		if err := r.AddBlueAt(name, "red1", p, 1); err != nil {
			t.Fatal(err)
		}
		b, err := r.GetBlue(name)
		if err != nil || b.Pair != p {
			t.Fatalf("%+v %v", b.Pair, err)
		}
		np := newPair(t)
		np.AllowPorts, np.HostConfines = !c.ports, !c.confines
		if err := r.RePair(name, np, 2); err != nil {
			t.Fatal(err)
		}
		if b, err := r.GetBlue(name); err != nil || b.Pair != np {
			t.Fatalf("re-pair: %+v %v", b.Pair, err)
		}
		all, _ := r.ListBlues("red1")
		for _, x := range all {
			if x.Name == name && x.Pair != np {
				t.Fatalf("list: %+v", x.Pair)
			}
		}
	}
	// A pairing string of the old format is refused.
	p := newPair(t)
	p.Format = 1
	if err := r.AddBlueAt("old", "red1", p, 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("format 1: %v", err)
	}
}
