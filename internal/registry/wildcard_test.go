package registry

import (
	"errors"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

const wName = "*.apps.example.test"

func wildReg(t *testing.T) *Registry {
	t.Helper()
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	return r
}

func TestAddWildcardRules(t *testing.T) {
	r := wildReg(t)
	addBlue(t, r, "blue2", "red1")
	bad := func(want error, name, blue string) {
		t.Helper()
		if err := r.AddWildcard(name, blue, 10); !errors.Is(err, want) {
			t.Fatalf("%q %q: got %v, want %v", name, blue, err, want)
		}
	}
	// Proves SPEC §8: a wildcard is one label directly under the zone, and the label is not reserved.
	bad(ErrInvalid, "apps.example.test", "blue1")
	bad(ErrInvalid, "*.a.b.example.test", "blue1")
	bad(ErrInvalid, "*.example.test", "blue1")
	bad(ErrInvalid, "*.tunnel.example.test", "blue1")
	bad(ErrInvalid, "*.apps.other.test", "blue1")
	bad(ErrNotFound, wName, "nobody-here")
	if err := r.AddWildcard(wName, "blue1", 10); err != nil {
		t.Fatal(err)
	}
	w, err := r.GetName(wName)
	if err != nil || w.Kind != KindWildcard || w.State != StatePending ||
		w.Dest.Kind != DestNone || w.Blue != "blue1" {
		t.Fatalf("%+v %v", w, err)
	}
	// Proves SPEC §8: a machine holds at most one wildcard.
	bad(ErrExists, "*.more.example.test", "blue1")
	// Proves SPEC §8: a wildcard is registered once, whichever machine asks.
	bad(ErrExists, wName, "blue2")
	// Proves SPEC §8: a wildcard's label and a static name are never the same word, in either order.
	if err := r.AddName("shop.example.test", "blue2", grant.AccessOpen, 8080, 10); err != nil {
		t.Fatal(err)
	}
	bad(ErrExists, "*.shop.example.test", "blue2")
	if err := r.AddName("apps.example.test", "blue2", grant.AccessOpen, 8080, 10); !errors.Is(err, ErrExists) {
		t.Fatalf("static name with a wildcard's label: %v", err)
	}
	if got, err := r.WildcardFor("x.apps.example.test"); err != nil || got.Name != wName {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := r.WildcardFor("x.shop.example.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if g, err := r.GetWildcard("blue1"); err != nil || g.Name != wName {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := r.GetWildcard("blue2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

func TestAddFixedRules(t *testing.T) {
	r := wildReg(t)
	bad := func(name string, mode grant.Access, port int, want error) {
		t.Helper()
		if err := r.AddFixed(name, mode, port, 10); !errors.Is(err, want) {
			t.Fatalf("%q %d: got %v, want %v", name, port, err, want)
		}
	}
	// Proves SPEC §8: a fixed name stands under a wildcard that is registered.
	bad("x.apps.example.test", grant.AccessOpen, 8080, ErrInvalid)
	if err := r.AddWildcard(wName, "blue1", 10); err != nil {
		t.Fatal(err)
	}
	if err := r.AddFixed("x.apps.example.test", grant.AccessRestricted, 8080, 10); err != nil {
		t.Fatal(err)
	}
	n, err := r.GetName("x.apps.example.test")
	// Proves SPEC §8: a fixed name has the wildcard's machine, a port and a mode, and is pending with its wildcard.
	if err != nil || n.Kind != KindFixed || n.Blue != "blue1" || n.Port != 8080 ||
		n.Dest != (Dest{Kind: DestPort, Value: "8080"}) || n.State != StatePending {
		t.Fatalf("%+v %v", n, err)
	}
	bad("x.apps.example.test", grant.AccessOpen, 8081, ErrExists)
	bad("a.b.apps.example.test", grant.AccessOpen, 8081, ErrInvalid)
	bad("Y.apps.example.test", grant.AccessOpen, 8081, ErrInvalid)
	bad("y.apps.example.test", "keys", 8081, ErrInvalid)
	bad("y.apps.example.test", grant.AccessOpen, 0, ErrInvalid)
	bad("y.other.example.test", grant.AccessOpen, 8081, ErrInvalid)
	// Proves SPEC §8: names that are both open, or both not open, may share a port; an open name and a name that is not open may not.
	if err := r.AddFixed("z.apps.example.test", grant.AccessRestricted, 8080, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("shop.example.test", "blue1", grant.AccessOpen, 9000, 10); err != nil {
		t.Fatal(err)
	}
	bad("w.apps.example.test", grant.AccessRestricted, 9000, ErrInvalid)
	if err := r.AddName("shop2.example.test", "blue1", grant.AccessOpen, 8080, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("static onto a fixed name's port: %v", err)
	}
	if err := r.AddName("shop3.example.test", "blue1", grant.AccessRestricted, 8080, 10); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §8: a fixed name cannot be activated alone.
	if err := r.ActivateName("x.apps.example.test", 11); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
}

func TestWildcardLifeAndHold(t *testing.T) {
	r := wildReg(t)
	b2p := addBlue(t, r, "blue2", "red1")
	_ = b2p
	if err := r.AddWildcard(wName, "blue1", 10); err != nil {
		t.Fatal(err)
	}
	if err := r.AddFixed("x.apps.example.test", grant.AccessOpen, 8080, 10); err != nil {
		t.Fatal(err)
	}
	clearPending(t, r, "red1")
	// Proves SPEC §8: a fixed name is active when its wildcard is, and not before.
	if err := r.ActivateName(wName, 20); err != nil {
		t.Fatal(err)
	}
	act, err := r.ActiveNames("blue1")
	if err != nil || len(act) != 2 {
		t.Fatalf("%+v %v", act, err)
	}
	if !pending(t, r, "red1") {
		t.Fatal("not pending")
	}
	if h, err := r.History(wName); err != nil || len(h) != 1 || h[0].To != nil {
		t.Fatalf("%+v %v", h, err)
	}
	if h, _ := r.History("x.apps.example.test"); len(h) != 0 {
		t.Fatalf("a name under a wildcard has no history of its own: %+v", h)
	}
	clearPending(t, r, "red1")
	// A fixed name added to an active wildcard is active at once.
	if err := r.AddFixed("y.apps.example.test", grant.AccessOpen, 8081, 21); err != nil {
		t.Fatal(err)
	}
	if n, _ := r.GetName("y.apps.example.test"); n.State != StateActive {
		t.Fatalf("%+v", n)
	}
	if !pending(t, r, "red1") {
		t.Fatal("not pending")
	}
	clearPending(t, r, "red1")
	// Removing a fixed name removes only it.
	if err := r.RemoveName("y.apps.example.test", 23); err != nil {
		t.Fatal(err)
	}
	if !pending(t, r, "red1") {
		t.Fatal("not pending")
	}
	if ok, _ := r.unreleased("y.apps.example.test"); ok {
		t.Fatal("a fixed name is not held back alone")
	}
	// Proves SPEC §8: removing a wildcard removes everything under it and holds the label back.
	if err := r.RemoveName(wName, 30); err != nil {
		t.Fatal(err)
	}
	if left, _ := r.ListNames("blue1"); len(left) != 0 {
		t.Fatalf("%+v", left)
	}
	if ok, err := r.unreleased(wName); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	// Proves SPEC §8: a held wildcard can be added again only to the machine that held it.
	if err := r.AddWildcard(wName, "blue2", 31); !errors.Is(err, ErrHeldBack) {
		t.Fatalf("%v", err)
	}
	if err := r.AddName("apps.example.test", "blue2", grant.AccessOpen, 80, 31); !errors.Is(err, ErrHeldBack) {
		t.Fatalf("a static name of the held label: %v", err)
	}
	if held, err := r.HeldBackFor(wName, "blue1", 32); err != nil || held {
		t.Fatalf("%v %v", held, err)
	}
	if err := r.AddWildcard(wName, "blue1", 32); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(wName, 33); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Release(wName, true, 34); err != nil {
		t.Fatal(err)
	}
	if err := r.AddWildcard(wName, "blue2", 35); err != nil {
		t.Fatal(err)
	}
}

func TestPendingWildcardRemovalLeavesNoHold(t *testing.T) {
	r := wildReg(t)
	addBlue(t, r, "blue2", "red1")
	if err := r.AddWildcard(wName, "blue1", 10); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(wName, 11); err != nil {
		t.Fatal(err)
	}
	if ok, _ := r.unreleased(wName); ok {
		t.Fatal("a wildcard that was only pending is not held back")
	}
	if err := r.AddWildcard(wName, "blue2", 12); err != nil {
		t.Fatal(err)
	}
}

func TestFixedNameCheck(t *testing.T) {
	// Proves SPEC §8: a fixed name's own values follow a name's rules.
	if err := CheckFixed("x.apps.example.test", grant.AccessRestricted, 80); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		mode grant.Access
		port int
	}{
		{"X.apps.example.test", grant.AccessOpen, 80},
		{"x.apps.example.test", "keys", 80},
		{"x.apps.example.test", grant.AccessOpen, 70000},
	} {
		if err := CheckFixed(c.name, c.mode, c.port); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if WildcardLabel("*.apps.example.test") != "apps" || WildcardLabel("apps.example.test") != "" {
		t.Fatal("label")
	}
}
