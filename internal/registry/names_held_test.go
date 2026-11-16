package registry

import (
	"errors"
	"fmt"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Proves SPEC §8 ("The most names a machine holds"): one more static or fixed
// name is refused once a machine holds grant.MaxNames.
func TestCheckNamesHeld(t *testing.T) {
	for _, c := range []struct {
		held int
		ok   bool
	}{
		{0, true},
		{grant.MaxNames - 1, true},
		{grant.MaxNames, false},
		{grant.MaxNames + 1, false},
	} {
		err := CheckNamesHeld(c.held)
		if c.ok != (err == nil) || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("%d held: %v", c.held, err)
		}
	}
}

// Proves SPEC §8 ("The most names a machine holds"): AddName and AddFixed
// refuse a name beyond grant.MaxNames for the machine, and save nothing.
func TestAddRefusedAtMaxNames(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcard(wName, "blue1", &wAcct, nil, 0, 0, 10); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < grant.MaxNames; i++ {
		var err error
		if i%2 == 0 {
			err = r.AddName(fmt.Sprintf("s%d.example.test", i), "blue1", grant.ModeOpen, 3000+i, nil, 10)
		} else {
			err = r.AddFixed(fmt.Sprintf("f%d.apps.example.test", i), grant.ModeOpen, 3000+i, 10)
		}
		if err != nil {
			t.Fatalf("name %d: %v", i, err)
		}
	}
	if err := r.AddName("extra.example.test", "blue1", grant.ModeOpen, 4000, nil, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("AddName: %v", err)
	}
	if err := r.AddFixed("extra.apps.example.test", grant.ModeOpen, 4000, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("AddFixed: %v", err)
	}
	for _, n := range []string{"extra.example.test", "extra.apps.example.test"} {
		if _, err := r.GetName(n); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s was saved: %v", n, err)
		}
	}
	// Another machine is not affected.
	addBlue(t, r, "blue2", "red1")
	if err := r.AddName("other.example.test", "blue2", grant.ModeOpen, 4000, nil, 10); err != nil {
		t.Fatalf("another machine: %v", err)
	}
}
