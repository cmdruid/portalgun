package clock

import (
	"testing"
	"time"
)

// Proves SPEC §4: measured time never goes back, and the wall clock is read as it is.
func TestSystem(t *testing.T) {
	c := System()
	a := c.Elapsed()
	b := c.Elapsed()
	if a < 0 || b < a {
		t.Errorf("measured time went back: %v then %v", a, b)
	}
	if d := time.Since(c.Now()); d < -time.Second || d > time.Second {
		t.Errorf("wall clock differs from the system's by %v", d)
	}
	if got := c.Now(); got != got.Round(0) {
		t.Error("the wall time carries a monotonic reading")
	}
}

// Proves SPEC §4: the machine's clock is read both ways at one moment, by one
// reading of the system's clock.
func TestSystemRead(t *testing.T) {
	c := System()
	if _, ok := c.(Reader); !ok {
		t.Fatal("the machine's clock cannot be read both ways at once")
	}
	before := c.Elapsed()
	r := Read(c)
	after := c.Elapsed()
	if r.Elapsed < before || r.Elapsed > after {
		t.Errorf("measured time %v outside %v..%v", r.Elapsed, before, after)
	}
	if r.Wall != r.Wall.Round(0) {
		t.Error("the wall time carries a monotonic reading")
	}
	if d := time.Since(r.Wall); d < -time.Second || d > time.Second {
		t.Errorf("wall clock differs from the system's by %v", d)
	}
}
