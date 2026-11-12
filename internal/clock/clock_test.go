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
