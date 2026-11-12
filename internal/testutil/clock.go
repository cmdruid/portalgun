package testutil

import (
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
)

// Clock is a clock.Clock that a test moves by hand. Its wall time and its
// measured time move together under Advance, and SetWall moves the wall time
// alone, as setting a machine's clock does.
type Clock struct {
	mu      sync.Mutex
	wall    time.Time
	elapsed time.Duration
}

var _ clock.Clock = (*Clock)(nil)

// NewClock returns a Clock whose wall time is wall and whose measured time
// starts at zero.
func NewClock(wall time.Time) *Clock {
	return &Clock{wall: wall.Round(0)}
}

// Now returns the wall time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}

// Elapsed returns the measured time.
func (c *Clock) Elapsed() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.elapsed
}

// Advance lets d pass: the wall time and the measured time both move forward
// by d. A negative d is ignored, because time does not run backwards.
func (c *Clock) Advance(d time.Duration) {
	if d < 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = c.wall.Add(d)
	c.elapsed += d
}

// SetWall sets the wall time, forwards or backwards, and leaves the measured
// time alone.
func (c *Clock) SetWall(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = t.Round(0)
}
