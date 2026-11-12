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

var _ clock.Reader = (*Clock)(nil)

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

// Read returns the wall time and the measured time at one moment: nothing
// that moves the clock comes between them.
func (c *Clock) Read() clock.Reading {
	c.mu.Lock()
	defer c.mu.Unlock()
	return clock.Reading{Wall: c.wall, Elapsed: c.elapsed}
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

// RunningClock is a clock.Clock that runs with the machine's and can be
// pushed about: ShiftWall moves the wall time alone, as setting a machine's
// clock does, and Skip lets time pass at once. It is for tests that also
// involve things with clocks of their own, such as a certificate authority,
// which a clock that stands still would disagree with.
type RunningClock struct {
	mu      sync.Mutex
	start   time.Time
	shift   time.Duration // added to the wall time only
	skipped time.Duration // added to both
}

var _ clock.Reader = (*RunningClock)(nil)

// NewRunningClock returns a RunningClock that agrees with the machine's.
func NewRunningClock() *RunningClock {
	return &RunningClock{start: time.Now()}
}

// Now returns the machine's wall time, moved by every ShiftWall and Skip.
func (c *RunningClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Round(0).Add(c.shift + c.skipped)
}

// Elapsed returns the time measured since the clock was made, plus every
// Skip.
func (c *RunningClock) Elapsed() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Since(c.start) + c.skipped
}

// Read returns the wall time and the measured time at one moment: both from
// one reading of the machine's clock, with nothing that shifts or skips the
// clock between them.
func (c *RunningClock) Read() clock.Reading {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	return clock.Reading{Wall: now.Round(0).Add(c.shift + c.skipped), Elapsed: now.Sub(c.start) + c.skipped}
}

// ShiftWall moves the wall time by d, forwards or backwards, and leaves the
// measured time alone.
func (c *RunningClock) ShiftWall(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.shift += d
}

// Skip lets d pass at once: the wall time and the measured time both move
// forward by d. A negative d is ignored.
func (c *RunningClock) Skip(d time.Duration) {
	if d < 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.skipped += d
}
