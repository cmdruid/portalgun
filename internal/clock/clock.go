// Package clock is how portalgun's own rules read the time.
//
// A Clock tells the time two ways, kept apart: the wall clock, which can be
// set and so can jump either way, and measured time, which only ever goes
// forward. Rules about expiry and order take a Clock from their caller and
// never read the system's directly, so that a test can supply one and say
// "the clock was set back" (SPEC §4, "blue's clock is not taken on trust").
package clock

import "time"

// Clock tells the time.
type Clock interface {
	// Now returns the wall clock's time. It may jump, forwards or backwards,
	// when the clock is set.
	Now() time.Time
	// Elapsed returns the time measured since some fixed moment, the same for
	// the life of the Clock. It never goes back and does not change when the
	// wall clock is set.
	Elapsed() time.Duration
}

// System returns the machine's clock. Its measured time starts when System
// is called.
func System() Clock {
	return &system{start: time.Now()}
}

type system struct {
	start time.Time // carries the monotonic reading taken at System
}

func (s *system) Now() time.Time { return time.Now().Round(0) } // Round(0) drops the monotonic reading

func (s *system) Elapsed() time.Duration { return time.Since(s.start) }
