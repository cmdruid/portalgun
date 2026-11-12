// Package clock is how portalgun's own rules read the time.
//
// A Clock tells the time two ways, kept apart: the wall clock, which can be
// set and so can jump either way, and measured time, which only ever goes
// forward. Rules about expiry and order take a Clock from their caller and
// never read the system's directly, so that a test can supply one and say
// "the clock was set back" (SPEC §4, "blue's clock is not taken on trust").
//
// A rule that compares the two judges from one Reading of both (Read): two
// separate calls, with the clock set or a test clock moved between them,
// would give a judgement from two different moments.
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

// Reading is one look at a Clock: its wall time and its measured time, taken
// together at one moment.
type Reading struct {
	Wall    time.Time
	Elapsed time.Duration
}

// Reader is a Clock that reads both of its times at one moment. Every Clock
// of this module's own implements it.
type Reader interface {
	Clock
	// Read returns the wall time and the measured time taken together,
	// under whatever lock the Clock keeps, so that nothing that sets or
	// moves the clock comes between them.
	Read() Reading
}

// Read returns c's wall time and measured time at one moment: c's own Read
// if it is a Reader. A Clock that is not one is read by Now and then
// Elapsed, which is only as good as that Clock allows.
func Read(c Clock) Reading {
	if r, ok := c.(Reader); ok {
		return r.Read()
	}
	return Reading{Wall: c.Now(), Elapsed: c.Elapsed()}
}

// System returns the machine's clock. Its measured time starts when System
// is called.
func System() Clock {
	return &system{start: time.Now()}
}

type system struct {
	start time.Time // carries the monotonic reading taken at System
}

var _ Reader = (*system)(nil)

func (s *system) Now() time.Time { return time.Now().Round(0) } // Round(0) drops the monotonic reading

func (s *system) Elapsed() time.Duration { return time.Since(s.start) }

// Read takes one reading of the machine's clock, which carries both the
// wall time and the monotonic time, and gives each from it.
func (s *system) Read() Reading {
	t := time.Now()
	return Reading{Wall: t.Round(0), Elapsed: t.Sub(s.start)}
}
