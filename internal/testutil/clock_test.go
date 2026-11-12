package testutil

import (
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
)

// Proves SPEC §4: a test clock is read both ways at one moment: a clock moved
// by another goroutine never comes between its wall time and its measured
// time.
func TestClockReadsOnce(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	tc := NewClock(start)
	rc := NewRunningClock()
	rcStart := rc.start.Round(0)
	type moved struct {
		name    string
		c       clock.Clock
		advance func()
		// offset is the wall time less the measured time, which moving the
		// clock forward does not change.
		offset func(clock.Reading) time.Duration
	}
	for _, k := range []moved{
		{"Clock", tc, func() { tc.Advance(time.Hour) }, func(r clock.Reading) time.Duration { return r.Wall.Sub(start) - r.Elapsed }},
		{"RunningClock", rc, func() { rc.Skip(time.Hour) }, func(r clock.Reading) time.Duration { return r.Wall.Sub(rcStart) - r.Elapsed }},
	} {
		t.Run(k.name, func(t *testing.T) {
			stop := make(chan struct{})
			var wg sync.WaitGroup
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
						k.advance()
					}
				}
			})
			defer wg.Wait()
			defer close(stop)
			first := k.offset(clock.Read(k.c))
			for range 20000 {
				// The running clock's two times come from two readings of the
				// machine's: they may differ by the moment between them, never
				// by an hour.
				if d := k.offset(clock.Read(k.c)) - first; d > time.Minute || d < -time.Minute {
					t.Fatalf("wall and measured time read %v apart", d)
				}
			}
		})
	}
}
