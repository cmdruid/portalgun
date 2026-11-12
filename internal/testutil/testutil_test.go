package testutil

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

type fakeTB struct {
	testing.TB
	failed bool
	msg    string
}

func (f *fakeTB) Helper() {}

func (f *fakeTB) Fatalf(format string, args ...any) {
	f.failed = true
	f.msg = format
	runtime.Goexit()
}

func TestEventuallyReturnsWhenTrue(t *testing.T) {
	n := 0
	start := time.Now()
	Eventually(t, 10*time.Second, "third call", func() bool { n++; return n == 3 })
	if n != 3 {
		t.Fatalf("cond called %d times, want 3", n)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("Eventually did not return promptly")
	}
}

func TestEventuallyFailsOnTimeout(t *testing.T) {
	f := &fakeTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Eventually(f, 30*time.Millisecond, "never", func() bool { return false })
	}()
	<-done
	if !f.failed {
		t.Fatal("Eventually did not fail the TB")
	}
}

func TestRepoRoot(t *testing.T) {
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §4: the test clock keeps wall time and measured time apart.
func TestClock(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	c := NewClock(start)
	c.Advance(90 * time.Second)
	if !c.Now().Equal(start.Add(90*time.Second)) || c.Elapsed() != 90*time.Second {
		t.Fatalf("after 90 s: wall %v, measured %v", c.Now(), c.Elapsed())
	}
	c.SetWall(start.Add(-24 * time.Hour))
	if !c.Now().Equal(start.Add(-24*time.Hour)) || c.Elapsed() != 90*time.Second {
		t.Fatalf("after setting the wall clock back: wall %v, measured %v", c.Now(), c.Elapsed())
	}
	c.Advance(-time.Hour)
	if c.Elapsed() != 90*time.Second {
		t.Fatal("a negative advance moved the measured time")
	}
}

// Proves SPEC §4: the running test clock follows the machine's, and its wall time can be moved alone.
func TestRunningClock(t *testing.T) {
	c := NewRunningClock()
	if d := time.Since(c.Now()); d < -time.Second || d > time.Second {
		t.Fatalf("wall time differs from the machine's by %v", d)
	}
	before := c.Elapsed()
	c.ShiftWall(-72 * time.Hour)
	if d := time.Since(c.Now()); d < 71*time.Hour || d > 73*time.Hour {
		t.Errorf("after setting the wall clock back three days it is %v behind", d)
	}
	if got := c.Elapsed(); got < before || got > before+time.Second {
		t.Errorf("setting the wall clock moved the measured time from %v to %v", before, got)
	}
	c.Skip(time.Hour)
	if got := c.Elapsed(); got < before+time.Hour {
		t.Errorf("after an hour skipped the measured time is %v", got)
	}
	if d := time.Since(c.Now()); d < 70*time.Hour || d > 72*time.Hour {
		t.Errorf("after an hour skipped the wall clock is %v behind", d)
	}
}
