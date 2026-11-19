package red

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// Proves SPEC §11 ("Proposed for phase P"): a machine whose visitors never read holds at most 512 receive windows at red, its control stream's among them, so its 512th browser stream is refused as a busy machine is, the line gated with the count not logged; another machine is still served; and the windows are given back when the visitors go (P-C15).
func TestMemoryBudgetRefusesStream(t *testing.T) {
	mem := tunnel.NewMemory(tunnel.ProcessWindowMemory)
	f := newFixture(t, fixtureOpts{config: func(c *Config) {
		c.Tunnel.Memory = mem
		// One source and one name make every connection here: only the
		// window budget may refuse one.
		c.MaxPerSource, c.MaxPerName, c.MaxPerNameSource = 1000, 1000, 1000
	}})
	alpha, beta := newPortal(t, "alpha"), newPortal(t, "beta")
	f.load(f.goodStatement(1), f.grantFor(alpha, 1, "app."+zone), f.grantFor(beta, 1, "other."+zone))
	f.serve()

	// Alpha's service takes each stream and never reads it, until released.
	release := make(chan struct{})
	var taken atomic.Int64
	hold := func(c net.Conn, _ int) {
		taken.Add(1)
		<-release
		_ = c.Close()
	}
	var releaseOnce sync.Once
	letGo := func() { releaseOnce.Do(func() { close(release) }) }
	f.mustBlue(alpha, hold)
	f.mustBlue(beta, nil)
	t.Cleanup(letGo) // before the machines' own cleanups, which wait for their streams
	t.Cleanup(func() {
		if t.Failed() {
			for _, l := range strings.Split(f.log.String(), "\n") {
				if strings.Contains(l, "refused") {
					t.Log(l)
				}
			}
		}
	})
	base := mem.Used() // the control streams' windows, which are never refused
	if base == 0 {
		t.Fatal("the tunnels' control windows are not counted")
	}

	// 128 MiB of 256 KiB windows: the control stream's and 511 browsers'.
	const browsers = 511
	hello := rawHello(t, "app."+zone, nil)
	var visitors []net.Conn
	for i := 1; i <= browsers; i++ {
		c := f.dial()
		if _, err := c.Write(hello); err != nil {
			t.Fatal(err)
		}
		visitors = append(visitors, c)
		testutil.Eventually(t, within, "the machine to take the stream", func() bool { return taken.Load() == int64(i) })
	}
	const line = `msg="connection refused: limit reached" limit=portal`
	for i := range 2 {
		c := f.dial()
		if _, err := c.Write(hello); err != nil {
			t.Fatal(err)
		}
		expectRefused(t, c)
		if taken.Load() != browsers {
			t.Fatalf("stream %d beyond the budget reached the machine", browsers+1+i)
		}
	}
	testutil.Eventually(t, within, "one line for two refusals", func() bool {
		return strings.Count(f.log.String(), line) == 1
	})
	testutil.Eventually(t, within, "the second refusal counted", func() bool {
		f.r.impl.mu.Lock()
		defer f.r.impl.mu.Unlock()
		pt := f.r.impl.portals[alpha.pub]
		return pt != nil && pt.memoryLog.unlogged == 1
	})

	// Another machine's budget is its own.
	f.echoConn("other." + zone).Close()

	// The visitors go: every window they held is given back.
	for _, c := range visitors {
		_ = c.Close()
	}
	letGo()
	testutil.Eventually(t, within, "the windows given back", func() bool { return mem.Used() == base })
	// And alpha is served again.
	c := f.dial()
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	testutil.Eventually(t, within, "the machine to take a stream again", func() bool { return taken.Load() == browsers+1 })
	_ = c.Close()

	// With the tunnels gone, the process's budget is empty.
	if err := f.stop(); err != nil {
		t.Fatal(err)
	}
	testutil.Eventually(t, within, "the budget empty", func() bool { return mem.Used() == 0 })
}

// Proves SPEC §11 ("Proposed for phase P"): a tunnel whose key is in no grant is refused, and the line for it is logged at most once a minute in all, with the count not logged (audit D2).
func TestStrangerLineGated(t *testing.T) {
	clk := testutil.NewClock(time.Unix(1_800_000_000, 0))
	f := newFixture(t, fixtureOpts{config: func(c *Config) { c.Clock = clk }})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	const line = "reason=\"portal key is in no grant\""
	for range 3 {
		if _, err := f.dialBlue(newPortal(t, "stranger"), nil); err == nil {
			t.Fatal("a stranger's tunnel accepted")
		}
	}
	testutil.Eventually(t, within, "the other two counted", func() bool {
		f.r.impl.mu.Lock()
		defer f.r.impl.mu.Unlock()
		return f.r.impl.strangerLog.unlogged == 2
	})
	if n := strings.Count(f.log.String(), line); n != 1 {
		t.Fatalf("%d lines for three strangers, want 1:\n%s", n, f.log.String())
	}
	clk.Advance(strangerLogEvery)
	if _, err := f.dialBlue(newPortal(t, "stranger"), nil); err == nil {
		t.Fatal("a stranger's tunnel accepted")
	}
	testutil.Eventually(t, within, "the next line, with the two not logged", func() bool {
		return strings.Count(f.log.String(), line) == 2 && strings.Contains(f.log.String(), "not_logged=2")
	})
}
