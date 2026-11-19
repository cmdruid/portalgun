package red

import (
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §11 ("Proposed for phase P"): red accepts tunnels for one machine key in a burst of four, then one every fifteen seconds; a refused tunnel is not counted, and each key has a pace of its own (P-C16).
func TestTunnelPace(t *testing.T) {
	a, b := newPortal(t, "alpha").pub, newPortal(t, "beta").pub
	p := newTunnelPace(defaultTunnelBurst, defaultTunnelEvery)
	s := time.Second
	steps := []struct {
		key  signed.PublicKey
		at   time.Duration
		want bool
	}{
		{a, 0, true}, {a, 0, true}, {a, 0, true}, {a, 0, true},
		{a, 0, false},
		{b, 0, true}, // another key's pace is its own
		{a, 14 * s, false},
		{a, 15 * s, true},
		{a, 15 * s, false},
		{a, 29 * s, false}, // refusals do not push the next one back
		{a, 30 * s, true},
		// After a long quiet, the burst is whole again, and no more.
		{a, 10 * time.Minute, true}, {a, 10 * time.Minute, true}, {a, 10 * time.Minute, true}, {a, 10 * time.Minute, true},
		{a, 10 * time.Minute, false},
	}
	for i, st := range steps {
		if got := p.allow(st.key, st.at); got != st.want {
			t.Fatalf("step %d at %v: %v, want %v", i, st.at, got, st.want)
		}
	}
	// keep forgets keys that left the file, and keys whose bucket is full.
	p.keep(func(k signed.PublicKey) bool { return k == a }, 10*time.Minute)
	if _, ok := p.full[b]; ok || len(p.full) != 1 {
		t.Fatalf("after keep: %d keys", len(p.full))
	}
	p.keep(func(signed.PublicKey) bool { return true }, time.Hour)
	if len(p.full) != 0 {
		t.Fatal("a key whose bucket is full again is kept")
	}
}

// Proves SPEC §11 ("Proposed for phase P"): with nothing configured the pace of tunnels is four, then one every fifteen seconds; neither may be negative (P-C16).
func TestPaceOf(t *testing.T) {
	if burst, every, ok := paceOf(Config{}); !ok || burst != 4 || every != 15*time.Second {
		t.Fatalf("defaults %d %v %v", burst, every, ok)
	}
	if burst, every, ok := paceOf(Config{TunnelBurst: 9, TunnelEvery: time.Second}); !ok || burst != 9 || every != time.Second {
		t.Fatalf("set %d %v %v", burst, every, ok)
	}
	for _, c := range []Config{{TunnelBurst: -1}, {TunnelEvery: -time.Second}} {
		if _, _, ok := paceOf(c); ok {
			t.Errorf("%+v accepted", c)
		}
		if _, err := New(Config{TunnelBurst: c.TunnelBurst, TunnelEvery: c.TunnelEvery}); err == nil {
			t.Errorf("New with %+v", c)
		}
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a fifth tunnel from one machine key within its pace is closed once the key is proven, before red sends it anything; the machine's live tunnel is not displaced; the refusals are logged at most once a minute with the count not logged; a key in no grant never enters the pace; and the pace refills by the clock (P-C16).
func TestTunnelPaceRefusesFifth(t *testing.T) {
	clk := testutil.NewClock(time.Unix(1_800_000_000, 0))
	f := newFixture(t, fixtureOpts{config: func(c *Config) { c.Clock = clk }})
	p, stranger := newPortal(t, "alpha"), newPortal(t, "stranger")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	var live *blue
	for range 4 {
		live = f.mustBlue(p, nil)
	}
	testutil.Eventually(t, within, "the fourth tunnel the live one", func() bool {
		return strings.Count(f.log.String(), "tunnel replaced") == 3
	})
	const line = "tunnel refused: the machine reconnects too often"
	for i := range 2 {
		if _, err := f.dialBlue(p, nil); err == nil {
			t.Fatalf("reconnection %d over the pace accepted", 5+i)
		}
	}
	// The line is written once for the two, and the second counted.
	testutil.Eventually(t, within, "the second refusal counted", func() bool {
		f.r.impl.mu.Lock()
		defer f.r.impl.mu.Unlock()
		return f.r.impl.paceLog.unlogged == 1
	})
	testutil.Eventually(t, within, "one line for two refusals", func() bool { return strings.Count(f.log.String(), line) == 1 })
	select {
	case <-live.b.Done():
		t.Fatal("a refused reconnection displaced the live tunnel")
	default:
	}
	if strings.Count(f.log.String(), "tunnel replaced") != 3 || !f.r.Connected(p.pub) {
		t.Fatal("a refused reconnection displaced the live tunnel")
	}
	f.echoConn("app." + zone)
	if live.streams() != 1 {
		t.Fatal("the live tunnel does not carry its name")
	}
	// A key in no grant is refused as before, and holds no pace.
	for range 6 {
		if _, err := f.dialBlue(stranger, nil); err == nil {
			t.Fatal("a stranger's tunnel accepted")
		}
	}
	f.r.impl.mu.Lock()
	_, held := f.r.impl.pace.full[stranger.pub]
	n := len(f.r.impl.pace.full)
	f.r.impl.mu.Unlock()
	if held || n != 1 {
		t.Fatalf("pace holds the stranger %v, %d keys", held, n)
	}
	// Fifteen seconds on, one more is accepted, and displaces the live one.
	clk.Advance(defaultTunnelEvery)
	f.mustBlue(p, nil)
	testutil.Eventually(t, within, "the live tunnel displaced", func() bool {
		select {
		case <-live.b.Done():
			return true
		default:
			return false
		}
	})
	// A minute after the line, the next refusal is logged with the one not
	// logged.
	clk.Advance(paceLogEvery)
	for range 4 {
		f.mustBlue(p, nil)
	}
	if _, err := f.dialBlue(p, nil); err == nil {
		t.Fatal("a fifth reconnection after the refill accepted")
	}
	testutil.Eventually(t, within, "the second line, with the one not logged", func() bool {
		return strings.Count(f.log.String(), line) == 2 && strings.Contains(f.log.String(), "not_logged=1")
	})
}
