package red

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/tunnel"
)

// stalledFrom dials red from ip and sends a hello naming the tunnel with its
// protocol, then nothing more: a tunnel stalled in its handshake.
func (f *fixture) stalledFrom(ip string) net.Conn {
	f.t.Helper()
	c := f.dialFrom(ip)
	if _, err := c.Write(rawHello(f.t, tunnelHost, []string{tunnel.Protocol})); err != nil {
		f.t.Fatal(err)
	}
	return c
}

// slowHandshakes makes red wait long for a tunnel's handshake, so that only
// an eviction ends a stalled one within a test.
func slowHandshakes(c *Config) { c.Tunnel.HandshakeTimeout = time.Minute }

// Proves SPEC §11: when the total is full, the connection that has waited longest for its hello is closed, with nothing sent, for the new one, and the newer waiting ones stay.
func TestOldestWaitingEvicted(t *testing.T) {
	f := limitsFixture(t, func(c *Config) { c.MaxConns, c.Reserve = 4, 1 })
	var silent []net.Conn
	for i := range 4 {
		silent = append(silent, f.dialFrom("127.0.0."+string(rune('2'+i))))
		f.waitCounts("one more waiting", func(c counts) bool { return c.waiting == i+1 })
	}
	newest := f.dialFrom("127.0.0.6")
	expectRefused(t, silent[0])
	f.waitLog("limit=" + evictedWaiting + " full=" + limitTotal)
	f.waitCounts("the house full again", func(c counts) bool { return c.total == 4 && c.waiting == 4 })
	// The newer silent ones are still there: each can still say hello.
	for _, c := range silent[1:] {
		h := rawHello(t, "app."+zone, nil)
		if _, err := c.Write(h); err != nil {
			t.Fatal(err)
		}
		roundTrip(t, c, h, false)
	}
	f.waitCounts("one still waiting", func(c counts) bool { return c.browsers == 3 && c.waiting == 1 })
	_ = newest.Close()
	f.waitCounts("none waiting", func(c counts) bool { return c.total == 3 && c.waiting == 0 })
}

// Proves SPEC §11: one source may have eight waiting; a ninth closes that source's own longest-waiting connection, with nothing sent.
func TestNinthWaitingFromSource(t *testing.T) {
	f := limitsFixture(t, nil)
	other := f.dialFrom("127.0.0.3") // older, from another source
	var silent []net.Conn
	for i := range 8 {
		silent = append(silent, f.dialFrom("127.0.0.2"))
		f.waitCounts("one more waiting", func(c counts) bool { return c.waiting == i+2 })
	}
	f.dialFrom("127.0.0.2")
	expectRefused(t, silent[0])
	f.waitLog("limit=" + evictedWaiting + " full=" + limitWaitingSource)
	f.waitCounts("nine waiting", func(c counts) bool { return c.waiting == 9 })
	for _, c := range []net.Conn{other, silent[1]} {
		h := rawHello(t, "app."+zone, nil)
		if _, err := c.Write(h); err != nil {
			t.Fatal(err)
		}
		roundTrip(t, c, h, false)
	}
}

// Proves SPEC §11: when the tunnel handshakes are full, the one longest in its handshake is closed for the new one; when a source's are full, that source's oldest and nobody else's.
func TestStalledHandshakesEvicted(t *testing.T) {
	f := newFixture(t, fixtureOpts{config: func(c *Config) {
		slowHandshakes(c)
		c.MaxTunnelHandshakes, c.MaxTunnelHandshakesPerSource = 3, 2
	}})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	handshakes := func(n int) {
		t.Helper()
		f.waitCounts("tunnel handshakes", func(c counts) bool { return c.handshakes == n && c.total == 0 })
	}
	s1 := f.stalledFrom("127.0.0.2")
	handshakes(1)
	s2 := f.stalledFrom("127.0.0.3")
	handshakes(2)
	s3 := f.stalledFrom("127.0.0.4")
	handshakes(3)
	s4 := f.stalledFrom("127.0.0.5")
	expectClosed(t, s1)
	f.waitLog("limit=" + evictedHandshake + " full=" + limitTunnelHandshakes)
	handshakes(3)
	f.stalledFrom("127.0.0.5") // s5: .5 has one; the oldest of all goes
	expectClosed(t, s2)
	handshakes(3)
	f.stalledFrom("127.0.0.5") // s6: .5 has two; its own oldest (s4) goes, not s3
	expectClosed(t, s4)
	f.waitLog("limit=" + evictedHandshake + " full=" + limitTunnelHandshakesSource)
	handshakes(3)
	f.stalledFrom("127.0.0.6") // s3 is still the oldest of all
	expectClosed(t, s3)
	handshakes(3)
}

// Proves SPEC §11: a real machine gets through while the tunnel handshakes are full of stalled ones: it closes the oldest, and its tunnel comes up.
func TestPortalPassesStalledHandshakes(t *testing.T) {
	f := newFixture(t, fixtureOpts{config: func(c *Config) {
		slowHandshakes(c)
		c.MaxTunnelHandshakes = 4
	}})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	var stalled []net.Conn
	for i := range 4 {
		stalled = append(stalled, f.stalledFrom("127.0.0."+string(rune('2'+i))))
		f.waitCounts("one more handshake", func(c counts) bool { return c.handshakes == i+1 })
	}
	f.mustBlue(p, nil)
	expectClosed(t, stalled[0])
	f.waitCounts("three stalled left", func(c counts) bool { return c.handshakes == 3 })
	f.echoFrom("127.0.0.9", "app."+zone)
	for _, c := range stalled[1:] {
		_ = c.Close()
	}
	f.waitCounts("no handshakes", func(c counts) bool { return c.handshakes == 0 && c.handshakeSources == 0 })
}

// Proves SPEC §11: red's counts and queues return to zero after a storm of
// connections ending in every way, evictions of waiting connections and of
// tunnel handshakes included.
func TestStormWithEvictions(t *testing.T) {
	f := newFixture(t, fixtureOpts{helloTimeout: 300 * time.Millisecond, config: func(c *Config) {
		c.MaxConns, c.Reserve = 30, 10
		c.MaxWaitingPerSource = 2
		c.MaxTunnelHandshakes, c.MaxTunnelHandshakesPerSource = 3, 1
		c.MaxPerNameSource = 3
		c.Tunnel.HandshakeTimeout = time.Second
	}})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	f.mustBlue(p, nil)

	appHello := rawHello(t, "app."+zone, nil)
	hellos := map[int][]byte{
		2: []byte("GET / HTTP/1.1\r\n\r\n"),
		3: rawHello(t, "nobody."+zone, nil),
		5: rawHello(t, tunnelHost, []string{tunnel.Protocol}),
		6: rawHello(t, "app."+zone, []string{challengeProto}),
	}
	var wg sync.WaitGroup
	for i := range 280 {
		kind := i % 7
		ip := "127.0.4." + string(rune('0'+i%10))
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
			c, err := d.Dial("tcp", f.addr)
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(within))
			switch kind {
			case 0: // a full round trip, then the client goes
				if _, err := c.Write(appHello); err == nil {
					_, _ = io.ReadFull(c, make([]byte, len(appHello)))
				}
				return
			case 1: // nothing sent: too slow, or evicted
			case 4: // the hello, then gone at once
				_, _ = c.Write(appHello)
				return
			default:
				_, _ = c.Write(hellos[kind])
			}
			_, _ = io.Copy(io.Discard, c) // until red closes it
		}()
	}
	wg.Wait()
	f.waitCounts("every count at zero", func(c counts) bool { return c == (counts{}) })
	f.waitLog("limit=" + evictedWaiting)
	f.waitLog("limit=" + evictedHandshake)

	// The machine still connects, and a browser still passes.
	f.mustBlue(p, nil)
	f.echoFrom("127.0.5.1", "app."+zone)
}
