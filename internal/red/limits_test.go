package red

import (
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

func TestSourceOf(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		// Proves SPEC §11: a source is one IPv4 address.
		{"192.0.2.7", "192.0.2.7/32"},
		// Proves SPEC §11: an IPv4-mapped IPv6 address is the IPv4 source it maps.
		{"::ffff:192.0.2.7", "192.0.2.7/32"},
		// Proves SPEC §11: a source is one IPv6 /64.
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"},
		// Proves SPEC §11: two IPv6 addresses in one /64 are one source.
		{"2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"},
		// Proves SPEC §11: an IPv6 address in the next /64 is another source.
		{"2001:db8:1:3::1", "2001:db8:1:3::/64"},
		// Proves SPEC §11: a zone does not make another source.
		{"fe80::1%eth0", "fe80::/64"},
	}
	for _, c := range cases {
		got, ok := sourceOf(netip.MustParseAddr(c.addr))
		if !ok || got.String() != c.want {
			t.Errorf("%s: %v %v, want %s", c.addr, got, ok, c.want)
		}
	}
	// Proves SPEC §11: an address that is not valid has no source.
	if _, ok := sourceOf(netip.Addr{}); ok {
		t.Error("the zero address has a source")
	}
}

func TestLimiter(t *testing.T) {
	src := func(s string) netip.Prefix {
		p, ok := sourceOf(netip.MustParseAddr(s))
		if !ok {
			t.Fatal(s)
		}
		return p
	}
	pa, pb := newPortal(t, "alpha").pub, newPortal(t, "beta").pub
	app, web := mustName(t, "app."+zone), mustName(t, "web."+zone)

	// step is one connection: accepted from a source, then perhaps routed.
	type step struct {
		src       string
		portal    signed.PublicKey
		name      string // empty: not routed
		challenge bool
		want      string // the refusal expected, or ""
	}
	lim := limits{total: 6, perSource: 3, perPortal: 3, perName: 2, perNameSource: 1, challenges: 2}
	cases := []struct {
		what  string
		steps []step
	}{
		// Proves SPEC §11: red passes at most its total of connections.
		{"total", []step{{src: "192.0.2.1"}, {src: "192.0.2.2"}, {src: "192.0.2.3"}, {src: "192.0.2.4"}, {src: "192.0.2.5"}, {src: "192.0.2.6"}, {src: "192.0.2.7", want: limitTotal}}},
		// Proves SPEC §11: red passes at most so many connections from one source.
		{"source", []step{{src: "192.0.2.1"}, {src: "192.0.2.1"}, {src: "192.0.2.1"}, {src: "192.0.2.1", want: limitSource}, {src: "192.0.2.2"}}},
		// Proves SPEC §11: the addresses of one IPv6 /64 share one source's count.
		{"ipv6 /64", []step{{src: "2001:db8::1"}, {src: "2001:db8::2"}, {src: "2001:db8::ffff:3"}, {src: "2001:db8::4", want: limitSource}, {src: "2001:db8:0:1::1"}}},
		// Proves SPEC §11: red passes at most so many connections for one portal.
		{"portal", []step{
			{src: "192.0.2.1", portal: pa, name: "app"}, {src: "192.0.2.2", portal: pa, name: "web"},
			{src: "192.0.2.3", portal: pa, name: "x"}, {src: "192.0.2.4", portal: pa, name: "y", want: limitPortal},
		}},
		// Proves SPEC §11: red passes at most so many connections for one name.
		{"name", []step{
			{src: "192.0.2.1", portal: pa, name: "app"}, {src: "192.0.2.2", portal: pa, name: "app"},
			{src: "192.0.2.3", portal: pa, name: "app", want: limitName}, {src: "192.0.2.4", portal: pb, name: "web"},
		}},
		// Proves SPEC §11: red passes at most so many connections for one name from one source.
		{"name-source", []step{
			{src: "192.0.2.1", portal: pa, name: "app"}, {src: "192.0.2.1", portal: pa, name: "app", want: limitNameSource},
			{src: "192.0.2.1", portal: pa, name: "web"}, {src: "192.0.2.2", portal: pa, name: "app"},
		}},
		// Proves SPEC §11: challenge handshakes count apart from the name's,
		// the name-and-source's and the portal's limits, a few at a time.
		{"challenges", []step{
			{src: "192.0.2.1", portal: pa, name: "app"}, {src: "192.0.2.2", portal: pa, name: "app"},
			{src: "192.0.2.1", portal: pa, name: "app", challenge: true},
			{src: "192.0.2.1", portal: pa, name: "app", challenge: true},
			{src: "192.0.2.3", portal: pa, name: "app", challenge: true, want: limitChallenges},
			{src: "192.0.2.3", portal: pa, name: "web", challenge: true},
		}},
	}
	for _, c := range cases {
		l := newLimiter(lim)
		var held []*place
		for i, s := range c.steps {
			p, reason := l.accept(src(s.src))
			if p != nil && s.name != "" {
				n := app
				switch s.name {
				case "web":
					n = web
				case "x", "y":
					n = mustName(t, s.name+"."+zone)
				}
				reason = p.enter(s.portal, n, s.challenge)
				if reason != "" {
					p.release()
					p = nil
				}
			}
			if reason != s.want {
				t.Errorf("%s: step %d: refused %q, want %q", c.what, i, reason, s.want)
			}
			if p != nil {
				held = append(held, p)
			}
		}
		for _, p := range held {
			p.release()
			p.release() // a second release changes nothing
		}
		if got := l.counts(); got != (counts{}) {
			t.Errorf("%s: counts left after every release: %+v", c.what, got)
		}
	}

	// Proves SPEC §11: a tunnel that is up holds no place in the total or its
	// source's count.
	l := newLimiter(lim)
	p, _ := l.accept(src("192.0.2.1"))
	p.leave()
	if got := l.counts(); got != (counts{}) {
		t.Errorf("a tunnel that left still counts: %+v", got)
	}
	p.release()
	if got := l.counts(); got != (counts{}) {
		t.Errorf("release after leave: %+v", got)
	}
}

// dialFrom connects to red from the loopback address ip.
func (f *fixture) dialFrom(ip string) net.Conn {
	f.t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
	c, err := d.Dial("tcp", f.addr)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { c.Close() })
	return c
}

// echoFrom is echoConn from the loopback address ip.
func (f *fixture) echoFrom(ip, sni string, protos ...string) net.Conn {
	f.t.Helper()
	c := f.dialFrom(ip)
	h := rawHello(f.t, sni, protos)
	if _, err := c.Write(h); err != nil {
		f.t.Fatal(err)
	}
	roundTrip(f.t, c, h, false)
	return c
}

// refusedFrom dials red from ip, sends a hello for sni, and checks that red
// closes the connection with nothing sent.
func (f *fixture) refusedFrom(ip, sni string, protos ...string) {
	f.t.Helper()
	c := f.dialFrom(ip)
	_, _ = c.Write(rawHello(f.t, sni, protos)) // red may close before it reads
	expectRefused(f.t, c)
}

func (f *fixture) counts() counts { return f.r.impl.lim.counts() }

// waitTotal waits until red counts n connections in all.
func (f *fixture) waitTotal(n int) {
	f.t.Helper()
	testutil.Eventually(f.t, within, "the total of connections", func() bool { return f.counts().total == n })
}

// waitLog waits until red's log holds s. A refusal is logged after the
// connection is closed.
func (f *fixture) waitLog(s string) {
	f.t.Helper()
	testutil.Eventually(f.t, within, "the log line", func() bool { return strings.Contains(f.log.String(), s) })
}

// limitsFixture is red with two portals, alpha (app, web) and beta (other),
// both connected with echo blues.
func limitsFixture(t *testing.T, cfg func(*Config)) *fixture {
	f := newFixture(t, fixtureOpts{config: cfg})
	pa, pb := newPortal(t, "alpha"), newPortal(t, "beta")
	f.load(f.goodStatement(1), f.grantFor(pa, 1, "app."+zone, "web."+zone), f.grantFor(pb, 1, "other."+zone))
	f.serve()
	f.mustBlue(pa, nil)
	f.mustBlue(pb, nil)
	return f
}

func TestConnectionLimits(t *testing.T) {
	type conn struct{ ip, host string }
	cases := []struct {
		what   string
		reason string
		cfg    func(*Config)
		fill   []conn
		over   conn
		others []conn
	}{
		// Proves SPEC §11: red passes at most 2000 connections in all, and closes the next with nothing sent.
		{"total", limitTotal, func(c *Config) { c.MaxConns = 3 },
			[]conn{{"127.0.0.1", "app"}, {"127.0.0.2", "web"}, {"127.0.0.3", "other"}},
			conn{"127.0.0.4", "app"}, nil},
		// Proves SPEC §11: red passes at most 100 connections from one source, and closes the next with nothing sent.
		{"source", limitSource, func(c *Config) { c.MaxPerSource = 2 },
			[]conn{{"127.0.0.1", "app"}, {"127.0.0.1", "web"}},
			conn{"127.0.0.1", "other"}, []conn{{"127.0.0.2", "app"}}},
		// Proves SPEC §11: red passes at most 1000 connections for one blue portal, and closes the next with nothing sent.
		{"portal", limitPortal, func(c *Config) { c.MaxPerPortal = 2 },
			[]conn{{"127.0.0.1", "app"}, {"127.0.0.2", "web"}},
			conn{"127.0.0.3", "app"}, []conn{{"127.0.0.3", "other"}}},
		// Proves SPEC §11: red passes at most 200 connections for one name, and closes the next with nothing sent.
		{"name", limitName, func(c *Config) { c.MaxPerName = 2 },
			[]conn{{"127.0.0.1", "app"}, {"127.0.0.2", "app"}},
			conn{"127.0.0.3", "app"}, []conn{{"127.0.0.3", "web"}, {"127.0.0.3", "other"}}},
		// Proves SPEC §11: red passes at most 20 connections for one name from one source, and closes the next with nothing sent.
		{"name-source", limitNameSource, func(c *Config) { c.MaxPerNameSource = 2 },
			[]conn{{"127.0.0.1", "app"}, {"127.0.0.1", "app"}},
			conn{"127.0.0.1", "app"}, []conn{{"127.0.0.2", "app"}, {"127.0.0.1", "web"}}},
	}
	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			f := limitsFixture(t, c.cfg)
			var open []net.Conn
			for _, k := range c.fill {
				open = append(open, f.echoFrom(k.ip, k.host+"."+zone))
			}
			f.refusedFrom(c.over.ip, c.over.host+"."+zone)
			want := "limit=" + c.reason
			if c.reason != limitTotal && c.reason != limitSource {
				want += " name=" + c.over.host + "." + zone // a name only once it has passed the name rules
			}
			f.waitLog(want)
			for _, k := range c.others {
				f.echoFrom(k.ip, k.host+"."+zone)
			}
			// The ones under the limit still work.
			for _, oc := range open {
				roundTrip(t, oc, []byte("still here"), true)
			}
			// Closing one frees its place.
			_ = open[0].Close()
			f.waitTotal(len(c.fill) - 1 + len(c.others))
			f.echoFrom(c.over.ip, c.over.host+"."+zone)
		})
	}
}

// Proves SPEC §11: a name whose ordinary connections are at its limit still
// passes challenge handshakes, eight at a time, which count toward neither
// the name's, the name-and-source's nor the portal's limit; the ninth is
// closed with nothing sent.
func TestChallengeHandshakesCountApart(t *testing.T) {
	f := limitsFixture(t, func(c *Config) { c.MaxPerPortal, c.MaxPerName, c.MaxPerNameSource = 2, 2, 1 })
	f.echoFrom("127.0.0.1", "app."+zone)
	f.echoFrom("127.0.0.2", "app."+zone)
	f.refusedFrom("127.0.0.3", "app."+zone)
	// Offering another protocol beside the challenge's is an ordinary hello.
	f.refusedFrom("127.0.0.3", "app."+zone, "acme-tls/1", "http/1.1")

	var challenges []net.Conn
	for range 8 {
		challenges = append(challenges, f.echoFrom("127.0.0.1", "app."+zone, "acme-tls/1"))
	}
	f.refusedFrom("127.0.0.4", "app."+zone, "acme-tls/1")
	f.waitLog("limit=" + limitChallenges + " name=app." + zone)
	// Another name's challenge handshakes have their own count.
	f.echoFrom("127.0.0.4", "other."+zone, "acme-tls/1")

	_ = challenges[0].Close()
	f.waitTotal(2 + 7 + 1)
	f.echoFrom("127.0.0.4", "app."+zone, "acme-tls/1")
}

// Proves SPEC §11: a blue portal's tunnel, once up, holds no place in the
// total.
func TestTunnelHoldsNoPlace(t *testing.T) {
	f := limitsFixture(t, func(c *Config) { c.MaxConns = 2 })
	if got := f.counts(); got != (counts{}) {
		t.Fatalf("two tunnels up hold places: %+v", got)
	}
	f.echoFrom("127.0.0.1", "app."+zone)
	f.echoFrom("127.0.0.2", "other."+zone)
	f.refusedFrom("127.0.0.3", "web."+zone)
}

// Proves SPEC §11: a blue portal can connect while browser connections fill
// its portal's and its name's limits.
func TestTunnelPassesFullPortal(t *testing.T) {
	f := newFixture(t, fixtureOpts{config: func(c *Config) { c.MaxPerPortal, c.MaxPerName = 1, 1 }})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	f.mustBlue(p, nil)
	old := f.echoFrom("127.0.0.2", "app."+zone)
	f.refusedFrom("127.0.0.3", "app."+zone)

	// A second tunnel from the same portal replaces the first, which takes
	// its browser connections with it.
	if _, err := f.dialBlue(p, nil); err != nil {
		t.Fatalf("the portal could not connect: %v", err)
	}
	expectClosed(t, old)
	f.waitTotal(0)
	f.echoFrom("127.0.0.3", "app."+zone)
}

// Proves SPEC §11: a blue portal's tunnel counts toward its source's count
// until it is up.
func TestTunnelCountsUntilUp(t *testing.T) {
	f := newFixture(t, fixtureOpts{config: func(c *Config) { c.MaxPerSource = 1 }})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	f.mustBlue(p, nil)                   // from 127.0.0.1, which it no longer holds once up
	f.echoFrom("127.0.0.1", "app."+zone) // fills 127.0.0.1's count
	if _, err := f.dialBlue(p, nil); err == nil {
		t.Fatal("a tunnel from a full source was let in")
	}
}

// Proves SPEC §11: red's counts return to zero once every connection has
// ended, whatever ended it: a hello too slow, a bad hello, a name no grant
// holds, a portal offline, a limit, a client gone, a grant removing the
// name, a tunnel replaced, red stopping.
func TestCountsReturnToZero(t *testing.T) {
	f := newFixture(t, fixtureOpts{helloTimeout: 300 * time.Millisecond, config: func(c *Config) {
		c.MaxPerNameSource = 3
		c.MaxPerSource = 30
	}})
	p, idle := newPortal(t, "alpha"), newPortal(t, "idle")
	statement := f.goodStatement(1)
	f.load(statement, f.grantFor(p, 1, "app."+zone, "gone."+zone), f.grantFor(idle, 1, "idle."+zone))
	f.serve()
	f.mustBlue(p, nil)

	appHello := rawHello(t, "app."+zone, nil)
	hellos := map[int][]byte{
		2: []byte("GET / HTTP/1.1\r\n\r\n"),
		3: rawHello(t, "nobody."+zone, nil),
		4: rawHello(t, "idle."+zone, nil),
		5: appHello,
		6: rawHello(t, tunnelHost, nil),
	}
	var wg sync.WaitGroup
	for i := range 210 {
		kind := i % 7
		ip := "127.0.1." + string(rune('0'+i%10))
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
			case 1: // nothing sent: the hello is too slow
			case 5: // the hello, then gone at once
				_, _ = c.Write(appHello)
				return
			default:
				_, _ = c.Write(hellos[kind])
			}
			_, _ = io.Copy(io.Discard, c) // until red closes it
		}()
	}
	wg.Wait()
	f.waitTotal(0)
	if got := f.counts(); got != (counts{}) {
		t.Fatalf("counts after the storm: %+v", got)
	}

	// Connections ended by a grant removing their name, and by their tunnel
	// being replaced.
	var held []net.Conn
	for i := range 3 {
		held = append(held, f.echoFrom("127.0.2."+string(rune('1'+i)), "gone."+zone))
		held = append(held, f.echoFrom("127.0.2."+string(rune('1'+i)), "app."+zone))
	}
	f.load(statement, f.grantFor(p, 2, "app."+zone), f.grantFor(idle, 1, "idle."+zone))
	for i := 0; i < len(held); i += 2 {
		expectClosed(t, held[i])
	}
	f.mustBlue(p, nil)
	for i := 1; i < len(held); i += 2 {
		expectClosed(t, held[i])
	}
	f.waitTotal(0)
	if got := f.counts(); got != (counts{}) {
		t.Fatalf("counts after removal and replacement: %+v", got)
	}

	// A connection ended by a limit; then connections ended by red
	// stopping: routed ones, and one still in its hello.
	for range 3 {
		f.echoFrom("127.0.3.1", "app."+zone)
	}
	f.refusedFrom("127.0.3.1", "app."+zone)
	f.echoFrom("127.0.3.1", "app."+zone, "acme-tls/1")
	f.dialFrom("127.0.3.2")
	f.waitTotal(5)
	if err := f.stop(); err != nil {
		t.Fatal(err)
	}
	if got := f.counts(); got != (counts{}) {
		t.Fatalf("counts after red stopped: %+v", got)
	}
}
