package red

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/names"
)

// lop is one step of a limiter table test.
type lop struct {
	do     string // wait, enter, challenge, handshake, up, release, check
	id     string
	src    string   // wait: a letter (192.0.2.n) or an IPv6 address
	name   string   // enter, challenge: app, web, x, y, or other (machine beta's)
	want   string   // the refusal expected, or "gone" for a place no longer waiting
	evicts []string // the evictions expected, as "id:full", in order
	view   lview    // check
}

// lview is the part of a limiter's counts a table checks between steps.
type lview struct{ total, browsers, waiting, handshakes int }

func w(id, src string, evicts ...string) lop {
	return lop{do: "wait", id: id, src: src, evicts: evicts}
}
func wr(id, src, want string) lop  { return lop{do: "wait", id: id, src: src, want: want} }
func en(id, name, want string) lop { return lop{do: "enter", id: id, name: name, want: want} }
func ch(id, name, want string) lop { return lop{do: "challenge", id: id, name: name, want: want} }
func chEv(id, name string, evicts ...string) lop {
	return lop{do: "challenge", id: id, name: name, evicts: evicts}
}
func hs(id string, evicts ...string) lop { return lop{do: "handshake", id: id, evicts: evicts} }
func hsGone(id string) lop               { return lop{do: "handshake", id: id, want: "gone"} }
func up(id string) lop                   { return lop{do: "up", id: id} }
func rel(id string) lop                  { return lop{do: "release", id: id} }
func chk(total, browsers, waiting, handshakes int) lop {
	return lop{do: "check", view: lview{total, browsers, waiting, handshakes}}
}

func TestLimiterStages(t *testing.T) {
	src := func(s string) netip.Prefix {
		a := "192.0.2." + string(rune('0'+s[0]-'A'+1))
		if strings.Contains(s, ":") {
			a = s
		}
		p, ok := sourceOf(netip.MustParseAddr(a))
		if !ok {
			t.Fatal(s)
		}
		return p
	}
	pa, pb := newPortal(t, "alpha").pub, newPortal(t, "beta").pub
	nameOf := map[string]names.Name{}
	for _, n := range []string{"app", "web", "x", "y", "other"} {
		nameOf[n] = mustName(t, n+"."+zone)
	}
	base := limits{
		total: 6, reserve: 2, perSource: 3, waitingPerSource: 2,
		perPortal: 3, perName: 2, perNameSource: 1, challenges: 2, challengesPerSource: 1,
		handshakes: 3, handshakesPerSource: 2,
	}
	roomy := base
	roomy.perPortal, roomy.perName, roomy.perNameSource = 10, 10, 10
	wide := base
	wide.total = 10
	bare := base
	bare.total, bare.reserve = 2, 0

	cases := []struct {
		what string
		lim  limits
		ops  []lop
	}{
		// Proves SPEC §11: when the total is full, the connection that has waited longest for its hello is closed for the new one.
		{"total evicts the oldest waiting", base, []lop{
			w("a", "A"), w("b", "B"), w("c", "C"), w("d", "D"), w("e", "E"), w("f", "F"), chk(6, 0, 6, 0),
			w("g", "G", "a:"+limitTotal), w("h", "H", "b:"+limitTotal), chk(6, 0, 6, 0),
		}},
		// Proves SPEC §11: one source may have eight waiting; beyond that its own longest-waiting connection is closed for the new one.
		{"waiting per source", base, []lop{
			w("a1", "A"), w("a2", "A"), w("b", "B"),
			w("a3", "A", "a1:"+limitWaitingSource), w("a4", "A", "a2:"+limitWaitingSource), chk(3, 0, 3, 0),
		}},
		// Proves SPEC §11: a source over its waiting limit loses its own oldest, not an older connection of another source.
		{"waiting per source takes its own", base, []lop{
			w("b", "B"), w("a1", "A"), w("a2", "A"), w("a3", "A", "a1:"+limitWaitingSource), chk(3, 0, 3, 0),
		}},
		// Proves SPEC §11: an eviction for the source's waiting limit makes room in the total, so no second connection is closed.
		{"one eviction makes room", base, []lop{
			w("a1", "A"), w("a2", "A"), w("b", "B"), w("c", "C"), w("d", "D"), w("e", "E"), chk(6, 0, 6, 0),
			w("a3", "A", "a1:"+limitWaitingSource), chk(6, 0, 6, 0),
		}},
		// Proves SPEC §11: the addresses of one IPv6 /64 share one source's waiting limit.
		{"ipv6 /64 waiting", base, []lop{
			w("a", "2001:db8::1"), w("b", "2001:db8::2"), w("c", "2001:db8::ffff:3", "a:"+limitWaitingSource),
			w("d", "2001:db8:0:1::1"), chk(3, 0, 3, 0),
		}},
		// Proves SPEC §11: browsers' connections fill the total only up to the reserve short, while waiting connections are still admitted and never evict a browser's.
		{"reserve", roomy, []lop{
			w("1", "A"), en("1", "app", ""), w("2", "B"), en("2", "app", ""),
			w("3", "C"), en("3", "app", ""), w("4", "D"), en("4", "app", ""), chk(4, 4, 0, 0),
			w("5", "E"), en("5", "app", limitTotal), chk(5, 4, 1, 0),
			w("6", "F"), w("7", "G", "5:"+limitTotal), chk(6, 4, 2, 0),
			w("8", "H", "6:"+limitTotal), chk(6, 4, 2, 0),
			rel("1"), w("9", "I"), chk(6, 3, 3, 0), en("7", "web", ""), chk(6, 4, 2, 0),
		}},
		// Proves SPEC §11: challenge handshakes count toward the total and stop at the reserve like browsers' connections.
		{"challenges in the reserve", base, []lop{
			w("1", "A"), ch("1", "app", ""), w("2", "B"), ch("2", "app", ""),
			w("3", "C"), en("3", "app", ""), w("4", "D"), en("4", "app", ""), chk(4, 4, 0, 0),
			w("5", "E"), ch("5", "web", limitTotal), en("5", "web", limitTotal), chk(5, 4, 1, 0),
		}},
		// Proves SPEC §11: when the total is full and nothing is waiting, the new connection is closed.
		{"nothing to evict", bare, []lop{
			w("a", "A"), en("a", "app", ""), w("b", "B"), en("b", "web", ""), wr("c", "C", limitTotal), chk(2, 2, 0, 0),
		}},
		// Proves SPEC §11: a source's hundred counts its browsers' connections, from when the hello is read, not its waiting ones.
		{"source counts browsers", base, []lop{
			w("a1", "A"), en("a1", "app", ""), w("a2", "A"), en("a2", "web", ""), w("a3", "A"), en("a3", "x", ""), chk(3, 3, 0, 0),
			w("a4", "A"), w("a5", "A"), chk(5, 3, 2, 0),
			en("a4", "other", limitSource), w("b", "B"), en("b", "other", ""),
		}},
		// Proves SPEC §11: a challenge handshake counts toward its source's hundred.
		{"challenges count toward the source", base, []lop{
			w("1", "A"), ch("1", "app", ""), w("2", "A"), ch("2", "web", ""), w("3", "A"), en("3", "app", ""),
			w("4", "A"), en("4", "web", limitSource),
		}},
		// Proves SPEC §11: red passes at most so many connections for one machine.
		{"machine", base, []lop{
			w("1", "A"), en("1", "app", ""), w("2", "B"), en("2", "web", ""), w("3", "C"), en("3", "x", ""),
			w("4", "D"), en("4", "y", limitPortal), w("5", "E"), en("5", "other", ""),
		}},
		// Proves SPEC §11: red passes at most so many connections for one name.
		{"name", base, []lop{
			w("1", "A"), en("1", "app", ""), w("2", "B"), en("2", "app", ""),
			w("3", "C"), en("3", "app", limitName), en("3", "other", ""),
		}},
		// Proves SPEC §11: red passes at most so many connections for one name from one source.
		{"name-source", base, []lop{
			w("1", "A"), en("1", "app", ""), w("2", "A"), en("2", "app", limitNameSource),
			en("2", "web", ""), w("3", "B"), en("3", "app", ""),
		}},
		// Proves SPEC §11: challenge handshakes count apart from the name's, the name-and-source's and the machine's limits, a few at a time.
		{"challenges", wide, []lop{
			w("1", "A"), en("1", "app", ""), w("2", "B"), en("2", "app", ""),
			w("3", "A"), ch("3", "app", ""), w("4", "C"), ch("4", "app", ""), chk(4, 4, 0, 0),
			w("5", "D"), chEv("5", "app", "3:"+limitChallenges), w("6", "D"), ch("6", "web", ""), chk(5, 5, 0, 0),
		}},
		// Proves SPEC §11: one source cannot hold all of a name's challenge places: beyond its share, its own oldest challenge handshake for the name is closed for the new one.
		{"challenges per source", wide, []lop{
			w("1", "A"), ch("1", "app", ""), w("2", "A"), chEv("2", "app", "1:"+limitChallengesSource),
			w("3", "A"), chEv("3", "app", "2:"+limitChallengesSource), chk(1, 1, 0, 0),
			w("4", "A"), ch("4", "web", ""), chk(2, 2, 0, 0),
		}},
		// Proves SPEC §11: a source beyond its share of a name's challenge places loses its own oldest, not an older one of another source.
		{"challenges per source takes its own", wide, []lop{
			w("b", "B"), ch("b", "app", ""), w("a1", "A"), ch("a1", "app", ""),
			w("a2", "A"), chEv("a2", "app", "a1:"+limitChallengesSource), chk(2, 2, 0, 0),
			w("c", "C"), chEv("c", "app", "b:"+limitChallenges), chk(2, 2, 0, 0),
		}},
		// Proves SPEC §11: when a name's challenge places are full, its oldest challenge handshake is closed for the new one rather than the new one refused.
		{"challenges evict the oldest", wide, []lop{
			w("a", "A"), ch("a", "app", ""), w("b", "B"), ch("b", "app", ""),
			w("c", "C"), chEv("c", "app", "a:"+limitChallenges), w("d", "D"), chEv("d", "app", "b:"+limitChallenges),
			chk(2, 2, 0, 0),
		}},
		// Proves SPEC §11: an eviction for the source's share of challenge places makes room, so no second challenge handshake is closed.
		{"one challenge eviction makes room", wide, []lop{
			w("a1", "A"), ch("a1", "app", ""), w("b", "B"), ch("b", "app", ""),
			w("a2", "A"), chEv("a2", "app", "a1:"+limitChallengesSource), chk(2, 2, 0, 0),
		}},
		// Proves SPEC §11: a challenge handshake closed for a newer one, then released by its own goroutine, is released once.
		{"evicted challenge released once", wide, []lop{
			w("a1", "A"), ch("a1", "app", ""), w("a2", "A"), chEv("a2", "app", "a1:"+limitChallengesSource),
			rel("a1"), rel("a1"), chk(1, 1, 0, 0), rel("a2"), chk(0, 0, 0, 0),
		}},
		// Proves SPEC §11: a tunnel in its handshake leaves the total.
		{"handshake leaves the total", base, []lop{
			w("t", "A"), hs("t"), chk(0, 0, 0, 1),
			w("b", "B"), w("c", "C"), w("d", "D"), w("e", "E"), w("f", "F"), w("g", "G"), chk(6, 0, 6, 1),
			w("h", "H", "b:"+limitTotal), chk(6, 0, 6, 1),
		}},
		// Proves SPEC §11: a tunnel in its handshake does not count toward its source's hundred, and a full source does not keep it out.
		{"handshake outside the source", base, []lop{
			w("1", "A"), en("1", "app", ""), w("2", "A"), en("2", "web", ""), w("3", "A"), en("3", "x", ""),
			w("t", "A"), hs("t"), chk(3, 3, 0, 1), up("t"), chk(3, 3, 0, 0),
		}},
		// Proves SPEC §11: when the tunnel handshakes are full, the one longest in its handshake is closed for the new one.
		{"handshakes evict the oldest", base, []lop{
			w("a", "A"), hs("a"), w("b", "B"), hs("b"), w("c", "C"), hs("c"), chk(0, 0, 0, 3),
			w("d", "D"), hs("d", "a:"+limitTunnelHandshakes), chk(0, 0, 0, 3),
			w("e", "E"), hs("e", "b:"+limitTunnelHandshakes),
		}},
		// Proves SPEC §11: one source may have four tunnel handshakes; beyond that its own oldest is closed, and nobody else's.
		{"handshakes per source", base, []lop{
			w("b", "B"), hs("b"), w("a1", "A"), hs("a1"), w("a2", "A"), hs("a2"),
			w("a3", "A"), hs("a3", "a1:"+limitTunnelHandshakesSource), chk(0, 0, 0, 3),
			w("c", "C"), hs("c", "b:"+limitTunnelHandshakes),
		}},
		// Proves SPEC §11: a tunnel that is up counts nowhere.
		{"up counts nowhere", base, []lop{
			w("a", "A"), chk(1, 0, 1, 0), hs("a"), chk(0, 0, 0, 1), up("a"), up("a"), chk(0, 0, 0, 0), rel("a"), chk(0, 0, 0, 0),
		}},
		// Proves SPEC §11: a waiting connection closed for a newer one, then released by its own goroutine, is released once, and cannot move on.
		{"evicted waiting released once", base, []lop{
			w("a1", "A"), w("a2", "A"), w("a3", "A", "a1:"+limitWaitingSource), chk(2, 0, 2, 0),
			rel("a1"), rel("a1"), chk(2, 0, 2, 0),
			en("a1", "app", "gone"), ch("a1", "app", "gone"), hsGone("a1"), chk(2, 0, 2, 0),
		}},
		// Proves SPEC §11: a tunnel handshake closed for a newer one, then released by its own goroutine, is released once.
		{"evicted handshake released once", base, []lop{
			w("a1", "A"), hs("a1"), w("a2", "A"), hs("a2"), w("a3", "A"), hs("a3", "a1:"+limitTunnelHandshakesSource),
			chk(0, 0, 0, 2), up("a1"), rel("a1"), rel("a1"), chk(0, 0, 0, 2),
		}},
		// Proves SPEC §11: each stage gives back its counts when its connection closes.
		{"each stage to closed", base, []lop{
			w("a", "A"), rel("a"), chk(0, 0, 0, 0),
			w("b", "B"), en("b", "app", ""), rel("b"), chk(0, 0, 0, 0),
			w("c", "C"), ch("c", "app", ""), rel("c"), chk(0, 0, 0, 0),
			w("d", "D"), hs("d"), rel("d"), chk(0, 0, 0, 0),
			w("e", "E"), hs("e"), up("e"), rel("e"), chk(0, 0, 0, 0),
		}},
	}

	for _, c := range cases {
		l := newLimiter(c.lim)
		held := map[string]*place{}
		var closed []string
		for i, o := range c.ops {
			p := held[o.id]
			var ev []eviction
			got := ""
			switch o.do {
			case "wait":
				id := o.id
				np, e, reason := l.wait(src(o.src), func() { closed = append(closed, id) })
				ev, got = e, reason
				if np != nil {
					held[id] = np
				}
			case "enter", "challenge":
				portal := pa
				if o.name == "other" {
					portal = pb
				}
				e, reason, ok := p.enter(portal, nameOf[o.name], o.do == "challenge")
				ev, got = e, reason
				if !ok {
					got = "gone"
				}
			case "handshake":
				e, ok := p.handshake()
				ev = e
				if !ok {
					got = "gone"
				}
			case "up":
				p.leave()
			case "release":
				p.release()
			case "check":
				cs := l.counts()
				if v := (lview{cs.total, cs.browsers, cs.waiting, cs.handshakes}); v != o.view {
					t.Errorf("%s: step %d: counts %+v, want %+v", c.what, i, v, o.view)
				}
			}
			if got != o.want {
				t.Errorf("%s: step %d (%s %s): %q, want %q", c.what, i, o.do, o.id, got, o.want)
			}
			var gotEv []string
			for _, e := range ev {
				n := len(closed)
				e.close()
				if len(closed) != n+1 {
					t.Fatalf("%s: step %d: an eviction's handle closed nothing", c.what, i)
				}
				wantWord := evictedWaiting
				switch {
				case strings.HasPrefix(e.full, "tunnel-"):
					wantWord = evictedHandshake
				case strings.HasPrefix(e.full, limitChallenges):
					wantWord = evictedChallenge
				}
				if e.word != wantWord {
					t.Errorf("%s: step %d: eviction word %q, want %q", c.what, i, e.word, wantWord)
				}
				gotEv = append(gotEv, closed[n]+":"+e.full)
			}
			if !slices.Equal(gotEv, o.evicts) {
				t.Errorf("%s: step %d (%s %s): evicted %v, want %v", c.what, i, o.do, o.id, gotEv, o.evicts)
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
}

// Proves SPEC §11: port 80 passes at most its total and so many from one source, and closes the new connection when either is full.
func TestLimiterAcceptRefusesNew(t *testing.T) {
	l := newLimiter(limits{total: 3, perSource: 2})
	a, _ := sourceOf(netip.MustParseAddr("192.0.2.1"))
	b, _ := sourceOf(netip.MustParseAddr("192.0.2.2"))
	c, _ := sourceOf(netip.MustParseAddr("192.0.2.3"))
	var held []*place
	for _, s := range []struct {
		src  netip.Prefix
		want string
	}{{a, ""}, {a, ""}, {a, limitSource}, {b, ""}, {c, limitTotal}} {
		p, reason := l.accept(s.src)
		if reason != s.want || (p == nil) != (s.want != "") {
			t.Fatalf("accept: %v %q, want %q", p, reason, s.want)
		}
		if p != nil {
			held = append(held, p)
		}
	}
	held[0].release()
	if p, reason := l.accept(c); p == nil {
		t.Fatalf("accept after a release: %q", reason)
	} else {
		held = append(held, p)
	}
	for _, p := range held {
		p.release()
		p.release()
	}
	if got := l.counts(); got != (counts{}) {
		t.Fatalf("counts left: %+v", got)
	}
}

// Proves SPEC §11: with nothing configured red's limits are 2000 connections in total and 100 per source, 1000 per machine, 200 per name, 20 per name from one source.
// Proves SPEC §11: and a reserve of 200, 8 waiting from one source, 64 tunnel handshakes and 4 from one source, 8 challenges for a name and 3 from one source.
func TestLimitsOf(t *testing.T) {
	cases := []struct {
		cfg Config
		ok  bool
	}{
		// Proves SPEC §11: every limit has its default when zero.
		{Config{}, true},
		// Proves SPEC §11: the reserve must be smaller than the total.
		{Config{MaxConns: 200}, false},
		// Proves SPEC §11: the reserve must be smaller than the total.
		{Config{MaxConns: 10, Reserve: 10}, false},
		// Proves SPEC §11: a reserve smaller than the total is accepted.
		{Config{MaxConns: 10, Reserve: 9}, true},
		// Proves SPEC §11: no limit may be negative.
		{Config{Reserve: -1}, false},
		// Proves SPEC §11: no limit may be negative.
		{Config{MaxWaitingPerSource: -1}, false},
		// Proves SPEC §11: no limit may be negative.
		{Config{MaxTunnelHandshakes: -1}, false},
		// Proves SPEC §11: no limit may be negative.
		{Config{MaxTunnelHandshakesPerSource: -1}, false},
		// Proves SPEC §11: no limit may be negative.
		{Config{MaxChallengesPerNameSource: -1}, false},
	}
	for i, c := range cases {
		_, err := limitsOf(c.cfg)
		if (err == nil) != c.ok {
			t.Errorf("case %d: %v", i, err)
		}
	}
	lim, _ := limitsOf(Config{})
	want := limits{
		total: 2000, perSource: 100, perPortal: 1000, perName: 200, perNameSource: 20, challenges: 8, challengesPerSource: 3,
		reserve: 200, waitingPerSource: 8, handshakes: 64, handshakesPerSource: 4,
	}
	if lim != want {
		t.Errorf("defaults %+v, want %+v", lim, want)
	}
}
