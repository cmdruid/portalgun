package red

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// wildGrantOf returns a grant for p: the machine wildcard (or ""), a
// wildcard portal for each of portals, and hosts, each a fixed name if it is
// under the machine wildcard and a static name otherwise.
func wildGrantOf(p *testPortal, serial, at, exp int64, wildcard string, portals []string, hosts ...string) *grant.Grant {
	g := &grant.Grant{
		Format: grant.Format, Portal: p.name, PortalKey: p.pub.String(),
		Tunnel: tunnelHost, Serial: serial, Signed: at, Expires: exp, CredentialsUntil: grant.CredentialsUntil(at, exp),
		Wildcard: wildcard, Entries: []grant.Entry{},
	}
	for _, h := range hosts {
		kind := grant.KindStatic
		if wildcard != "" && strings.HasSuffix(h, "."+wildcard+"."+zone) {
			kind = grant.KindFixed
		}
		g.Entries = append(g.Entries, grant.Entry{Kind: kind, Name: h, Access: grant.AccessOpen, Port: 8080})
	}
	for _, l := range portals {
		g.Entries = append(g.Entries, grant.Entry{Kind: grant.KindWildcard, Name: l + "." + zone, Access: grant.AccessOpen, Port: 8080})
	}
	slices.SortFunc(g.Entries, func(a, b grant.Entry) int { return strings.Compare(a.Name, b.Name) })
	return g
}

// wildGrant returns the envelope of wildGrantOf, signed by the admin.
func (f *fixture) wildGrant(p *testPortal, serial int64, wildcard string, portals []string, hosts ...string) []byte {
	f.t.Helper()
	at, exp := f.times()
	payload, err := wildGrantOf(p, serial, at, exp, wildcard, portals, hosts...).Marshal()
	if err != nil {
		f.t.Fatal(err)
	}
	env, err := signed.Seal(signed.Grant, payload, f.admin)
	if err != nil {
		f.t.Fatal(err)
	}
	return env
}

// pushedOf returns a pushed file of gs as red reads one, unsigned: newFile
// reads only the grants.
func pushedOf(gs ...*grant.Grant) *grant.Pushed {
	p := &grant.Pushed{}
	for _, g := range gs {
		p.Grants = append(p.Grants, grant.PushedGrant{Grant: g})
	}
	return p
}

// routingFile is a file of five machines, built as red builds one:
//
//   - alpha: the static name app, and the machine wildcard w with a.w;
//   - beta: the wildcard portal sites, and the static name home;
//   - gamma: the wildcard portal hive;
//   - delta: the wildcard portal w, the label of alpha's machine wildcard;
//   - eps: the wildcard portal sites again, after beta.
//
// delta and eps are refused in a pushed file (name-held); red routes a file
// judged elsewhere all the same, so its routing must not depend on it.
func routingFile(t testing.TB) (*file, map[string]*testPortal) {
	ps := map[string]*testPortal{}
	for _, n := range []string{"alpha", "beta", "gamma", "delta", "eps"} {
		ps[n] = newPortal(t, n)
	}
	return newFile(pushedOf(
		wildGrantOf(ps["beta"], 1, 1000, 2000, "", []string{"sites"}, "home."+zone),
		wildGrantOf(ps["alpha"], 1, 1000, 2000, "w", nil, "a.w."+zone, "app."+zone),
		wildGrantOf(ps["gamma"], 1, 1000, 2000, "", []string{"hive"}),
		wildGrantOf(ps["delta"], 1, 1000, 2000, "", []string{"w"}),
		wildGrantOf(ps["eps"], 1, 1000, 2000, "", []string{"sites"}),
	), zone), ps
}

// Proves SPEC §8 ("Proposed for phase P"): red routes a name exactly one label under a wildcard portal to the machine that holds the portal, counting it under the portal's name in every per-name limit; exact names win; deeper names, the bare label and unknown names lead nowhere; a name under one machine's portal never reaches another machine (P-C5, P-C6, P-C7).
func TestLookupRoutes(t *testing.T) {
	f, ps := routingFile(t)
	cases := []struct {
		name  string
		to    string // "" for nowhere
		limit string // the name the per-name limits count
	}{
		// Proves SPEC §5: a static name goes to its machine, counted as itself.
		{"app." + zone, "alpha", "app." + zone},
		// Proves SPEC §5: a fixed name goes to its machine, counted as itself.
		{"a.w." + zone, "alpha", "a.w." + zone},
		// Proves SPEC §8 ("Proposed for phase P"): any name one label under a wildcard portal goes to its machine, counted as the portal's name (P-C6, P-C7).
		{"x.sites." + zone, "beta", "sites." + zone},
		{"never-heard-of.sites." + zone, "beta", "sites." + zone},
		// Proves SPEC §8 ("Proposed for phase P"): a name under another machine's wildcard portal goes to that machine alone (P-C5).
		{"x.hive." + zone, "gamma", "hive." + zone},
		// Proves SPEC §8 ("Proposed for phase P"): a name under a wildcard portal that is also another machine's exact name goes to the exact holder (P-C5).
		{"a.w." + zone, "alpha", "a.w." + zone},
		// Proves SPEC §8 ("Proposed for phase P"): a name under a wildcard portal whose label is another machine's wildcard, and not fixed there, goes to the portal's machine (P-C5).
		{"b.w." + zone, "delta", "w." + zone},
		// Proves SPEC §8 ("Proposed for phase P"): the first grant of a file that holds a wildcard portal holds it in red (P-C5).
		{"y.sites." + zone, "beta", "sites." + zone},
		// Proves SPEC §8 ("Proposed for phase P"): a wildcard portal's own name, a name two labels under it, and a name nobody holds lead nowhere (P-C5).
		{"sites." + zone, "", ""},
		{"hive." + zone, "", ""},
		{"a.b.sites." + zone, "", ""},
		{"a.x.hive." + zone, "", ""},
		{"nobody." + zone, "", ""},
		{"x.nobody." + zone, "", ""},
		{"x.sites.other.test", "", ""},
		{"sites", "", ""},
		{"test", "", ""},
	}
	for _, c := range cases {
		n := mustName(t, c.name)
		key, pg, limit, ok := f.lookup(n)
		if c.to == "" {
			if ok {
				t.Errorf("%s: routed to %s", c.name, pg.grant.Portal)
			}
			continue
		}
		if !ok || key != ps[c.to].pub || pg.grant.Portal != c.to || limit.String() != c.limit {
			t.Errorf("%s: ok %v to %v limit %q, want %s limit %q", c.name, ok, pg, limit, c.to, c.limit)
		}
	}
}

// Proves SPEC §8 ("Proposed for phase P"): red holds the challenge names of every machine wildcard and every wildcard portal, each for its own machines only (P-C8).
func TestChallengeNamesOfFile(t *testing.T) {
	f, ps := routingFile(t)
	cn := func(l string) string { return "_acme-challenge." + l + "." + zone + "." }
	want := map[string][]string{
		cn("w"):     {"alpha", "delta"},
		cn("sites"): {"beta", "eps"},
		cn("hive"):  {"gamma"},
	}
	if len(f.challenges) != len(want) {
		t.Fatalf("challenge names %v", f.challenges)
	}
	for name, holders := range want {
		got := f.challenges[name]
		if len(got) != len(holders) {
			t.Errorf("%s: %d holders, want %v", name, len(got), holders)
			continue
		}
		for _, h := range holders {
			if !slices.Contains(got, ps[h].pub) {
				t.Errorf("%s: %s not a holder", name, h)
			}
		}
	}
	if !f.anyWildcard() {
		t.Fatal("a file with wildcard portals holds no wildcard")
	}
	if g := newFile(pushedOf(wildGrantOf(ps["alpha"], 1, 1000, 2000, "", nil, "app."+zone)), zone); g.anyWildcard() {
		t.Fatal("a file of static names holds a wildcard")
	}
}

// Proves SPEC §8 ("Proposed for phase P"): a machine keeps its challenge values across a new grant only while the grant still holds every label it held, and holds one (P-C8).
func TestKeepsValues(t *testing.T) {
	p := newPortal(t, "alpha")
	pg := func(wildcard string, portals ...string) *portalGrant {
		g := wildGrantOf(p, 1, 1000, 2000, wildcard, portals)
		return &portalGrant{grant: g, challenges: challengeNames(g, zone)}
	}
	cases := []struct {
		what    string
		old, nw *portalGrant
		keep    bool
	}{
		{"unchanged wildcard", pg("w"), pg("w"), true},
		{"unchanged portal", pg("", "sites"), pg("", "sites"), true},
		{"a portal added", pg("w"), pg("w", "sites"), true},
		{"a portal dropped", pg("w", "sites"), pg("w"), false},
		{"the wildcard dropped", pg("w", "sites"), pg("", "sites"), false},
		{"another wildcard", pg("w"), pg("v"), false},
		{"none left", pg("w"), pg(""), false},
		{"none before or after", pg(""), pg(""), false},
		{"no old grant", nil, pg("w"), false},
		{"no new grant", pg("w"), nil, false},
	}
	for _, c := range cases {
		if got := keepsValues(c.old, c.nw); got != c.keep {
			t.Errorf("%s: %v", c.what, got)
		}
	}
}

// wildportFixture is red serving beta (the wildcard portal sites and the
// static name home) and gamma (the wildcard portal hive), both connected
// with echo blues.
func wildportFixture(t *testing.T, cfg func(*Config)) (f *fixture, beta, gamma *testPortal, bb, gb *blue) {
	f = newFixture(t, fixtureOpts{config: cfg})
	beta, gamma = newPortal(t, "beta"), newPortal(t, "gamma")
	f.load(f.goodStatement(1), f.wildGrant(beta, 1, "", []string{"sites"}, "home."+zone), f.wildGrant(gamma, 1, "", []string{"hive"}))
	f.serve()
	return f, beta, gamma, f.mustBlue(beta, nil), f.mustBlue(gamma, nil)
}

// Proves SPEC §8 ("Proposed for phase P"): red forwards a connection for any name one label under a wildcard portal to the machine that holds it, without knowing the name, and no other machine's; the bare label and a deeper name are closed with nothing sent (P-C6).
func TestWildportForwards(t *testing.T) {
	f, _, _, bb, gb := wildportFixture(t, nil)
	for _, n := range []string{"a", "b", "never-granted", "SHOUTED"} {
		f.echoConn(n + ".sites." + zone)
	}
	testutil.Eventually(t, within, "four streams at beta", func() bool { return bb.streams() == 4 })
	f.echoConn("x.hive." + zone)
	testutil.Eventually(t, within, "one stream at gamma", func() bool { return gb.streams() == 1 })
	for _, n := range []string{"sites." + zone, "a.b.sites." + zone, "hive." + zone, "x.nobody." + zone} {
		f.sendRefused(rawHello(t, n, nil))
	}
	if bb.streams() != 4 || gb.streams() != 1 {
		t.Fatalf("streams beta %d gamma %d after refusals", bb.streams(), gb.streams())
	}
}

// Proves SPEC §8 ("Proposed for phase P"): a name under a machine's wildcard portal that is also another machine's exact name goes to the exact holder, whichever comes first in the file (P-C5).
func TestWildportExactWins(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	alpha, delta := newPortal(t, "alpha"), newPortal(t, "delta")
	// delta's portal on alpha's wildcard label is refused in a pushed file;
	// red routes a file judged elsewhere all the same.
	p := f.load(f.goodStatement(1), f.wildGrant(delta, 1, "", []string{"w"}))
	q, err := grant.OpenPushed(f.file(f.goodStatement(1), f.wildGrant(alpha, 1, "w", nil, "a.w."+zone)), f.admin.Public(), f.redPub)
	if err != nil {
		t.Fatal(err)
	}
	p.Grants = append(p.Grants, q.Grants...)
	if err := f.r.LoadJudged(p); err != nil {
		t.Fatal(err)
	}
	f.serve()
	ab, db := f.mustBlue(alpha, nil), f.mustBlue(delta, nil)
	f.echoConn("a.w." + zone)
	testutil.Eventually(t, within, "the stream at alpha", func() bool { return ab.streams() == 1 })
	f.echoConn("b.w." + zone)
	testutil.Eventually(t, within, "the stream at delta", func() bool { return db.streams() == 1 })
	if ab.streams() != 1 || db.streams() != 1 {
		t.Fatalf("streams alpha %d delta %d", ab.streams(), db.streams())
	}
}

// Proves SPEC §8 ("Proposed for phase P"): dropping a wildcard portal from a machine's grant closes every connection under its label, and none of the machine's other names (P-C5).
func TestWildportDroppedClosesItsNames(t *testing.T) {
	f, beta, gamma, _, _ := wildportFixture(t, nil)
	a, b := f.echoConn("a.sites."+zone), f.echoConn("b.sites."+zone)
	home, hive := f.echoConn("home."+zone), f.echoConn("x.hive."+zone)
	f.load(f.goodStatement(2), f.wildGrant(beta, 2, "", nil, "home."+zone), f.wildGrant(gamma, 1, "", []string{"hive"}))
	expectClosed(t, a)
	expectClosed(t, b)
	roundTrip(t, home, []byte("still here"), true)
	roundTrip(t, hive, []byte("still here"), true)
	f.sendRefused(rawHello(t, "c.sites."+zone, nil))
}

// Proves SPEC §11 ("Proposed for phase P"): the names under one wildcard portal count as one name: 200 connections for distinct names under it fill it, 20 from one source fill that source's share, and neither the machine's other names nor another machine's portal is starved (P-C7).
func TestWildportFloodBoundedByLabel(t *testing.T) {
	f, _, _, _, _ := wildportFixture(t, nil)
	var open []net.Conn
	n := 0
	under := func() string { n++; return fmt.Sprintf("n%d.sites.%s", n, zone) }
	for range defaultMaxPerNameSource {
		open = append(open, f.echoFrom("127.0.0.2", under()))
	}
	f.refusedFrom("127.0.0.2", under())
	f.waitLog("limit=" + limitNameSource + " name=")
	for src := 3; src < 3+defaultMaxPerName/defaultMaxPerNameSource-1; src++ {
		for range defaultMaxPerNameSource {
			open = append(open, f.echoFrom(fmt.Sprintf("127.0.0.%d", src), under()))
		}
	}
	if len(open) != defaultMaxPerName {
		t.Fatalf("%d open", len(open))
	}
	f.refusedFrom("127.0.0.100", under())
	f.waitLog("limit=" + limitName + " name=")
	// The machine's static name and the other machine's label still pass.
	f.echoFrom("127.0.0.100", "home."+zone)
	f.echoFrom("127.0.0.100", "x.hive."+zone)
	if c := f.counts(); c.names != 3 || c.browsers != defaultMaxPerName+2 {
		t.Fatalf("counts %+v", c)
	}
	_ = open[0].Close()
	f.waitTotal(defaultMaxPerName + 1)
	f.echoFrom("127.0.0.100", under())
}

// wildportDNSFixture is red with a DNS listener serving alpha (the machine
// wildcard w, its fixed a.w, and the wildcard portal sites), beta (the
// wildcard portal hive, no machine wildcard) and plain (a static name), all
// connected.
func wildportDNSFixture(t *testing.T) (f *wildcardFixture, alpha, beta *testPortal, ab, bb *blue) {
	f = newWildcardFixture(t)
	alpha, beta = newPortal(t, "alpha"), newPortal(t, "beta")
	plain := newPortal(t, "plain")
	f.load(f.goodStatement(1), f.wildGrant(alpha, 1, "w", []string{"sites"}, "a.w."+zone), f.wildGrant(beta, 1, "", []string{"hive"}), f.grantFor(plain, 1, "static."+zone))
	f.serve()
	testutil.Eventually(t, within, "the DNS listener open", func() bool { return f.r.DNSAddr() != "" })
	return f, alpha, beta, f.mustBlue(alpha, nil), f.mustBlue(beta, nil)
}

// txtAt returns the values red answers a TXT question at the challenge name
// of label with, sorted.
func (f *wildcardFixture) txtAt(t testing.TB, label string) []string {
	t.Helper()
	in := f.ask(t, "udp", "_acme-challenge."+label+"."+zone+".", dns.TypeTXT)
	if in.Rcode != dns.RcodeSuccess {
		t.Fatalf("%s: code %s", label, dns.RcodeToString[in.Rcode])
	}
	var out []string
	for _, rr := range in.Answer {
		out = append(out, rr.(*dns.TXT).Txt...)
	}
	slices.Sort(out)
	return out
}

// Proves SPEC §8 ("Proposed for phase P"): red takes a challenge value from a machine whose grant holds a wildcard portal and no machine wildcard, and answers it at each of that machine's challenge names and at no other: a machine holding a wildcard portal gains no answer outside _acme-challenge.<its label>.<zone> (P-C8).
func TestWildportChallenges(t *testing.T) {
	f, alpha, beta, ab, bb := wildportDNSFixture(t)
	ab.send(t, tunnel.TypeChallenge, challengeValue(1))
	ab.nextOf(t, tunnel.TypeChallengeServed)
	bb.send(t, tunnel.TypeChallenge, challengeValue(2))
	bb.nextOf(t, tunnel.TypeChallengeServed)
	want := map[string][]string{
		"w":      {challengeValue(1)},
		"sites":  {challengeValue(1)},
		"hive":   {challengeValue(2)},
		"static": nil,
		"other":  nil,
		"a.w":    nil, // not a challenge name: refused below
	}
	for label, vs := range want {
		if label == "a.w" {
			in := f.ask(t, "udp", "_acme-challenge.a.w."+zone+".", dns.TypeTXT)
			if in.Rcode != dns.RcodeRefused || len(in.Answer) != 0 {
				t.Fatalf("a deeper name: %v", in)
			}
			continue
		}
		if got := f.txtAt(t, label); !slices.Equal(got, vs) {
			t.Errorf("at %s: %q, want %q", label, got, vs)
		}
	}
	if !f.r.Connected(alpha.pub) || !f.r.Connected(beta.pub) {
		t.Fatal("a machine with a wildcard portal lost its tunnel for a challenge")
	}
}

// Proves SPEC §8 ("Proposed for phase P"): a machine whose new grant drops one of its wildcard labels loses the values it held, which carry no label; a machine whose grant only gains one keeps them (P-C8).
func TestWildportValuesFollowTheGrant(t *testing.T) {
	f, alpha, beta, ab, bb := wildportDNSFixture(t)
	ab.send(t, tunnel.TypeChallenge, challengeValue(1))
	ab.nextOf(t, tunnel.TypeChallengeServed)
	bb.send(t, tunnel.TypeChallenge, challengeValue(2))
	bb.nextOf(t, tunnel.TypeChallengeServed)
	f.load(f.goodStatement(2),
		f.wildGrant(alpha, 2, "w", nil, "a.w."+zone),
		f.wildGrant(beta, 2, "", []string{"hive", "more"}))
	testutil.Eventually(t, within, "alpha's values dropped", func() bool { return len(f.txtAt(t, "w")) == 0 })
	if got := f.txtAt(t, "sites"); len(got) != 0 {
		t.Fatalf("at a dropped label: %q", got)
	}
	for _, l := range []string{"hive", "more"} {
		if got := f.txtAt(t, l); !slices.Equal(got, []string{challengeValue(2)}) {
			t.Fatalf("at %s: %q", l, got)
		}
	}
}

// Proves SPEC §8 ("Proposed for phase P"): whatever server name a client asks, red routes it only to a machine whose own grant covers it by Grant.Lookup, counts it as the name itself when the name has a route of its own and as its parent wildcard portal otherwise, and never routes a wildcard portal's own name (P-C5, P-C7).
func FuzzLookup(f *testing.F) {
	for _, s := range []string{
		"app." + zone, "a.w." + zone, "b.w." + zone, "x.sites." + zone, "sites." + zone,
		"a.b.sites." + zone, "x.hive." + zone, "home." + zone, zone, "w." + zone, "_acme-challenge.sites." + zone,
	} {
		f.Add(s)
	}
	file, _ := routingFile(f)
	f.Fuzz(func(t *testing.T, s string) {
		n, err := names.FromHandshake(s)
		if err != nil {
			return
		}
		key, pg, limit, ok := file.lookup(n)
		if _, isPortal := file.parents[n]; isPortal && ok {
			t.Fatalf("a wildcard portal's own name %q routed", n)
		}
		if !ok {
			if !limit.IsZero() || pg != nil {
				t.Fatal("a refusal returned a limit name or a grant")
			}
			return
		}
		if file.grants[key] != pg {
			t.Fatal("the grant is not the key's")
		}
		e, covered := pg.grant.Lookup(n)
		if !covered {
			t.Fatalf("%q routed to a grant that does not cover it", n)
		}
		if exact, has := file.routes[n]; has {
			if exact != key || limit != n || e.Kind == grant.KindWildcard {
				t.Fatalf("%q has a route of its own and went elsewhere", n)
			}
			return
		}
		p, under := grant.Parent(n)
		if !under || limit != p || file.parents[p] != key || e.Kind != grant.KindWildcard || e.Name != p.String() {
			t.Fatalf("%q routed by its parent wrongly: limit %q", n, limit)
		}
	})
}
