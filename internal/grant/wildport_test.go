package grant

import (
	"errors"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// wildportEntry is a valid wildcard portal of validGrant's zone.
func wildportEntry() Entry {
	return Entry{Kind: KindWildcard, Name: "sites.example.test", Access: AccessOpen, Socket: "/run/router/http.sock"}
}

// wildportGrant is validGrant with a wildcard portal, in its place by name
// (after b.w.example.test, before web.example.test).
func wildportGrant(t testing.TB) *Grant {
	t.Helper()
	g := validGrant(t)
	g.Entries = append(g.Entries[:3:3], wildportEntry(), g.Entries[3])
	return g
}

// setWildport replaces the wildcard portal of a wildportGrant.
func setWildport(g *Grant, change func(e *Entry)) { change(&g.Entries[3]) }

func TestWildportAccepted(t *testing.T) {
	rows := []struct {
		name   string
		mutate func(g *Grant)
	}{
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry is one label under the zone, open, on a socket (P-C4).
		{"on a socket", func(g *Grant) {}},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry may lead to a port (P-C4).
		{"on a port", func(g *Grant) { setWildport(g, func(e *Entry) { e.Socket, e.Port = "", 8080 }) }},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry carries the issuer of its certificate as wildcard_issuer is spelled (P-C4, Decided 1).
		{"with an issuer", func(g *Grant) { setWildport(g, func(e *Entry) { e.Issuer = "https://acme.example.test/acct/9" }) }},
		// Proves SPEC §6 ("Proposed for phase P"): a grant with no machine wildcard may hold a wildcard portal (P-C4).
		{"no machine wildcard", func(g *Grant) { g.Wildcard, g.Entries = "", []Entry{g.Entries[1], g.Entries[3], g.Entries[4]} }},
		// Proves SPEC §6 ("Proposed for phase P"): a machine may hold more than one wildcard portal (P-C4).
		{"two wildcard portals", func(g *Grant) {
			o := wildportEntry()
			o.Name, o.Socket = "other.example.test", "/run/other/http.sock"
			g.Entries = append(g.Entries[:3:3], o, g.Entries[3], g.Entries[4])
		}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			g := wildportGrant(t)
			r.mutate(g)
			p, err := g.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			back, err := ParseGrant(p)
			if err != nil {
				t.Fatal(err)
			}
			if back.Entries[len(back.Entries)-2].Kind != KindWildcard {
				t.Fatalf("entries read back: %+v", back.Entries)
			}
		})
	}
}

func TestWildportRefusals(t *testing.T) {
	key := Key{ID: hexID(1), Hash: credHash(1)}
	link := Link{ID: hexID(2), Hash: credHash(2), Since: 1, Expires: 1500, Uses: 1, Session: 60, Idle: 60}
	rows := []struct {
		name   string
		mutate func(g *Grant)
		rule   string
	}{
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry's name is one label under the zone, not two (P-C4).
		{"two labels", func(g *Grant) { setWildport(g, func(e *Entry) { e.Name = "a.sites.example.test" }) }, ruleWildportName},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry's name is not the zone itself (P-C4).
		{"the zone", func(g *Grant) { setWildport(g, func(e *Entry) { e.Name = "example.test" }) }, ruleWildportName},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry's name is under the grant's zone (P-C4).
		{"another zone", func(g *Grant) { setWildport(g, func(e *Entry) { e.Name = "sites.other.test" }) }, ruleWildportName},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry's name is a name in canonical form (P-C4).
		{"capital", func(g *Grant) { setWildport(g, func(e *Entry) { e.Name = "Sites.example.test" }) }, ruleWildportName},
		{"spelled as a wildcard", func(g *Grant) { setWildport(g, func(e *Entry) { e.Name = "*.sites.example.test" }) }, ruleWildportName},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry's label is not reserved (P-C4).
		{"reserved", func(g *Grant) { setWildport(g, func(e *Entry) { e.Name = "tunnel.example.test" }) }, ruleWildportRsvd},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry's label is not the grant's wildcard label (P-C4).
		{"machine wildcard's label", func(g *Grant) { setWildport(g, func(e *Entry) { e.Name = "w.example.test" }) }, ruleWildportWild},
		// Proves SPEC §6 ("Proposed for phase P"): no static entry has a wildcard entry's name (P-C4).
		{"static before", func(g *Grant) {
			g.Entries = append(g.Entries[:3:3], Entry{Kind: KindStatic, Name: "sites.example.test", Access: AccessOpen, Port: 1}, g.Entries[3], g.Entries[4])
		}, ruleWildportStatic},
		{"static after", func(g *Grant) {
			g.Entries = append(g.Entries[:4:4], Entry{Kind: KindStatic, Name: "sites.example.test", Access: AccessOpen, Port: 1}, g.Entries[4])
		}, ruleWildportStatic},
		// Proves SPEC §6 ("Proposed for phase P"): two wildcard entries alike are a name twice (P-C4).
		{"wildcard twice", func(g *Grant) { g.Entries = append(g.Entries[:4:4], wildportEntry(), g.Entries[4]) }, ruleNamesDup},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry is open (P-C4).
		{"restricted", func(g *Grant) { setWildport(g, func(e *Entry) { e.Access = AccessRestricted }) }, ruleWildportOpen},
		{"no access", func(g *Grant) { setWildport(g, func(e *Entry) { e.Access = "" }) }, ruleWildportOpen},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry has no route (P-C4).
		{"route", func(g *Grant) {
			setWildport(g, func(e *Entry) { e.Route = &Route{Path: "/", Methods: []string{"GET"}} })
		}, ruleWildportRoute},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry is not unlisted (P-C4).
		{"unlisted", func(g *Grant) { setWildport(g, func(e *Entry) { e.Unlisted = true }) }, ruleWildportUnlisted},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry lists no keys, restricted or not (P-C4).
		{"keys", func(g *Grant) { setWildport(g, func(e *Entry) { e.Keys = []Key{key} }) }, ruleWildportKeys},
		{"keys, restricted", func(g *Grant) {
			setWildport(g, func(e *Entry) { e.Access, e.Keys = AccessRestricted, []Key{key} })
		}, ruleWildportKeys},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry lists no links, restricted or not (P-C4).
		{"links", func(g *Grant) { setWildport(g, func(e *Entry) { e.Links = []Link{link} }) }, ruleWildportLinks},
		{"links, restricted", func(g *Grant) {
			setWildport(g, func(e *Entry) { e.Access, e.Links = AccessRestricted, []Link{link} })
		}, ruleWildportLinks},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry's issuer is an account address (P-C4).
		{"issuer not https", func(g *Grant) { setWildport(g, func(e *Entry) { e.Issuer = "http://acme.example.test/a" }) }, ruleWildportIssuer},
		{"issuer with a space", func(g *Grant) { setWildport(g, func(e *Entry) { e.Issuer = "https://a b" }) }, ruleWildportIssuer},
		// Proves SPEC §6 ("Proposed for phase P"): an issuer is on a wildcard entry only (P-C4).
		{"issuer on a static entry", func(g *Grant) { g.Entries[1].Issuer = "https://acme.example.test/acct/9" }, ruleIssuerPlace},
		{"issuer on a fixed entry", func(g *Grant) { g.Entries[0].Issuer = "https://acme.example.test/acct/9" }, ruleIssuerPlace},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry leads to exactly one of a port and a socket (P-C4).
		{"no destination", func(g *Grant) { setWildport(g, func(e *Entry) { e.Socket = "" }) }, ruleDestOne},
		{"both destinations", func(g *Grant) { setWildport(g, func(e *Entry) { e.Port = 80 }) }, ruleDestOne},
		{"bad socket", func(g *Grant) { setWildport(g, func(e *Entry) { e.Socket = "/run/../x" }) }, ruleSocketPath},
		{"bad port", func(g *Grant) { setWildport(g, func(e *Entry) { e.Socket, e.Port = "", 70000 }) }, rulePort},
		// Proves SPEC §6 ("Proposed for phase P"): wildcard entries are in ascending order of name with the others (P-C4).
		{"out of order", func(g *Grant) { g.Entries[3], g.Entries[4] = g.Entries[4], g.Entries[3] }, ruleOrder},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			g := wildportGrant(t)
			r.mutate(g)
			wantRefusal(t, g.Validate(), false, r.rule)
			if p, err := g.Marshal(); err == nil || p != nil {
				t.Fatal("Marshal wrote an invalid grant")
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry counts toward the 40 names a grant holds: 39 static names and one wildcard portal are accepted, 40 and one refused (P-C4).
func TestWildportCountsInMaxNames(t *testing.T) {
	wp := Entry{Kind: KindWildcard, Name: "zz." + worstZone(), Access: AccessOpen, Port: 1}
	g := worstGrant(t, MaxNames-1)
	g.Entries = append(g.Entries, wp)
	if err := g.Validate(); err != nil {
		t.Fatalf("MaxNames entries with a wildcard portal refused: %v", err)
	}
	g = worstGrant(t, MaxNames)
	g.Entries = append(g.Entries, wp)
	wantRefusal(t, g.Validate(), false, ruleTooManyNames)
}

func TestAuthorities(t *testing.T) {
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	rows := []struct {
		name  string
		hosts []string
		rule  string
	}{
		// Proves SPEC §6 ("Proposed for phase P"): a grant may list no authority (D-12.4).
		{"none", nil, ""},
		// Proves SPEC §6 ("Proposed for phase P"): a grant lists the authority hosts of the machine's accounts (D-12.4).
		{"one", []string{"acme-v02.api.letsencrypt.org"}, ""},
		// Proves SPEC §6 ("Proposed for phase P"): a grant lists at most two authorities, ascending: at the cap (D-12.4).
		{"two", []string{"acme.example.test", "ca.example.test"}, ""},
		{"longest name", []string{long}, ""},
		// Proves SPEC §6 ("Proposed for phase P"): a grant lists at most two authorities: one over the cap (D-12.4).
		{"three", []string{"a.example.test", "b.example.test", "c.example.test"}, ruleAuthoritiesMany},
		// Proves SPEC §6 ("Proposed for phase P"): an authority is a name in canonical form: no port, no trailing dot, no capital, no space (D-12.2, D-12.4).
		{"port", []string{"acme.example.test:443"}, ruleAuthorityName},
		{"trailing dot", []string{"acme.example.test."}, ruleAuthorityName},
		{"capital", []string{"ACME.example.test"}, ruleAuthorityName},
		{"empty", []string{""}, ruleAuthorityName},
		{"scheme", []string{"https://acme.example.test"}, ruleAuthorityName},
		{"too long", []string{long + "e"}, ruleAuthorityName},
		{"bracketed address", []string{"[2001:db8::1]"}, ruleAuthorityName},
		// Proves SPEC §6 ("Proposed for phase P"): authorities are strictly ascending (D-12.4).
		{"descending", []string{"ca.example.test", "acme.example.test"}, ruleAuthoritiesOrder},
		{"twice", []string{"acme.example.test", "acme.example.test"}, ruleAuthoritiesOrder},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			g := validGrant(t)
			g.Authorities = r.hosts
			if r.rule != "" {
				wantRefusal(t, g.Validate(), false, r.rule)
				return
			}
			p, err := g.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			back, err := ParseGrant(p)
			if err != nil {
				t.Fatal(err)
			}
			if len(back.Authorities) != len(r.hosts) {
				t.Fatalf("read back %v", back.Authorities)
			}
		})
	}
	// Proves SPEC §6 ("Proposed for phase P"): no authorities is spelled by leaving the field out; an empty list is another spelling (D-12.4).
	p, err := validGrant(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(p), `,"entries":`, `,"authorities":[],"entries":`, 1)
	if _, err := ParseGrant([]byte(bad)); !errors.Is(err, ErrSpelling) {
		t.Fatalf("an empty authorities list: %v", err)
	}
}

func TestLookupWildport(t *testing.T) {
	g := wildportGrant(t)
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name  string
		entry string // the name of the entry found; "" for none
	}{
		// Proves SPEC §6 ("Proposed for phase P"): an exact static name finds its entry (P-C5).
		{"app.example.test", "app.example.test"},
		// Proves SPEC §6 ("Proposed for phase P"): a fixed name finds its entry (P-C5).
		{"a.w.example.test", "a.w.example.test"},
		// Proves SPEC §6 ("Proposed for phase P"): a name one label under a wildcard entry finds that entry (P-C5).
		{"blog.sites.example.test", "sites.example.test"},
		{"x.sites.example.test", "sites.example.test"},
		// Proves SPEC §6 ("Proposed for phase P"): a name two labels under a wildcard entry finds nothing (P-C5).
		{"a.blog.sites.example.test", ""},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard entry's own name finds nothing (P-C5).
		{"sites.example.test", ""},
		// Proves SPEC §6 ("Proposed for phase P"): a name under the machine wildcard that is not fixed finds nothing (P-C5).
		{"other.w.example.test", ""},
		// Proves SPEC §6 ("Proposed for phase P"): a name under a static name finds nothing (P-C5).
		{"x.app.example.test", ""},
		// Proves SPEC §6 ("Proposed for phase P"): labels are compared whole (P-C5).
		{"blog.xsites.example.test", ""},
		{"blogsites.example.test", ""},
		{"blog.sites.example.testx", ""},
	}
	for _, r := range rows {
		n, err := names.Parse(r.name)
		if err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		e, ok := g.Lookup(n)
		got := ""
		if ok {
			got = e.Name
		}
		if got != r.entry {
			t.Errorf("Lookup(%s) = %q; want %q", r.name, got, r.entry)
		}
	}
	// Proves SPEC §6 ("Proposed for phase P"): capitals in a server name are lowered before the lookup, and then find the entry; a trailing dot is not a name and finds nothing (P-C5).
	for in, want := range map[string]bool{"Blog.SITES.example.TEST": true, "blog.sites.example.test.": false, "blog..sites.example.test": false} {
		n, err := names.FromHandshake(in)
		if (err == nil) != want {
			t.Fatalf("FromHandshake(%q): %v", in, err)
		}
		if err != nil {
			continue
		}
		if e, ok := g.Lookup(n); !ok || e.Kind != KindWildcard {
			t.Errorf("Lookup(%q) = %v, %v", in, e, ok)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase P"): Parent removes exactly the first label, and a name of one label has none (P-C5).
func TestParent(t *testing.T) {
	for in, want := range map[string]string{"a.b.c": "b.c", "a.b": "b", "a": "", "x.sites.example.test": "sites.example.test"} {
		n, err := names.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		p, ok := Parent(n)
		if ok != (want != "") || p.String() != want {
			t.Errorf("Parent(%s) = %q, %v; want %q", in, p.String(), ok, want)
		}
	}
	if _, ok := Parent(names.Name{}); ok {
		t.Error("the zero name has a parent")
	}
}

// Proves SPEC §10 ("Proposed for phase P"): a wildcard portal's label is a claim of its grant: a later grant in the file holding it as a static name, a machine wildcard or a wildcard portal is left out, and a wildcard portal on an earlier grant's machine wildcard label too (P-C4).
func TestOpenPushedWildportHeld(t *testing.T) {
	f := newPushedFixture(t)
	a := grantFor(t, f.portalA.Public(), "alpha")
	a.Entries = append(a.Entries[:3:3], wildportEntry(), a.Entries[3])
	ap, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	aEnv := seal(t, signed.Grant, ap, f.admin)
	claims := map[string]func(g *Grant){
		"a static name": func(g *Grant) {
			g.Entries = []Entry{{Kind: KindStatic, Name: "sites.example.test", Access: AccessOpen, Port: 3000}}
		},
		"a machine wildcard": func(g *Grant) { g.Wildcard, g.Entries = "sites", []Entry{} },
		"a wildcard portal":  func(g *Grant) { g.Entries = []Entry{wildportEntry()} },
		"the other's machine wildcard label": func(g *Grant) {
			g.Entries = []Entry{{Kind: KindWildcard, Name: "w.example.test", Access: AccessOpen, Port: 1}}
		},
	}
	for what, change := range claims {
		g := grantFor(t, f.portalB.Public(), "beta")
		change(g)
		p, err := g.Marshal()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		out, err := OpenPushed(f.file(t, aEnv, seal(t, signed.Grant, p, f.admin)), f.adminKey, f.redKey)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if len(out.Grants) != 1 || len(out.Rejected) != 1 || out.Rejected[0].Index != 1 {
			t.Errorf("%s: accepted %d, rejected %v; want the second grant left out", what, len(out.Grants), out.Rejected)
			continue
		}
		wantRefusal(t, out.Rejected[0].Err, false, ruleNameHeld)
	}
	// Two machines with wildcard portals of different labels are both kept.
	g := grantFor(t, f.portalB.Public(), "beta")
	o := wildportEntry()
	o.Name = "other.example.test"
	g.Entries = []Entry{g.Entries[0], o}
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out, err := OpenPushed(f.file(t, aEnv, seal(t, signed.Grant, p, f.admin)), f.adminKey, f.redKey)
	if err != nil || len(out.Grants) != 2 {
		t.Fatalf("two labels: %v, %+v", err, out)
	}
}

func TestCheckSocketsOnly(t *testing.T) {
	sockets := wildportGrant(t)
	for i := range sockets.Entries {
		e := &sockets.Entries[i]
		e.Port, e.Socket = 0, "/run/s/s.sock"
	}
	rows := []struct {
		name string
		g    *Grant
		want error
	}{
		// Proves SPEC §4 ("Proposed for phase P"): a machine that takes sockets only accepts a grant whose every entry leads to a socket (D-3).
		{"sockets only", sockets, nil},
		{"no entries", &Grant{Entries: []Entry{}}, nil},
		{"no grant", nil, nil},
		// Proves SPEC §4 ("Proposed for phase P"): a machine that takes sockets only refuses the whole grant when one entry leads to a port (D-3).
		{"a port", validGrant(t), ErrSocketsOnly},
		{"a wildcard portal on a port", func() *Grant {
			g := wildportGrant(t)
			for i := range g.Entries {
				g.Entries[i].Port, g.Entries[i].Socket = 0, "/run/s/s.sock"
			}
			setWildport(g, func(e *Entry) { e.Port, e.Socket = 8080, "" })
			return g
		}(), ErrSocketsOnly},
	}
	for _, r := range rows {
		if err := CheckSocketsOnly(r.g); err != r.want {
			t.Errorf("%s: %v; want %v", r.name, err, r.want)
		}
	}
	// Proves SPEC §6 ("Proposed for phase P"): D-3's reason is a refusal reason a report carries: fixed, printable, at most 100 bytes.
	rp := validReport(t)
	rp.LastRefusal.Reason = ErrSocketsOnly.Error()
	p, err := rp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseReport(p)
	if err != nil || back.LastRefusal.Reason != "leads to a port, and this machine takes sockets only" {
		t.Fatalf("report with D-3's reason: %v", err)
	}
}

func TestReportWildportAndNetwork(t *testing.T) {
	served := Served{Name: "sites.example.test", Wildcard: true, Socket: "/run/router/http.sock", Path: WordOK}
	rows := []struct {
		name   string
		mutate func(r *Report)
		rule   string
	}{
		// Proves SPEC §6 ("Proposed for phase P"): a report's served list holds a wildcard portal, named <label>.<zone>, marked wildcard (P-C12).
		{"wildcard served", func(r *Report) {
			r.Served = append(r.Served[:3:3], served, r.Served[3])
		}, ""},
		{"wildcard served on a port", func(r *Report) {
			s := served
			s.Socket, s.Path, s.Port = "", "", 8080
			r.Served = append(r.Served[:3:3], s, r.Served[3])
		}, ""},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard served name follows the rules of every served name (P-C12).
		{"wildcard served out of order", func(r *Report) { r.Served = append(r.Served, served) }, ruleServedOrder},
		{"wildcard served with no path word", func(r *Report) {
			s := served
			s.Path = ""
			r.Served = append(r.Served[:3:3], s, r.Served[3])
		}, ruleServedPath},
		// Proves SPEC §6 ("Proposed for phase P"): a report says "network":"unconfined" when blue's unit does not confine the network (D-14).
		{"unconfined", func(r *Report) { r.Network = NetworkUnconfined }, ""},
		// Proves SPEC §6 ("Proposed for phase P"): the network field holds no other word (D-14).
		{"confined", func(r *Report) { r.Network = "confined" }, ruleNetworkWord},
		{"capital", func(r *Report) { r.Network = "Unconfined" }, ruleNetworkWord},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			rp := validReport(t)
			r.mutate(rp)
			if r.rule != "" {
				wantRefusal(t, rp.Validate(), false, r.rule)
				return
			}
			p, err := rp.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseReport(p); err != nil {
				t.Fatal(err)
			}
		})
	}
	// Proves SPEC §6 ("Proposed for phase P"): an empty network word is spelled by leaving the field out (D-14).
	p, err := validReport(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.TrimSuffix(string(p), "}") + `,"network":""}`
	if _, err := ParseReport([]byte(bad)); !errors.Is(err, ErrSpelling) {
		t.Fatalf("an empty network word: %v", err)
	}
}
