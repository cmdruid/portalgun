package grant

import (
	"bytes"
	"errors"
	"path"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

func refusalKnown(err error) bool {
	return errors.Is(err, ErrSize) || errors.Is(err, ErrSpelling) || errors.Is(err, ErrFormat) || errors.Is(err, ErrInvalid)
}

// Proves SPEC §6 ("Proposed for phase N"): a socket path that passes is plain
// and absolute: it begins with "/", is at most 256 bytes, is its own clean
// form, has no "." or ".." component, and holds no byte outside the
// component alphabet but "/".
func FuzzValidSocketPath(f *testing.F) {
	for _, s := range []string{"/run/app/app.sock", "/", "", "a/b", "/a/", "//a", "/a/../b", "/a/./b", "/a\x00b",
		"/" + strings.Repeat("a/", 127) + "a", "/a b", "/@x/+y/_z/-w.sock"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !ValidSocketPath(s) {
			return
		}
		if s[0] != '/' || len(s) > MaxSocketPath || path.Clean(s) != s || s == "/" {
			t.Fatalf("%q passed but is not plain", s)
		}
		for _, c := range strings.Split(s[1:], "/") {
			if c == "" || c == "." || c == ".." {
				t.Fatalf("%q passed with component %q", s, c)
			}
		}
		for i := 0; i < len(s); i++ {
			b := s[i]
			if b != '/' && !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.IndexByte("._-@+", b) >= 0) {
				t.Fatalf("%q passed with byte %#x", s, b)
			}
		}
	})
}

func seedFuzz(f *testing.F, valid []byte, esc string) {
	f.Add(valid)
	for _, v := range spellingVariants(valid, esc, nil) {
		f.Add(v)
	}
}

func FuzzParseGrant(f *testing.F) {
	valid, err := validGrant(f).Marshal()
	if err != nil {
		f.Fatal(err)
	}
	seedFuzz(f, valid, "tunnel")
	keyed := validGrant(f)
	keyed.Entries[1] = Entry{Kind: KindStatic, Name: "app.example.test", Access: AccessRestricted, Socket: "/run/s-1/s-1.sock",
		Route: &Route{Path: "/a/b", Methods: []string{"GET", "PUT"}, MaxBody: 99}}
	keyed.Entries[2] = Entry{Kind: KindFixed, Name: "bbbbbbbbbbbbbbbbbbbbbbbbbb.w.example.test", Access: AccessRestricted, Port: 8081,
		Route: &Route{Path: "/", Methods: []string{"POST"}}, Unlisted: true}
	if p, err := keyed.Marshal(); err == nil {
		f.Add(p)
	} else {
		f.Fatal(err)
	}
	if p, err := issuerGrant(f).Marshal(); err == nil {
		f.Add(p)
	} else {
		f.Fatal(err)
	}
	for _, mutate := range []func(g *Grant){
		func(g *Grant) { g.WildcardIssuer = "http://acme.example.test/a" },
		func(g *Grant) { g.WildcardIssuer = "" },
		func(g *Grant) { g.Wildcard, g.Entries = "", g.Entries[1:2] },
		func(g *Grant) { g.Entries[2].Unlisted = false },
	} {
		g := issuerGrant(f)
		mutate(g)
		f.Add(canonical(g))
	}
	// Format 5 ("Proposed for phase P"): a wildcard portal, its issuer, the
	// authorities, and each of their refusals.
	wild := wildportGrant(f)
	wild.Authorities = []string{"acme.example.test", "ca.example.test"}
	setWildport(wild, func(e *Entry) { e.Issuer = "https://acme.example.test/acct/9" })
	if p, err := wild.Marshal(); err == nil {
		f.Add(p)
	} else {
		f.Fatal(err)
	}
	for _, mutate := range []func(g *Grant){
		func(g *Grant) { setWildport(g, func(e *Entry) { e.Name = "a.sites.example.test" }) },
		func(g *Grant) { setWildport(g, func(e *Entry) { e.Name = "w.example.test" }) },
		func(g *Grant) { setWildport(g, func(e *Entry) { e.Access = AccessRestricted }) },
		func(g *Grant) {
			setWildport(g, func(e *Entry) { e.Route = &Route{Path: "/", Methods: []string{"GET"}} })
		},
		func(g *Grant) { setWildport(g, func(e *Entry) { e.Keys = []Key{{ID: hexID(1), Hash: credHash(1)}} }) },
		func(g *Grant) { setWildport(g, func(e *Entry) { e.Unlisted = true }) },
		func(g *Grant) { g.Entries[1].Issuer = "https://acme.example.test/acct/9" },
		func(g *Grant) { g.Authorities = []string{"a.example.test", "b.example.test", "c.example.test"} },
		func(g *Grant) { g.Authorities = []string{"acme.example.test:443"} },
		func(g *Grant) { g.Authorities = []string{"b.example.test", "a.example.test"} },
		func(g *Grant) {
			g.Entries = append(g.Entries[:3:3], Entry{Kind: KindStatic, Name: "sites.example.test", Access: AccessOpen, Port: 1}, g.Entries[3], g.Entries[4])
		},
	} {
		g := wildportGrant(f)
		mutate(g)
		f.Add(canonical(g))
	}
	empty := validGrant(f)
	empty.Wildcard, empty.Entries = "", []Entry{}
	if p, err := empty.Marshal(); err == nil {
		f.Add(p)
	}
	// Each shape below is refused; none may break the round trip.
	for _, mutate := range []func(g *Grant){
		func(g *Grant) { g.Entries[3].Kind = "random" },
		func(g *Grant) { g.Entries[1].Socket = "x" },
		func(g *Grant) { g.Entries[1].Route = &Route{Path: "/a//", Methods: []string{"GET"}} },
	} {
		g := validGrant(f)
		mutate(g)
		f.Add(canonical(g))
	}
	// An unlisted portal of open mode is refused; today's in the formats
	// around it is refused whole.
	for _, mutate := range []func(g *Grant){
		func(g *Grant) { g.Entries[2].Access, g.Entries[2].Route = AccessOpen, nil },
	} {
		g := issuerGrant(f)
		mutate(g)
		f.Add(canonical(g))
	}
	for _, n := range []string{"1", "2", "3", "4", "6"} {
		f.Add(bytes.Replace(valid, []byte(`{"format":5,`), []byte(`{"format":`+n+`,`), 1))
	}
	// Credentials (SPEC §6, "Proposed for phase N"): a grant that lists keys
	// and links, and each of their refusals.
	if p, err := credGrant(f).Marshal(); err == nil {
		f.Add(p)
		f.Add(bytes.Replace(p, []byte(`{"format":5,`), []byte(`{"format":2,`), 1))
	} else {
		f.Fatal(err)
	}
	for _, mutate := range []func(g *Grant){
		func(g *Grant) { g.CredentialsUntil = 0 },
		func(g *Grant) { g.CredentialsUntil = g.Signed + CredentialWindow + 1 },
		func(g *Grant) { g.Entries[3].Links[0].ID = hexID(1) },
		func(g *Grant) { g.Entries[3].Links[0].Hash = credHash(1) },
		func(g *Grant) { g.Entries[1].Links[0].Since = g.Serial + 1 },
		func(g *Grant) { g.Entries[1].Links[0].Expires = g.Signed + CredentialWindow + 1 },
		func(g *Grant) { g.Entries[1].Links[0].Idle = g.Entries[1].Links[0].Session + 1 },
		func(g *Grant) { g.Entries[1].Links[0].Payload = strings.Repeat("\"", MaxPayload+1) },
		func(g *Grant) { g.Entries[2].Links = []Link{} },
		func(g *Grant) { g.Entries[1].Links = make([]Link, MaxLinksPerPortal+1) },
		func(g *Grant) { g.Entries[2].Keys = []Key{} },
		func(g *Grant) {
			g.Entries[0].Keys[0], g.Entries[0].Keys[1] = g.Entries[0].Keys[1], g.Entries[0].Keys[0]
		},
	} {
		g := credGrant(f)
		mutate(g)
		f.Add(canonical(g))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		g, err := ParseGrant(data)
		if err != nil {
			if !refusalKnown(err) || !fixedError(err) {
				t.Fatalf("unexpected error %q", err)
			}
			return
		}
		out, err := g.Marshal()
		if err != nil || !bytes.Equal(out, data) {
			t.Fatalf("parsed grant does not marshal to its input: %v", err)
		}
		if g.Format != Format || g.CredentialsUntil <= g.Signed {
			t.Fatalf("parsed grant of format %d, credentials until %d", g.Format, g.CredentialsUntil)
		}
		// The authorities are host names of the allowed shape: at most two,
		// canonical names (so no port, no scheme, no trailing dot), ascending.
		if len(g.Authorities) > MaxAuthorities {
			t.Fatalf("a parsed grant lists %d authorities", len(g.Authorities))
		}
		for i, h := range g.Authorities {
			if n, err := names.Parse(h); err != nil || n.String() != h || strings.ContainsAny(h, ":/") || (i > 0 && h <= g.Authorities[i-1]) {
				t.Fatalf("a parsed grant lists authority %q", h)
			}
		}
		// A wildcard portal is open only, with no credential, route or mark;
		// an issuer is on a wildcard portal only.
		for i := range g.Entries {
			e := &g.Entries[i]
			if e.Kind != KindWildcard {
				if e.Issuer != "" {
					t.Fatalf("an entry of kind %s has an issuer", e.Kind)
				}
				continue
			}
			if e.Access != AccessOpen || e.Keys != nil || e.Links != nil || e.Route != nil || e.Unlisted {
				t.Fatalf("a parsed wildcard portal is %+v", e)
			}
		}
		checkLookup(t, g)
	})
}

// checkLookup holds g's Lookup to its rule for names made from each entry:
// the entry's name, one label under it, and two labels under it. Whatever
// Lookup finds is named n exactly (a static or fixed entry), or is a
// wildcard portal named Parent(n); a name one label under a wildcard portal
// always finds that portal.
func checkLookup(t *testing.T, g *Grant) {
	t.Helper()
	for i := range g.Entries {
		e := &g.Entries[i]
		for _, probe := range []string{e.Name, "x." + e.Name, "x.y." + e.Name} {
			n, err := names.Parse(probe)
			if err != nil {
				continue
			}
			checkFound(t, g, n)
			if e.Kind == KindWildcard {
				found, ok := g.Lookup(n)
				switch probe {
				case "x." + e.Name:
					if !ok || found != e {
						t.Fatalf("a name under wildcard portal %s finds %v", e.Name, found)
					}
				default:
					if ok && found.Kind == KindWildcard {
						t.Fatalf("%s finds a wildcard portal", probe)
					}
				}
			}
		}
	}
}

// checkFound fails if g.Lookup(n) finds an entry whose name n is not equal
// to, or exactly one label under, by the entry's kind.
func checkFound(t *testing.T, g *Grant, n names.Name) {
	t.Helper()
	found, ok := g.Lookup(n)
	if !ok {
		return
	}
	switch found.Kind {
	case KindStatic, KindFixed:
		if found.Name != n.String() {
			t.Fatalf("%s finds %s entry %s", n, found.Kind, found.Name)
		}
	case KindWildcard:
		p, ok := Parent(n)
		if !ok || p.String() != found.Name || len(n.Labels()) != len(p.Labels())+1 {
			t.Fatalf("%s finds wildcard portal %s", n, found.Name)
		}
	default:
		t.Fatalf("%s finds an entry of kind %q", n, found.Kind)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): whatever server name a visitor
// sends, Lookup finds a static or fixed entry only by its exact name, and a
// wildcard portal only for a name exactly one label under it (P-C5).
func FuzzLookup(f *testing.F) {
	for _, s := range []string{"app.example.test", "a.w.example.test", "blog.sites.example.test", "sites.example.test",
		"a.b.sites.example.test", "BLOG.Sites.Example.Test", "blog.sites.example.test.", ".sites.example.test",
		"x.app.example.test", "other.w.example.test", "", "sites", "blog.sites.example.test:443"} {
		f.Add(s)
	}
	g := wildportGrant(f)
	if err := g.Validate(); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := names.FromHandshake(s)
		if err != nil {
			return
		}
		checkFound(t, g, n)
	})
}

func FuzzParseStatement(f *testing.F) {
	valid, err := validStatement(f).Marshal()
	if err != nil {
		f.Fatal(err)
	}
	seedFuzz(f, valid, "tunnel")
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := ParseStatement(data)
		if err != nil {
			if !refusalKnown(err) || !fixedError(err) {
				t.Fatalf("unexpected error %q", err)
			}
			return
		}
		out, err := s.Marshal()
		if err != nil || !bytes.Equal(out, data) {
			t.Fatalf("parsed statement does not marshal to its input: %v", err)
		}
	})
}

func FuzzParseReport(f *testing.F) {
	valid, err := validReport(f).Marshal()
	if err != nil {
		f.Fatal(err)
	}
	seedFuzz(f, valid, "grant")
	for _, n := range []string{"1", "2", "3", "4", "6"} {
		f.Add(bytes.Replace(valid, []byte(`{"format":5,`), []byte(`{"format":`+n+`,`), 1))
	}
	for _, mutate := range []func(r *Report){
		func(r *Report) { r.Served = []Served{} },
		func(r *Report) { r.Served = nil },
		func(r *Report) { r.Served[0].Port, r.Served[0].Socket = 0, "s-1" },
		func(r *Report) { r.Served[0].Port, r.Served[0].Socket = 0, "/run/s-1/s.sock" },
		func(r *Report) {
			r.Served[0].Port, r.Served[0].Socket = 0, "/run/s-1/s.sock"
			r.Served[0].Path, r.Served[0].Connect = WordDirectoryWritable, WordTimedOut
		},
		func(r *Report) { r.Served[0].Path, r.Served[0].Connect = WordOK, WordNothingListening },
		func(r *Report) { r.Served[0].Port, r.Served[0].Socket = 1, "s" },
		func(r *Report) { r.Served[2].Path = "" },
		func(r *Report) { r.Served[0].Connect = WordSymlink },
		func(r *Report) { r.Links[0].Used = MaxLinkUses },
		func(r *Report) { r.Links[0].Used = MaxLinkUses + 1 },
		func(r *Report) { r.Links[1].ID = r.Links[0].ID },
		func(r *Report) { r.LinksFrom = 0 },
		func(r *Report) { r.LinksFrom = -1 },
		func(r *Report) { r.Served = servedN(MaxServed) },
		func(r *Report) { r.Certificates = certificatesN(MaxCertificates) },
		func(r *Report) { r.Certificates = certificatesN(MaxCertificates + 1) },
		// Format 5 ("Proposed for phase P"): a wildcard portal served, the
		// network word, D-3's reason.
		func(r *Report) {
			r.Served = append(r.Served[:3:3], Served{Name: "sites.example.test", Wildcard: true, Socket: "/run/r/h.sock", Path: WordOK}, r.Served[3])
		},
		func(r *Report) { r.Network = NetworkUnconfined },
		func(r *Report) { r.Network = "confined" },
		func(r *Report) { r.LastRefusal.Reason = ErrSocketsOnly.Error() },
	} {
		r := validReport(f)
		mutate(r)
		f.Add(canonical(r))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParseReport(data)
		if err != nil {
			if !refusalKnown(err) || !fixedError(err) {
				t.Fatalf("unexpected error %q", err)
			}
			return
		}
		out, err := r.Marshal()
		if err != nil || !bytes.Equal(out, data) {
			t.Fatalf("parsed report does not marshal to its input: %v", err)
		}
		// Every list a machine reports is bounded, so that the admin's work
		// on one report is.
		if len(r.Certificates) > MaxCertificates || len(r.Served) > MaxServed || len(r.Links) > MaxLinks {
			t.Fatalf("a parsed report holds %d certificates, %d served names, %d links",
				len(r.Certificates), len(r.Served), len(r.Links))
		}
		if r.Network != "" && r.Network != NetworkUnconfined {
			t.Fatalf("a parsed report's network is %q", r.Network)
		}
	})
}

func FuzzOpenPushed(f *testing.F) {
	fx := newPushedFixture(f)
	good := fx.file(f, fx.grantA, fx.grantB)
	f.Add(good)
	f.Add(fx.file(f))
	f.Add(append(append([]byte(nil), good...), '\n'))
	f.Add(bytes.Replace(good, []byte(`"format":5`), []byte(`"format":2`), 1))
	f.Add(bytes.Replace(good, []byte(`"format":5`), []byte(`"format":6`), 1))
	f.Add(bytes.Replace(good, []byte(`"format":5`), []byte(`"format":4`), 1))
	f.Add(bytes.Replace(good, []byte(`"grants":[`), []byte(`"grants":null,"x":[`), 1))
	f.Add([]byte(`{"format":5,"statement":null,"grants":[]}`))
	// Format 5 ("Proposed for phase P"): grants holding wildcard portals,
	// two of them the same label.
	wa := grantFor(f, fx.portalA.Public(), "alpha")
	wa.Entries = append(wa.Entries[:3:3], wildportEntry(), wa.Entries[3])
	wb := grantFor(f, fx.portalB.Public(), "beta")
	wb.Entries = []Entry{wildportEntry()}
	var wild [][]byte
	for _, g := range []*Grant{wa, wb} {
		p, err := g.Marshal()
		if err != nil {
			f.Fatal(err)
		}
		wild = append(wild, seal(f, signed.Grant, p, fx.admin))
	}
	f.Add(fx.file(f, wild...))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := OpenPushed(data, fx.adminKey, fx.redKey)
		if err != nil {
			if p != nil {
				t.Fatal("result returned with an error")
			}
			return
		}
		if _, err := signed.Open(signed.Statement, p.StatementEnvelope, fx.adminKey, MaxStatement); err != nil {
			t.Fatalf("statement envelope does not open: %v", err)
		}
		for _, g := range p.Grants {
			if _, err := signed.Open(signed.Grant, g.Envelope, fx.adminKey, MaxGrant); err != nil {
				t.Fatalf("grant envelope does not open: %v", err)
			}
		}
		// No name, wildcard portal's label or machine wildcard is held by two
		// grants that passed.
		held := map[string]bool{}
		for _, g := range p.Grants {
			for _, c := range g.Grant.claims() {
				if held[c] {
					t.Fatal("two grants that passed hold one name")
				}
				held[c] = true
			}
		}
		// What red then applies: whatever it decides, no grant of another
		// push is kept and every place in the file is in one list, in order.
		total := len(p.Grants) + len(p.Rejected)
		if _, err := AcceptPushed(p, Accepted{}, p.Statement.Signed); err != nil {
			return
		}
		if len(p.Grants)+len(p.Rejected) != total {
			t.Fatal("AcceptPushed lost a grant")
		}
		for _, g := range p.Grants {
			if g.Grant.Signed != p.Statement.Signed {
				t.Fatal("a grant of another push was kept")
			}
		}
		for i := 1; i < len(p.Rejected); i++ {
			if p.Rejected[i].Index <= p.Rejected[i-1].Index {
				t.Fatal("rejected grants out of order")
			}
		}
	})
}
