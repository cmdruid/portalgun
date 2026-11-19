package grant

import (
	"bytes"
	"errors"
	"path"
	"strings"
	"testing"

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
	for _, n := range []string{"1", "2", "3", "5"} {
		f.Add(bytes.Replace(valid, []byte(`{"format":4,`), []byte(`{"format":`+n+`,`), 1))
	}
	// Credentials (SPEC §6, "Proposed for phase N"): a grant that lists keys
	// and links, and each of their refusals.
	if p, err := credGrant(f).Marshal(); err == nil {
		f.Add(p)
		f.Add(bytes.Replace(p, []byte(`{"format":4,`), []byte(`{"format":2,`), 1))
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
	for _, n := range []string{"1", "2", "3", "5"} {
		f.Add(bytes.Replace(valid, []byte(`{"format":4,`), []byte(`{"format":`+n+`,`), 1))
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
	})
}

func FuzzOpenPushed(f *testing.F) {
	fx := newPushedFixture(f)
	good := fx.file(f, fx.grantA, fx.grantB)
	f.Add(good)
	f.Add(fx.file(f))
	f.Add(append(append([]byte(nil), good...), '\n'))
	f.Add(bytes.Replace(good, []byte(`"format":4`), []byte(`"format":2`), 1))
	f.Add(bytes.Replace(good, []byte(`"format":4`), []byte(`"format":5`), 1))
	f.Add(bytes.Replace(good, []byte(`"grants":[`), []byte(`"grants":null,"x":[`), 1))
	f.Add([]byte(`{"format":4,"statement":null,"grants":[]}`))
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
