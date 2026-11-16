package grant

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/signed"
)

func refusalKnown(err error) bool {
	return errors.Is(err, ErrSize) || errors.Is(err, ErrSpelling) || errors.Is(err, ErrFormat) || errors.Is(err, ErrInvalid)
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
	keyed.Entries[1] = Entry{Kind: KindStatic, Name: "app.example.test", Mode: ModeLinkKey, Socket: "s-1", Generation: 2, KeyGeneration: 3,
		Route: &Route{Path: "/a/b", Methods: []string{"GET", "PUT"}, MaxBody: 99}, KeyMaxTTL: 60}
	keyed.Entries[2] = Entry{Kind: KindFixed, Name: "bbbbbbbbbbbbbbbbbbbbbbbbbb.w.example.test", Mode: ModeKey, Port: 8081, KeyGeneration: 1,
		Route: &Route{Path: "/", Methods: []string{"POST"}}, Door: true}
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
		func(g *Grant) { g.Wildcard, g.WildcardAccount, g.Entries = "", nil, g.Entries[1:2] },
		func(g *Grant) { g.Entries[2].Door = false },
	} {
		g := issuerGrant(f)
		mutate(g)
		f.Add(canonical(g))
	}
	empty := validGrant(f)
	empty.Wildcard, empty.WildcardAccount, empty.Entries = "", nil, []Entry{}
	if p, err := empty.Marshal(); err == nil {
		f.Add(p)
	}
	// A wildcard without its account, a fixed entry with one, an old-form
	// random name and a block past the limit: each is refused, none may
	// break the round trip.
	for _, mutate := range []func(g *Grant){
		func(g *Grant) { g.WildcardAccount = nil },
		func(g *Grant) { g.Entries[0].Account = &Account{Name: "alice", UID: 1000} },
		func(g *Grant) { g.Entries[4].Names[0] = "amber-otter-k7m2.w.example.test" },
		func(g *Grant) { g.Entries[4].FirstPort, g.Entries[4].LastPort = 1023, 2048 },
		func(g *Grant) { g.Entries[4].FirstPort, g.Entries[4].LastPort = 20000, 21023 },
		func(g *Grant) { g.Entries[4].Names = manyRandom(256) },
		func(g *Grant) { g.Entries[1].Socket = "x" },
		func(g *Grant) { g.Entries[1].Route = &Route{Path: "/a//", Methods: []string{"GET"}} },
	} {
		g := validGrant(f)
		mutate(g)
		f.Add(canonical(g))
	}
	// Format 2: an unlisted portal's own account and request id, an issuer
	// wildcard without an account, and each shape format 1 refuses.
	for _, g := range []*Grant{format2Grant(f), issuerFormat2Grant(f)} {
		p, err := g.Marshal()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(p)
		f.Add(bytes.Replace(p, []byte(`{"format":2,`), []byte(`{"format":1,`), 1))
	}
	for _, mutate := range []func(g *Grant){
		func(g *Grant) { g.Entries[1].Account = nil },
		func(g *Grant) { g.Entries[1].Mode, g.Entries[1].KeyGeneration, g.Entries[1].Route = ModeOpen, 0, nil },
		func(g *Grant) { g.Entries[0].Account = &Account{Name: "dave", UID: 1003} },
		func(g *Grant) { g.Entries[2].Request = hexID(3) },
		func(g *Grant) { g.Entries[1].Request = strings.ToUpper(hexID(0xabc)) },
		func(g *Grant) { g.WildcardAccount = nil },
	} {
		g := format2Grant(f)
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
		// A valid grant is never of a format below the lowest that can
		// carry it, and it is valid written in that lowest format.
		low := g.LowestFormat()
		if low > g.Format {
			t.Fatalf("format %d grant needs format %d", g.Format, low)
		}
		if _, err := g.MarshalAs(low); err != nil {
			t.Fatalf("grant does not marshal in its lowest format %d: %v", low, err)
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
	if p, err := format2Report(f).Marshal(); err == nil {
		f.Add(p)
		f.Add(bytes.Replace(p, []byte(`{"format":2,`), []byte(`{"format":1,`), 1))
	} else {
		f.Fatal(err)
	}
	for _, mutate := range []func(r *Report){
		func(r *Report) { r.Requests[5].Mode = ModeOpen },
		func(r *Report) { r.Requests[3].Port = 2000 },
		func(r *Report) { r.Requests[3].Route = nil },
		func(r *Report) { r.Requests[3].Socket = "../x" },
		func(r *Report) { r.Requests[3].Socket = "erin" },
		func(r *Report) { r.Requests[3].Socket = "dave-" },
		func(r *Report) { r.Requests[4].Name = "abcdefghijklmnopqrstuvwxyz.w.example.test" },
	} {
		r := format2Report(f)
		mutate(r)
		f.Add(canonical(r))
	}
	for _, mutate := range []func(r *Report){
		func(r *Report) { r.Served, r.Mapped = []Served{}, []Mapped{} },
		func(r *Report) { r.Served, r.Mapped = nil, nil },
		func(r *Report) { r.Served[0].To = Destination{Kind: DestSocket, Socket: "s-1"} },
		func(r *Report) { r.Served[0].To = Destination{Kind: DestSocket, Port: 1, Socket: "s"} },
		func(r *Report) { r.Links[0].Keys = MaxKeysPerName },
		func(r *Report) { r.Links[0].Keys = MaxKeysPerName + 1 },
		func(r *Report) { r.Served[0].Owner = uidp(0) },
		func(r *Report) { r.Mapped[0].Port = 1023 },
		func(r *Report) { r.Served = servedN(MaxServed) },
		func(r *Report) { r.Mapped = mappedN(MaxMapped) },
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
	})
}

func FuzzOpenPushed(f *testing.F) {
	fx := newPushedFixture(f)
	good := fx.file(f, fx.grantA, fx.grantB)
	f.Add(good)
	f.Add(fx.file(f))
	f.Add(append(append([]byte(nil), good...), '\n'))
	f.Add(bytes.Replace(good, []byte(`"format":1`), []byte(`"format":2`), 1))
	f.Add(bytes.Replace(good, []byte(`"format":1`), []byte(`"format":3`), 1))
	f.Add(bytes.Replace(good, []byte(`"grants":[`), []byte(`"grants":null,"x":[`), 1))
	f.Add([]byte(`{"format":1,"statement":null,"grants":[]}`))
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
