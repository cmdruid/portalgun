package grant

import (
	"bytes"
	"errors"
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
	empty := validGrant(f)
	empty.Wildcard, empty.Entries = "", []Entry{}
	if p, err := empty.Marshal(); err == nil {
		f.Add(p)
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
