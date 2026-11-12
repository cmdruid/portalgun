package names

import (
	"strings"
	"testing"
)

var fuzzSeeds = []string{
	"", "app.example.test", "App.Example.Test", "a.b.example.test", "127.0.0.1", "app.example.test:443",
	"APP.Example.Test:443", ":8443", ":", ":0443", ":443:443", "[::1]:443", "app.example.test:443 ",
	"app example.test", "a\n2026-01-01 level=INFO msg=x", "a\x1b[31m.example.test", "a\x00b",
	"café.example.test", "Kpp.example.test", "a_b", "*.example.test", ".example.test",
	"example.test.", "a..b", "-a", "a-", "xn--bcher-kva.example.test", "ab--c.example.test", "a-b-c", "abc--d",
	strings.Repeat("a", 64), strings.Repeat("a.", 127),
}

func checkErr(t *testing.T, in string, err error) {
	t.Helper()
	for _, e := range allErrs {
		if err == e {
			return
		}
	}
	t.Fatalf("%q: error %v is not a package error", in, err)
}

func hostile(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 || s[i] < 0x21 {
			return true
		}
	}
	return false
}

func checkOK(t *testing.T, in string, n Name) {
	t.Helper()
	s := n.String()
	if len(s) > MaxLen || s == "" {
		t.Fatalf("%q: bad length %d", in, len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			t.Fatalf("%q: result %q has byte %#x", in, s, c)
		}
	}
	m, err := Parse(s)
	if err != nil || m != n {
		t.Fatalf("%q: not a fixed point: %q, %v", in, m.String(), err)
	}
	if hostile(in) {
		t.Fatalf("%q: hostile input accepted", in)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		n, err := Parse(in)
		if err != nil {
			checkErr(t, in, err)
			if !n.IsZero() || err == ErrPort {
				t.Fatalf("%q: bad failure %v", in, err)
			}
			return
		}
		checkOK(t, in, n)
		if n.String() != in {
			t.Fatalf("Parse changed %q", in)
		}
	})
}

func FuzzFromHandshake(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		n, err := FromHandshake(in)
		if err != nil {
			checkErr(t, in, err)
			if err == ErrCapital || err == ErrPort {
				t.Fatalf("FromHandshake returned %v", err)
			}
			return
		}
		checkOK(t, in, n)
	})
}

func FuzzFromHost(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		n, err := FromHost(in)
		if err != nil {
			checkErr(t, in, err)
			if err == ErrCapital {
				t.Fatal("FromHost returned ErrCapital")
			}
		} else {
			checkOK(t, in, n)
		}
		if !strings.Contains(in, ":") {
			h, herr := FromHandshake(in)
			if h != n || herr != err {
				t.Fatalf("%q: FromHost and FromHandshake disagree", in)
			}
			p, perr := FromHost(in + ":443")
			if p != h || perr != herr {
				t.Fatalf("%q: :443 form disagrees", in)
			}
		}
	})
}
