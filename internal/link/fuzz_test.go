package link

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// Proves SPEC §6: whatever the query parser accepts is exactly t= and 43
// base64url characters, and it never panics.
func FuzzTokenFromQuery(f *testing.F) {
	for _, c := range tokenRows() {
		f.Add(c.in)
	}
	f.Fuzz(func(t *testing.T, in string) {
		tok, ok := TokenFromQuery(in)
		body, bok := TokenFromBody([]byte(in))
		if ok != bok || tok != body {
			t.Fatal("query and body disagree")
		}
		if !ok {
			return
		}
		if len(in) != 2+SecretLen || !strings.HasPrefix(in, "t=") || !validSecret(in[2:]) {
			t.Fatalf("accepted %q", in)
		}
		if "t="+tok.Reveal() != in {
			t.Fatal("token differs from input")
		}
	})
}

// Proves SPEC §6: no Cookie header makes the session reader panic, and
// what it returns came from a line.
func FuzzSessionCookie(f *testing.F) {
	v := secret('v')
	f.Add(CookieName+"="+v, "")
	f.Add(CookieName+"="+v, CookieName+"="+v)
	f.Add("a=1; "+CookieName+"="+v+"; b=2", "")
	f.Add("__host-portalgun.session="+v, CookieName+"x="+v)
	f.Add("garbage", CookieName+"="+v)
	f.Add("", "")
	f.Add(CookieName+"=\""+v+"\"", ";;;")
	f.Fuzz(func(t *testing.T, a, b string) {
		val, ok := SessionCookie([]string{a, b})
		if ok && !strings.Contains(a+b, val) {
			t.Fatal("value not from the input")
		}
		if ok && !strings.Contains(a+b, CookieName+"=") {
			t.Fatal("accepted with no cookie of the name")
		}
		if !ok && val != "" {
			t.Fatal("value with false")
		}
	})
}

// Proves SPEC §6 ("Proposed for phase N"): Decode never panics, refuses
// with one of its two errors, and what it accepts is its input saved again.
func FuzzDecode(f *testing.F) {
	good, _ := goodState(f)
	f.Add([]byte(good))
	f.Add([]byte(`{"version":3,"spent":[],"sessions":[]}`))
	f.Add([]byte(`{"version":1,"links":[],"sessions":[]}`))
	f.Add([]byte(`{"version":3,"spent":[],"sessions":[],"x":1}`))
	f.Add([]byte(good + "x"))
	f.Add([]byte(`{"version":2}`))
	f.Add([]byte(`null`))
	f.Add([]byte(strings.Replace(good, `"used":1`, `"used":11`, 1)))
	f.Add([]byte(strings.Replace(good, `"payload":"p"`, `"payload":"a\u0001"`, 1)))
	f.Add([]byte(strings.Replace(good, `"port":8080,`, `"socket":"/run/a/a.sock",`, 1)))
	f.Add([]byte(strings.Replace(good, `"access":"restricted"`, `"access":"open"`, 1)))
	f.Add([]byte(strings.Replace(good, `"access":"restricted"`, `"mode":"link,key"`, 1)))
	f.Add([]byte(strings.Replace(good, `"expires":`, `"expires":9223372036854775807,"x":`, 1)))
	f.Add([]byte(strings.Replace(good, `"version":3,`, `"version":3,"links_from":7,`, 1)))
	f.Add([]byte(strings.Replace(good, `"confirmed":1,`, `"confirmed":-1,`, 1)))
	f.Add([]byte(``))
	f.Add(bytes.Repeat([]byte("{"), 100))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Decode(b)
		if err != nil {
			if !errors.Is(err, ErrState) && !errors.Is(err, ErrVersion) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		e1, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(e1, b) {
			t.Fatal("accepted a second spelling")
		}
		s2, err := Decode(e1)
		if err != nil {
			t.Fatalf("re-encoded state refused: %v", err)
		}
		e2, err := s2.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(e1, e2) {
			t.Fatal("encoding is not stable")
		}
	})
}
