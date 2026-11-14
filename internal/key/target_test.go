package key

import (
	"bytes"
	"strings"
	"testing"
)

const kk = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ" // 43 characters

var _ = [1]int{}[len(kk)-SecretLen]

func targetRows() []struct {
	name, in, cand, path, query string
	ok                          bool
} {
	return []struct {
		name, in, cand, path, query string
		ok                          bool
	}{
		// Proves SPEC §6 ("Proposed for phase K"): the target is "/", the key, the route's path byte for byte, an optional query.
		{"plain", "/" + kk + "/a/b", kk, "/a/b", "", true},
		{"with query", "/" + kk + "/a?x=1&y=%2F", kk, "/a", "x=1&y=%2F", true},
		{"key alone", "/" + kk, kk, "", "", true},
		{"key and query", "/" + kk + "?q", kk, "", "q", true},
		{"empty query", "/" + kk + "/a?", kk, "/a", "", true},
		{"second question mark", "/" + kk + "/a?b?c", kk, "/a", "b?c", true},
		{"alphabet", "/" + strings.Repeat("-_Az09", 7) + "a", strings.Repeat("-_Az09", 7) + "a", "", "", true},
		// Proves SPEC §6 ("Proposed for phase K"): the path is never decoded or cleaned (K-36 is the caller's comparison).
		{"escaped path", "/" + kk + "/%78", kk, "/%78", "", true},
		{"double slash path", "/" + kk + "//x", kk, "//x", "", true},
		{"dot path", "/" + kk + "/./x", kk, "/./x", "", true},
		{"dotdot path", "/" + kk + "/../x", kk, "/../x", "", true},
		// Proves SPEC §6 ("Proposed for phase K"): anything else in the first place is not a key.
		{"42", "/" + kk[1:], "", "", "", false},
		{"44", "/" + kk + "a", "", "", "", false},
		{"44 then path", "/" + kk + "a/x", "", "", "", false},
		{"percent in key", "/" + kk[:20] + "%2F" + kk[23:], "", "", "", false},
		{"absolute form", "http://example.test/" + kk, "", "", "", false},
		{"asterisk", "*", "", "", "", false},
		{"empty", "", "", "", "", false},
		{"no leading slash", kk + "/x", "", "", "", false},
		{"empty first segment", "//" + kk + "/x", "", "", "", false},
		{"backslash", "/" + kk + "/a\\b", "", "", "", false},
		{"backslash in query", "/" + kk + "/a?\\", "", "", "", false},
		{"fragment", "/" + kk + "/a#frag", "", "", "", false},
		{"space", "/" + kk + "/a b", "", "", "", false},
		{"nul", "/" + kk + "/a\x00", "", "", "", false},
		{"tab", "/" + kk + "\t", "", "", "", false},
		{"non-ASCII", "/" + kk + "/é", "", "", "", false},
		{"del", "/" + kk + "/\x7f", "", "", "", false},
		{"too long", "/" + kk + "/" + strings.Repeat("a", MaxTarget-len(kk)-1), "", "", "", false}, // 8193 bytes
		{"longest", "/" + kk + "/" + strings.Repeat("a", MaxTarget-len(kk)-2), kk, "/" + strings.Repeat("a", MaxTarget-len(kk)-2), "", true},
	}
}

// Proves SPEC §6 ("Proposed for phase K"): the request-target of a key is "/",
// then 43 characters, then the path byte for byte, then an optional query.
func TestTarget(t *testing.T) {
	for _, c := range targetRows() {
		t.Run(c.name, func(t *testing.T) {
			cand, path, q, ok := Target(c.in)
			if ok != c.ok || cand != c.cand || path != c.path || q != c.query {
				t.Fatalf("Target(%.60q) = %q %q %q %v", c.in, cand, path, q, ok)
			}
		})
	}
	if n := len("/" + kk + "/" + strings.Repeat("a", MaxTarget-len(kk)-1)); n != MaxTarget+1 {
		t.Fatalf("row is %d bytes", n)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): whatever Target accepts is
// the request-target exactly, split in three, with a candidate that is 43
// characters of the alphabet; and it never panics.
func FuzzKeyTarget(f *testing.F) {
	for _, c := range targetRows() {
		f.Add(c.in)
	}
	f.Fuzz(func(t *testing.T, in string) {
		cand, path, q, ok := Target(in)
		if !ok {
			if cand != "" || path != "" || q != "" {
				t.Fatal("values with false")
			}
			return
		}
		if len(cand) != SecretLen || !validSecret(cand) {
			t.Fatalf("candidate %q", cand)
		}
		if path != "" && path[0] != '/' {
			t.Fatalf("path %q", path)
		}
		got := "/" + cand + path
		if strings.Contains(in, "?") {
			got += "?" + q
		}
		if got != in {
			t.Fatalf("rebuilt %q from %q", got, in)
		}
		if strings.ContainsAny(in, "#\\ ") || len(in) > MaxTarget {
			t.Fatal("accepted a refused byte")
		}
		if _, hok := HashOf(cand); !hok {
			t.Fatal("candidate is not hashable")
		}
	})
}

// Proves SPEC §6 ("Proposed for phase K"): Decode never panics, and what it
// accepts is saved again as the same bytes.
func FuzzDecode(f *testing.F) {
	good, _ := goodState(f)
	f.Add([]byte(good))
	f.Add(NewStore().Encode())
	f.Add([]byte(`{"version":1,"keys":[],"x":1}`))
	f.Add([]byte(good + "x"))
	f.Add([]byte(`{"version":2}`))
	f.Add([]byte(`null`))
	f.Add([]byte(strings.Replace(good, `"generation":1`, `"generation":0`, 1)))
	f.Add([]byte(strings.Replace(good, `"mode":"key"`, `"mode":"link"`, 1)))
	f.Add([]byte(strings.Replace(good, `"entry":{"generation":1,"account":"svc","uid":1001,"mode":"key","dest":"port"},`, "", 1)))
	f.Add([]byte(``))
	f.Add(bytes.Repeat([]byte("{"), 100))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Decode(b)
		if err != nil {
			return
		}
		e1 := s.Encode()
		if !bytes.Equal(e1, b) {
			t.Fatal("accepted a second spelling")
		}
		s2, err := Decode(e1)
		if err != nil {
			t.Fatalf("re-encoded state refused: %v", err)
		}
		if !bytes.Equal(e1, s2.Encode()) {
			t.Fatal("encoding is not stable")
		}
	})
}
