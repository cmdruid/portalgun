package control

import (
	"bytes"
	"testing"
)

// Proves SPEC §10 and AGENTS.md rule 2: a request from a caller, whatever
// its bytes, never makes the parser panic, and only the one accepted
// spelling is accepted.
func FuzzParseRequest(f *testing.F) {
	f.Add([]byte(`{"request":"names"}`))
	f.Add([]byte(`{"request": "names"}`))
	f.Add([]byte(`{"request":"n` + `\` + `u0061mes"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRequest(b)
		if bytes.Equal(b, []byte(`{"request":"names"}`)) {
			if err != nil || r.Kind != RequestNames {
				t.Fatal("the accepted spelling was refused")
			}
			return
		}
		if err == nil {
			t.Fatalf("accepted %q", b)
		}
	})
}

// Proves SPEC §10 and AGENTS.md rule 2: an answer, whatever its bytes,
// never makes the parser panic, and one accepted is byte for byte what
// Marshal writes.
func FuzzParseNames(f *testing.F) {
	b, _ := sampleNames().Marshal()
	f.Add(b)
	f.Add([]byte(`{"tunnel":"down","grant":null,"names":[]}`))
	f.Add([]byte(`{"refused":"no answer"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		n, err := ParseNames(b)
		if err != nil {
			return
		}
		again, err := n.Marshal()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("accepted an answer Marshal would not write")
		}
	})
}
