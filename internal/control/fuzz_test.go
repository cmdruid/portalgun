package control

import (
	"bytes"
	"testing"

	"github.com/cmdruid/portalgun/internal/names"
)

// Proves SPEC §10 and AGENTS.md rule 2: a request from a caller, whatever
// its bytes, never makes the parser panic, and only the one accepted
// spelling of each request is accepted.
func FuzzParseRequest(f *testing.F) {
	f.Add([]byte(`{"request":"names"}`))
	f.Add([]byte(`{"request": "names"}`))
	f.Add([]byte(`{"request":"n` + `\` + `u0061mes"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(""))
	f.Add([]byte(`{"request":"link-new","name":"wiki.example.test"}`))
	f.Add([]byte(`{"name":"wiki.example.test","request":"link-new"}`))
	f.Add([]byte(`{"request":"link-new","name":"Wiki.example.test"}`))
	f.Add([]byte(`{"request":"link-new","name":"a","name":"wiki.example.test"}`))
	f.Add([]byte(`{"request":"link-new","name":"wiki.example.test","uid":0}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRequest(b)
		if bytes.Equal(b, []byte(`{"request":"names"}`)) {
			if err != nil || r.Kind != RequestNames {
				t.Fatal("the accepted spelling was refused")
			}
			return
		}
		if err != nil {
			return
		}
		// Whatever is accepted is a link-new request for a valid name,
		// and is byte for byte what LinkNewRequest writes for it.
		if r.Kind != RequestLinkNew {
			t.Fatalf("accepted %q as %v", b, r.Kind)
		}
		n, perr := names.Parse(r.Name.String())
		if perr != nil || n != r.Name || !bytes.Equal(LinkNewRequest(r.Name), b) {
			t.Fatalf("accepted %q, which is not the one spelling", b)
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

// Proves SPEC §6, §10 and AGENTS.md rule 2: a link-new answer, whatever its
// bytes, never makes the client's parser panic; one accepted is byte for
// byte what Marshal writes, and its link is exactly https://, the name
// asked for, /.portalgun/link?t= and 43 base64url characters.
func FuzzParseLinkMade(f *testing.F) {
	b, _ := sampleLinkMade(f).Marshal()
	f.Add(b)
	f.Add([]byte(`{"id":"` + sampleID + `","link":"https://other.example.test/.portalgun/link?t=` + sampleToken + `","expires":1}`))
	f.Add([]byte(`{"refused":"not allowed"}`))
	f.Add([]byte(`{"id":"","link":"","expires":0}`))
	want := mustName(f, sampleName)
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseLinkMade(b, want)
		if err != nil {
			return
		}
		again, err := m.Marshal()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("accepted an answer Marshal would not write")
		}
		const prefix = "https://" + sampleName + "/.portalgun/link?t="
		if len(m.Link) != len(prefix)+43 || m.Link[:len(prefix)] != prefix {
			t.Fatalf("accepted a link of another form")
		}
	})
}
