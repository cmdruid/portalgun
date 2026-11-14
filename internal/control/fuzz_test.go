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
	f.Add([]byte(newHead + newTail))
	f.Add([]byte(`{"request":"link-new","name":"wiki.example.test"}`))
	f.Add([]byte(`{"name":"wiki.example.test","request":"link-new",` + newTail))
	f.Add([]byte(`{"request":"link-new","name":"Wiki.example.test",` + newTail))
	f.Add([]byte(newHead + `"ttl":0,"uses":1,"session":43200,"idle":7200,"payload":"hello"}`))
	f.Add([]byte(newHead + `"ttl":01,"uses":1,"session":43200,"idle":7200,"payload":"hello"}`))
	f.Add([]byte(newHead + `"ttl":1,"uses":1,"session":43200,"idle":7200,"payload":"\u0068"}`))
	f.Add([]byte(newHead + `"ttl":1,"uses":1,"session":43200,"idle":7200,"payload":"a\"b\\c<>&"}`))
	f.Add([]byte(`{"request":"link-list","name":"wiki.example.test"}`))
	f.Add([]byte(`{"request":"link-revoke","name":"wiki.example.test","id":"` + sampleID + `"}`))
	f.Add([]byte(`{"request":"link-revoke","name":"wiki.example.test","id":"` + sampleID + `0"}`))
	f.Add([]byte(`{"request":"link-revoke-all","name":"wiki.example.test"}`))
	f.Add([]byte(`{"request":"link-revoke-all","name":"wiki.example.test","name":"a"}`))
	f.Add([]byte(`{"request":"register","name":"wiki.example.test","port":8080,"mode":"link"}`))
	f.Add([]byte(`{"request":"register","name":"wiki.example.test","port":65536,"mode":"open"}`))
	f.Add([]byte(`{"request":"register","name":"wiki.example.test","port":8080,"mode":"static"}`))
	f.Add([]byte(`{"request":"register","name":"wiki.example.test","mode":"link","port":8080}`))
	f.Add([]byte(`{"request":"register","name":"wiki.example.test","port":8080,"mode":"link","uid":0}`))
	f.Add([]byte(`{"request":"register-cancel","name":"wiki.example.test"}`))
	f.Add([]byte(`{"request":"register-cancel","name":"wiki.example.test","port":1}`))
	f.Add([]byte(`{"request":"map","name":"abcdefghijkmnpq2.apps.example.test","port":20001}`))
	f.Add([]byte(`{"request":"map","name":"abcdefghijkmnpq2.apps.example.test","port":0}`))
	f.Add([]byte(`{"request":"map","port":20001,"name":"abcdefghijkmnpq2.apps.example.test"}`))
	f.Add([]byte(`{"request":"map","name":"abcdefghijkmnpq2.apps.example.test","port":20001,"mode":"open"}`))
	f.Add([]byte(`{"request":"unmap","name":"abcdefghijkmnpq2.apps.example.test"}`))
	f.Add([]byte(`{"request":"unmap","name":"abcdefghijkmnpq2.apps.example.test","port":20001}`))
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
		// Whatever is accepted is a request for a valid name, and is byte
		// for byte what its constructor writes.
		n, perr := names.Parse(r.Name.String())
		if perr != nil || n != r.Name {
			t.Fatalf("accepted %q with a name that is not valid", b)
		}
		var again []byte
		switch r.Kind {
		case RequestLinkNew:
			again = LinkNewRequest(r.Name, r.TTL, r.Uses, r.Session, r.Idle, r.Payload)
			if len(b) > MaxRequest || len(r.Payload) > MaxPayload || !printable(r.Payload) {
				t.Fatalf("accepted %q with a payload out of bounds", b)
			}
		case RequestLinkList:
			again = LinkListRequest(r.Name)
		case RequestLinkRevoke:
			again = LinkRevokeRequest(r.Name, r.ID)
		case RequestLinkRevokeAll:
			again = LinkRevokeAllRequest(r.Name)
		case RequestRegister:
			if r.Port < 1 || r.Port > 65535 || (r.Mode != ModeOpen && r.Mode != ModeLink) {
				t.Fatalf("accepted %q with a port or mode out of bounds", b)
			}
			again = RegisterRequest(r.Name, r.Port, r.Mode)
		case RequestRegisterCancel:
			again = RegisterCancelRequest(r.Name)
		case RequestMap:
			if r.Port < 1 || r.Port > 65535 || r.Mode != "" {
				t.Fatalf("accepted %q with a port out of bounds", b)
			}
			again = MapRequest(r.Name, r.Port)
		case RequestUnmap:
			again = UnmapRequest(r.Name)
		default:
			t.Fatalf("accepted %q as %v", b, r.Kind)
		}
		if !bytes.Equal(again, b) {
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

// Proves SPEC §10 and AGENTS.md rule 2: a link-list answer, whatever its
// bytes, never makes the parser panic; one accepted is byte for byte what
// Marshal writes.
func FuzzParseLinkList(f *testing.F) {
	b, _ := sampleLinkList().Marshal()
	f.Add(b)
	f.Add([]byte(`{"links":[],"sessions":[]}`))
	f.Add([]byte(`{"links":null,"sessions":[]}`))
	f.Add([]byte(`{"refused":"no answer"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := ParseLinkList(b)
		if err != nil {
			return
		}
		again, err := l.Marshal()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("accepted an answer Marshal would not write")
		}
	})
}

// Proves SPEC §10 and AGENTS.md rule 2: a revocation answer, whatever its
// bytes, never makes the parser panic; one accepted is byte for byte what
// Marshal writes.
func FuzzParseLinkRevoked(f *testing.F) {
	f.Add([]byte(`{"revoked":true,"sessions":3,"saved":true}`))
	f.Add([]byte(`{"revoked":true,"sessions":0,"saved":false}`))
	f.Add([]byte(`{"revoked":false,"sessions":0,"saved":false}`))
	f.Add([]byte(`{"refused":"no such link"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseLinkRevoked(b)
		if err != nil {
			return
		}
		again, err := r.Marshal()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("accepted an answer Marshal would not write")
		}
	})
}
