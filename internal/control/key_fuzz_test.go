package control

import (
	"bytes"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Proves SPEC §6 ("Proposed for phase K"), digest rules K-18, K-70 and AGENTS.md rule 2: a key-new answer, whatever its
// bytes, never makes the parser panic; one accepted is byte for byte what
// Marshal writes and holds a key of 43 characters.
func FuzzParseKeyMade(f *testing.F) {
	b, _ := sampleKeyMade().Marshal()
	f.Add(b)
	f.Add([]byte(`{"id":"` + sampleID + `","key":"` + sampleToken + `=","expires":0}`))
	f.Add([]byte(`{"id":"` + sampleID + `","key":"` + sampleToken + `","expires":0,"path":"/v1/"}`))
	f.Add([]byte(`{"id":"` + sampleID + `","key":"` + sampleToken + `","expires":0,"path":"/a/../b"}`))
	f.Add([]byte(`{"id":"` + sampleID + `","key":"` + sampleToken + `","expires":0,"path":""}`))
	f.Add([]byte(`{"refused":"too many keys"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseKeyMade(b)
		if err != nil {
			return
		}
		again, err := m.Marshal()
		if err != nil || !bytes.Equal(again, b) || len(m.Key) != 43 || (m.Path != "" && !grant.PlainPath(m.Path)) {
			t.Fatal("accepted an answer Marshal would not write")
		}
	})
}

// Proves SPEC §6 ("Proposed for phase K"), digest rules K-20, K-70 and AGENTS.md rule 2: a key-list answer, whatever its
// bytes, never makes the parser panic; one accepted is byte for byte what
// Marshal writes.
func FuzzParseKeyList(f *testing.F) {
	b, _ := sampleKeyList().Marshal()
	f.Add(b)
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`{"keys":null}`))
	f.Add([]byte(`{"refused":"no answer"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := ParseKeyList(b)
		if err != nil {
			return
		}
		again, err := l.Marshal()
		if err != nil || !bytes.Equal(again, b) || len(l.Keys) > MaxListKeys {
			t.Fatal("accepted an answer Marshal would not write")
		}
	})
}

// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70 and AGENTS.md rule 2: a key revocation answer, whatever its
// bytes, never makes the parser panic; one accepted is byte for byte what
// Marshal writes.
func FuzzParseKeysRevoked(f *testing.F) {
	f.Add([]byte(`{"revoked":3,"saved":true}`))
	f.Add([]byte(`{"revoked":0,"saved":false}`))
	f.Add([]byte(`{"revoked":65,"saved":true}`))
	f.Add([]byte(`{"refused":"no such key"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseKeysRevoked(b)
		if err != nil {
			return
		}
		again, err := r.Marshal()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("accepted an answer Marshal would not write")
		}
	})
}
