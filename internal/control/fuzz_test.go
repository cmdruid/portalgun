package control

import (
	"bytes"
	"testing"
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
	f.Add([]byte(`{"request":"link-new","name":"wiki.example.test","ttl":1,"uses":1,"session":43200,"idle":7200,"payload":""}`))
	f.Add([]byte(`{"request":"key-new","name":"wiki.example.test","ttl":0,"payload":""}`))
	f.Add([]byte(`{"request":"link-list","name":"wiki.example.test"}`))
	f.Add([]byte(`{"request":"key-revoke-all","name":"wiki.example.test"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRequest(b)
		if bytes.Equal(b, []byte(`{"request":"names"}`)) {
			if err != nil || r.Kind != RequestNames {
				t.Fatal("the accepted spelling was refused")
			}
			return
		}
		if err == nil {
			t.Fatalf("accepted %q, which is not the one request", b)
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
	f.Add([]byte(`{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link,key","socket":"/run/door.sock","served":true,"certificate":"none"}]}`))
	f.Add([]byte(`{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"key","port":8080,"socket":"/run/door.sock","served":true,"certificate":"none"}]}`))
	f.Add([]byte(`{"tunnel":"up","grant":null,"names":[],"zone":"example.test"}`))
	f.Add([]byte(`{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none","unlisted":true}],"zone":"example.test"}`))
	f.Add([]byte(`{"tunnel":"up","grant":null,"names":[],"zone":"Example.Test"}`))
	f.Add([]byte(`{"tunnel":"up","grant":null,"names":[],"zone":""}`))
	f.Add([]byte(`{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none","unlisted":false}]}`))
	f.Add([]byte(`{"refused":"no answer"}`))
	f.Add([]byte(`{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none","request":"00112233445566778899aabbccddeeff"}]}`))
	f.Add([]byte(`{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none","request":"ABC"}]}`))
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
