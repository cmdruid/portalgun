package control

import (
	"bytes"
	"strings"
	"testing"
)

const (
	randomName = "abcdefghijkmnpq2.apps.example.test"
	mapGood    = `{"request":"map","name":"` + randomName + `","port":20001}`
	unmapGood  = `{"request":"unmap","name":"` + randomName + `"}`
)

func TestMapRequestSpelling(t *testing.T) {
	n := mustName(t, randomName)
	// Proves SPEC §10: the map request is written in its one spelling.
	if got := string(MapRequest(n, 20001)); got != mapGood {
		t.Fatalf("MapRequest wrote %s", got)
	}
	// Proves SPEC §10: the unmap request is written in its one spelling.
	if got := string(UnmapRequest(n)); got != unmapGood {
		t.Fatalf("UnmapRequest wrote %s", got)
	}
	// Proves SPEC §10: the map request in its one spelling is accepted, with its port.
	r, err := ParseRequest([]byte(mapGood))
	if err != nil || r.Kind != RequestMap || r.Name != n || r.Port != 20001 || r.Mode != "" || r.ID != "" {
		t.Fatalf("parsed %+v, %v", r, err)
	}
	// Proves SPEC §10: the ends of the port's range are accepted; the block is the service's to judge.
	for _, b := range [][]byte{MapRequest(n, 1), MapRequest(n, 65535)} {
		if r, err := ParseRequest(b); err != nil || r.Kind != RequestMap {
			t.Fatalf("%s: %+v, %v", b, r, err)
		}
	}
	// Proves SPEC §10: the unmap request in its one spelling is accepted.
	if r, err := ParseRequest([]byte(unmapGood)); err != nil || r.Kind != RequestUnmap || r.Name != n || r.Port != 0 {
		t.Fatalf("parsed %+v, %v", r, err)
	}
	bad := []struct{ what, in string }{
		// Proves SPEC §10: the fields of map in another order are refused.
		{"order", `{"request":"map","port":20001,"name":"` + randomName + `"}`},
		// Proves SPEC §10: map without a port is refused.
		{"no port", `{"request":"map","name":"` + randomName + `"}`},
		// Proves SPEC §10: map with a mode is refused: a random name is always open.
		{"mode", strings.Replace(mapGood, `}`, `,"mode":"open"}`, 1)},
		// Proves SPEC §10: port 0 is refused.
		{"port 0", strings.Replace(mapGood, "20001", "0", 1)},
		// Proves SPEC §10: a port above 65535 is refused.
		{"port 65536", strings.Replace(mapGood, "20001", "65536", 1)},
		// Proves SPEC §10: a negative port is refused.
		{"port negative", strings.Replace(mapGood, "20001", "-1", 1)},
		// Proves SPEC §10: a port with a leading zero is refused.
		{"port leading zero", strings.Replace(mapGood, "20001", "020001", 1)},
		// Proves SPEC §10: a port written as a string is refused.
		{"port string", strings.Replace(mapGood, "20001", `"20001"`, 1)},
		// Proves SPEC §10: a port with an exponent is refused.
		{"port exponent", strings.Replace(mapGood, "20001", "2e4", 1)},
		// Proves SPEC §6: nothing about identity is taken from the message.
		{"uid", strings.Replace(mapGood, `}`, `,"uid":0}`, 1)},
		// Proves SPEC §6: nothing about identity is taken from unmap either.
		{"unmap uid", strings.Replace(unmapGood, `}`, `,"uid":0}`, 1)},
		// Proves SPEC §10: unmap with a port is refused.
		{"unmap port", strings.Replace(unmapGood, `}`, `,"port":20001}`, 1)},
		// Proves SPEC §10: a repeated field is refused.
		{"duplicate", strings.Replace(mapGood, `,"port":20001`, `,"port":20001,"port":20001`, 1)},
		// Proves SPEC §10: a space is refused.
		{"space", strings.Replace(mapGood, `,"port"`, `, "port"`, 1)},
		// Proves SPEC §10: a name in capitals is refused.
		{"capitals", strings.Replace(mapGood, "abcd", "ABCD", 1)},
		// Proves SPEC §10: a name with a trailing dot is refused.
		{"trailing dot", strings.Replace(mapGood, `test"`, `test."`, 1)},
		// Proves SPEC §10: an escaped spelling of the request word is refused.
		{"escaped word", strings.Replace(mapGood, `"map"`, `"m`+`\`+`u0061p"`, 1)},
		// Proves SPEC §10: the request word in capitals is refused.
		{"word capitals", strings.Replace(mapGood, `"map"`, `"MAP"`, 1)},
		// Proves SPEC §10: a trailing line feed is refused.
		{"line feed", mapGood + "\n"},
		// Proves SPEC §10: an unmap with something after it is refused.
		{"unmap trailing", unmapGood + "{}"},
	}
	for _, tc := range bad {
		if _, err := ParseRequest([]byte(tc.in)); err != ErrRequest {
			t.Errorf("%s: %q: err %v; want ErrRequest", tc.what, tc.in, err)
		}
	}
}

func TestMapAnswers(t *testing.T) {
	// Proves SPEC §10: the map answer is written in its one spelling and read back.
	b, err := (&Mapped{Mapped: true}).Marshal()
	if err != nil || string(b) != `{"mapped":true}` {
		t.Fatalf("%s, %v", b, err)
	}
	if _, err := ParseMapped(b); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §10: the unmap answer is written in its one spelling and read back.
	u, err := (&Unmapped{Unmapped: true}).Marshal()
	if err != nil || string(u) != `{"unmapped":true}` {
		t.Fatalf("%s, %v", u, err)
	}
	if _, err := ParseUnmapped(u); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ what, in string }{
		// Proves SPEC §10: a map answer says true.
		{"false", `{"mapped":false}`},
		// Proves SPEC §10: an empty object is not a map answer.
		{"empty", `{}`},
		// Proves SPEC §10: a map answer in another spelling is refused.
		{"string", `{"mapped":"true"}`},
		// Proves SPEC §10: an extra field is refused.
		{"extra", `{"mapped":true,"port":1}`},
		// Proves SPEC §10: a space is refused.
		{"space", `{"mapped": true}`},
		// Proves SPEC §10: an unmap answer is not a map answer.
		{"unmapped", `{"unmapped":true}`},
		// Proves SPEC §10: a refusal is not a map answer.
		{"refusal", `{"refused":"not allowed"}`},
	} {
		if _, err := ParseMapped([]byte(tc.in)); err == nil {
			t.Errorf("map %s: accepted", tc.what)
		}
	}
	for _, tc := range []struct{ what, in string }{
		// Proves SPEC §10: an unmap answer says true.
		{"false", `{"unmapped":false}`},
		// Proves SPEC §10: a map answer is not an unmap answer.
		{"mapped", `{"mapped":true}`},
		// Proves SPEC §10: a trailing line feed is refused.
		{"line feed", `{"unmapped":true}` + "\n"},
	} {
		if _, err := ParseUnmapped([]byte(tc.in)); err == nil {
			t.Errorf("unmap %s: accepted", tc.what)
		}
	}
}

// Proves SPEC §10: the reasons a request is refused are a fixed list, now
// with those of map; a reason outside it is never written.
func TestMapRefusals(t *testing.T) {
	for _, reason := range []string{ReasonNotRandomName, ReasonPortOutsideBlock, ReasonPortOtherName,
		ReasonNotAllowed, ReasonPortNotYours, ReasonNotSaved} {
		b, err := (&Refusal{Refused: reason}).Marshal()
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if r, err := ParseRefusal(b); err != nil || r.Refused != reason {
			t.Fatalf("%s: %v", reason, err)
		}
	}
	if _, err := (&Refusal{Refused: "not mapped"}).Marshal(); err == nil {
		t.Fatal("a reason outside the list was written")
	}
}

// Proves SPEC §10 and AGENTS.md rule 2: a map answer, whatever its bytes,
// never makes the parser panic; one accepted is byte for byte what Marshal
// writes.
func FuzzParseMapped(f *testing.F) {
	f.Add([]byte(`{"mapped":true}`))
	f.Add([]byte(`{"mapped":false}`))
	f.Add([]byte(`{"unmapped":true}`))
	f.Add([]byte(`{"refused":"port outside the block"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseMapped(b)
		if err != nil {
			return
		}
		again, err := m.Marshal()
		if err != nil || !bytes.Equal(again, b) || !m.Mapped {
			t.Fatal("accepted an answer Marshal would not write")
		}
	})
}

// Proves SPEC §10 and AGENTS.md rule 2: an unmap answer, whatever its
// bytes, never makes the parser panic; one accepted is byte for byte what
// Marshal writes.
func FuzzParseUnmapped(f *testing.F) {
	f.Add([]byte(`{"unmapped":true}`))
	f.Add([]byte(`{"unmapped":false}`))
	f.Add([]byte(`{"mapped":true}`))
	f.Add([]byte(`{"refused":"not a random name of this portal"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		u, err := ParseUnmapped(b)
		if err != nil {
			return
		}
		again, err := u.Marshal()
		if err != nil || !bytes.Equal(again, b) || !u.Unmapped {
			t.Fatal("accepted an answer Marshal would not write")
		}
	})
}
