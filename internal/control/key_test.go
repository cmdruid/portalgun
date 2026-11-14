package control

import (
	"bytes"
	"strings"
	"testing"
)

const (
	keyName   = `"name":"wiki.example.test"`
	sampleKey = sampleToken
)

func sampleKeyMade() *KeyMade {
	return &KeyMade{ID: sampleID, Key: sampleKey, Expires: 1_800_000_000}
}

func sampleKeyList() *KeyList {
	return &KeyList{Keys: []KeyInfo{
		{ID: "0123456789abcdef0123456789abcdef", Made: 1_700_000_000, Expires: 0, Payload: "ci"},
		{ID: "1123456789abcdef0123456789abcdef", Made: 1_700_000_001, Expires: 1_800_000_000, Payload: ""},
	}}
}

func TestKeyRequests(t *testing.T) {
	n := mustName(t, sampleName)
	long := strings.Repeat("x", MaxPayload)
	// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: the four key requests are accepted in their one spelling.
	for _, tc := range []struct {
		in   []byte
		want Request
	}{
		{KeyNewRequest(n, 0, ""), Request{Kind: RequestKeyNew, Name: n}},
		{KeyNewRequest(n, MaxKeyTTL, "a\"b\\c<>&"), Request{Kind: RequestKeyNew, Name: n, TTL: MaxKeyTTL, Payload: "a\"b\\c<>&"}},
		{KeyNewRequest(n, 0, "a b"), Request{Kind: RequestKeyNew, Name: n, Payload: "a b"}},
		{KeyNewRequest(n, 3600, long), Request{Kind: RequestKeyNew, Name: n, TTL: 3600, Payload: long}},
		{KeyListRequest(n), Request{Kind: RequestKeyList, Name: n}},
		{KeyRevokeRequest(n, sampleID), Request{Kind: RequestKeyRevoke, Name: n, ID: sampleID}},
		{KeyRevokeAllRequest(n), Request{Kind: RequestKeyRevokeAll, Name: n}},
	} {
		got, err := ParseRequest(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("%q: %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
	}
	if got := string(KeyNewRequest(n, 60, "p")); got != `{"request":"key-new",`+keyName+`,"ttl":60,"payload":"p"}` {
		t.Errorf("spelling %s", got)
	}
	head := `{"request":"key-new",` + keyName + `,`
	for _, tc := range []struct{ name, in string }{
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: a name that is not valid is refused.
		{"bad name", `{"request":"key-list","name":"Wiki.example.test"}`},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-71: a negative ttl is refused.
		{"ttl negative", head + `"ttl":-1,"payload":""}`},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-71: a ttl beyond ten years is refused.
		{"ttl large", head + `"ttl":315360001,"payload":""}`},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-20: a payload over 1024 bytes is refused.
		{"payload long", string(KeyNewRequest(n, 0, long+"x"))},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-20: a payload with a control character is refused.
		{"payload control", head + `"ttl":0,"payload":"a\u0001"}`},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-20: a payload with a leading or trailing space is refused, as key refuses it.
		{"payload leading space", head + `"ttl":0,"payload":" a"}`},
		{"payload trailing space", head + `"ttl":0,"payload":"a "}`},
		{"payload only space", head + `"ttl":0,"payload":" "}`},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-20: a payload with a byte beyond ASCII is refused.
		{"payload non-ascii", head + "\"ttl\":0,\"payload\":\"\xc3\xa9\"}"},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: an identifier of the wrong form is refused.
		{"id upper", `{"request":"key-revoke",` + keyName + `,"id":"` + strings.ToUpper(sampleID) + `"}`},
		{"id short", `{"request":"key-revoke",` + keyName + `,"id":"` + sampleID[:31] + `"}`},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: an unknown field is refused.
		{"unknown field", `{"request":"key-list",` + keyName + `,"x":1}`},
		{"unknown field on new", head + `"ttl":0,"payload":"","uses":1}`},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: a second spelling (space, other order, escape, repeat, missing field) is refused.
		{"space", `{"request": "key-list",` + keyName + `}`},
		{"order", `{` + keyName + `,"request":"key-list"}`},
		{"escape", head + `"ttl":0,"payload":"` + `\` + `u0068"}`},
		{"repeat", `{"request":"key-list",` + keyName + `,"name":"a.example.test"}`},
		{"missing payload", head + `"ttl":0}`},
		{"missing ttl", head + `"payload":""}`},
		{"leading zero", head + `"ttl":00,"payload":""}`},
		{"trailing newline", `{"request":"key-list",` + keyName + "}\n"},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: a key request does not carry what another kind carries.
		{"list with id", `{"request":"key-list",` + keyName + `,"id":"` + sampleID + `"}`},
	} {
		if _, err := ParseRequest([]byte(tc.in)); err == nil {
			t.Errorf("%s: accepted %q", tc.name, tc.in)
		}
	}
	// Proves SPEC §10: a request over 4 KiB is refused.
	if _, err := ParseRequest(append(KeyListRequest(n), bytes.Repeat([]byte(" "), MaxRequest)...)); err == nil {
		t.Error("accepted an oversize key request")
	}
	// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: register stays open or link only.
	for _, m := range []string{ModeKey, ModeLinkKey} {
		if _, err := ParseRequest(RegisterRequest(n, 8080, m)); err == nil {
			t.Errorf("register accepted mode %q", m)
		}
	}
}

func TestKeyMadeSpelling(t *testing.T) {
	b, err := sampleKeyMade().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6 ("Proposed for phase K"), digest rules K-18: the key travels once, 43 base64url characters, in the key-new answer's one spelling.
	want := `{"id":"` + sampleID + `","key":"` + sampleKey + `","expires":1800000000}`
	if string(b) != want {
		t.Fatalf("answer %s", b)
	}
	if _, err := ParseKeyMade(b); err != nil {
		t.Fatal(err)
	}
	if _, err := (&KeyMade{ID: sampleID, Key: sampleKey}).Marshal(); err != nil {
		t.Errorf("expires 0 (until revoked) refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*KeyMade)
	}{
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-18: a key is exactly 43 characters.
		{"key short", func(m *KeyMade) { m.Key = sampleKey[:42] }},
		{"key long", func(m *KeyMade) { m.Key += "A" }},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-18: a key is of the base64url alphabet.
		{"key alphabet", func(m *KeyMade) { m.Key = sampleKey[:42] + "+" }},
		{"key padding", func(m *KeyMade) { m.Key = sampleKey[:42] + "=" }},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: an identifier is 32 lower-case hexadecimal digits.
		{"id upper", func(m *KeyMade) { m.ID = strings.ToUpper(sampleID) }},
		{"id short", func(m *KeyMade) { m.ID = sampleID[:31] }},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-71: an expiry is not negative.
		{"expires", func(m *KeyMade) { m.Expires = -1 }},
	} {
		m := sampleKeyMade()
		tc.edit(m)
		if _, err := m.Marshal(); err == nil {
			t.Errorf("%s: Marshal accepted it", tc.name)
		}
	}
	// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: an answer in another spelling is refused.
	for _, in := range []string{" " + string(b), string(b) + "\n", `{"key":"` + sampleKey + `","id":"` + sampleID + `","expires":1}`,
		strings.Replace(string(b), "}", `,"x":1}`, 1)} {
		if _, err := ParseKeyMade([]byte(in)); err == nil {
			t.Errorf("ParseKeyMade accepted %q", in)
		}
	}
}

func hex3(i int) string {
	const d = "0123456789abcdef"
	return string([]byte{d[i/256%16], d[i/16%16], d[i%16]})
}

func TestKeyListSpelling(t *testing.T) {
	b, err := sampleKeyList().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseKeyList(b); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6 ("Proposed for phase K"), digest rules K-20: an empty list is written as [] and accepted.
	empty, err := (&KeyList{Keys: []KeyInfo{}}).Marshal()
	if err != nil || string(empty) != `{"keys":[]}` {
		t.Fatalf("empty %s, %v", empty, err)
	}
	many := func(n int) *KeyList {
		l := &KeyList{Keys: []KeyInfo{}}
		for i := 0; i < n; i++ {
			l.Keys = append(l.Keys, KeyInfo{ID: strings.Repeat("0", 28) + hex3(i) + "0", Made: 1})
		}
		return l
	}
	if _, err := many(MaxListKeys).Marshal(); err != nil {
		t.Errorf("64 keys refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*KeyList)
	}{
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-20: at most 64 keys.
		{"65 keys", func(l *KeyList) { *l = *many(MaxListKeys + 1) }},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-20: the list is never null.
		{"null", func(l *KeyList) { l.Keys = nil }},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: ascending by identifier, so no identifier twice.
		{"order", func(l *KeyList) { l.Keys[0], l.Keys[1] = l.Keys[1], l.Keys[0] }},
		{"duplicate", func(l *KeyList) { l.Keys[1].ID = l.Keys[0].ID }},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: an identifier is 32 lower-case hexadecimal digits.
		{"id upper", func(l *KeyList) { l.Keys[0].ID = strings.ToUpper(l.Keys[0].ID) }},
		{"id short", func(l *KeyList) { l.Keys[0].ID = l.Keys[0].ID[:31] }},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: made is at least 1, expires not negative.
		{"made", func(l *KeyList) { l.Keys[0].Made = 0 }},
		{"expires", func(l *KeyList) { l.Keys[0].Expires = -1 }},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-20: a payload is at most 1024 bytes of printable ASCII.
		{"payload long", func(l *KeyList) { l.Keys[0].Payload = strings.Repeat("x", MaxPayload+1) }},
		{"payload control", func(l *KeyList) { l.Keys[0].Payload = "a\nb" }},
	} {
		l := sampleKeyList()
		tc.edit(l)
		if _, err := l.Marshal(); err == nil {
			t.Errorf("%s: Marshal accepted it", tc.name)
		}
	}
	// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: an answer in another spelling is refused.
	if _, err := ParseKeyList(append([]byte(" "), b...)); err == nil {
		t.Error("ParseKeyList accepted a leading space")
	}
	if _, err := ParseKeyList([]byte(`{"keys":null}`)); err == nil {
		t.Error("ParseKeyList accepted null")
	}
}

func TestKeysRevokedSpelling(t *testing.T) {
	b, err := (&KeysRevoked{Revoked: 3, Saved: true}).Marshal()
	if err != nil || string(b) != `{"revoked":3,"saved":true}` {
		t.Fatalf("answer %s, %v", b, err)
	}
	if _, err := ParseKeysRevoked(b); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6 ("Proposed for phase K"), digest rules K-20: a count is from 0 to 64.
	for _, c := range []int{-1, MaxListKeys + 1} {
		if _, err := (&KeysRevoked{Revoked: c}).Marshal(); err == nil {
			t.Errorf("accepted count %d", c)
		}
	}
	if _, err := ParseKeysRevoked([]byte(`{"saved":true,"revoked":1}`)); err == nil {
		t.Error("accepted another order")
	}
	for _, r := range []string{ReasonNoSuchKey, ReasonTooManyKeys} {
		if _, err := (&Refusal{Refused: r}).Marshal(); err != nil {
			t.Errorf("reason %q: %v", r, err)
		}
	}
}

func TestListedNameModeAndSocket(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Name)
		ok   bool
	}{
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-70: a listed name's mode is open, link, key or link,key.
		{"key", func(e *Name) { e.Mode = ModeKey }, true},
		{"link,key", func(e *Name) { e.Mode = ModeLinkKey }, true},
		{"key,link", func(e *Name) { e.Mode = "key,link" }, false},
		{"empty mode", func(e *Name) { e.Mode = "" }, false},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-43: a name is on a port or on a socket, exactly one.
		{"socket", func(e *Name) { e.Port, e.Socket = 0, "door-1" }, true},
		{"both", func(e *Name) { e.Socket = "door" }, false},
		{"neither: a random name not mapped", func(e *Name) { e.Port = 0 }, true},
		// Proves SPEC §6 ("Proposed for phase K"), digest rules K-43: a socket is one label of lower-case letters, digits and hyphens, at most 63 bytes.
		{"socket upper", func(e *Name) { e.Port, e.Socket = 0, "Door" }, false},
		{"socket dot", func(e *Name) { e.Port, e.Socket = 0, "a.sock" }, false},
		{"socket slash", func(e *Name) { e.Port, e.Socket = 0, "../x" }, false},
		{"socket leading hyphen", func(e *Name) { e.Port, e.Socket = 0, "-a" }, false},
		{"socket trailing hyphen", func(e *Name) { e.Port, e.Socket = 0, "a-" }, false},
		{"socket 63", func(e *Name) { e.Port, e.Socket = 0, strings.Repeat("a", 63) }, true},
		{"socket 64", func(e *Name) { e.Port, e.Socket = 0, strings.Repeat("a", 64) }, false},
		{"socket one", func(e *Name) { e.Port, e.Socket = 0, "a" }, true},
		{"port negative", func(e *Name) { e.Port = -1 }, false},
		{"port large", func(e *Name) { e.Port = 65536 }, false},
	} {
		n := sampleNames()
		tc.edit(&n.Names[1])
		b, err := n.Marshal()
		if (err == nil) != tc.ok {
			t.Errorf("%s: err %v; want ok=%v", tc.name, err, tc.ok)
			continue
		}
		if err == nil {
			if _, err := ParseNames(b); err != nil {
				t.Errorf("%s: round trip: %v", tc.name, err)
			}
		}
	}
	n := sampleNames()
	n.Names[1].Port, n.Names[1].Socket = 0, "door"
	b, _ := n.Marshal()
	if !bytes.Contains(b, []byte(`"mode":"link","socket":"door","served":false`)) {
		t.Errorf("socket spelling %s", b)
	}
}
