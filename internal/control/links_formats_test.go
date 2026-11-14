package control

import (
	"fmt"
	"strings"
	"testing"
)

const (
	sampleID2 = "fedcba9876543210fedcba9876543210"
	newHead   = `{"request":"link-new","name":"wiki.example.test",`
	newTail   = `"ttl":86400,"uses":1,"session":43200,"idle":7200,"payload":"hello"}`
)

func TestLinkNewRequestSpelling(t *testing.T) {
	n := mustName(t, sampleName)
	good := newHead + newTail
	// Proves SPEC §10: the link-new request, with all its options, is written in its one spelling.
	if got := string(LinkNewRequest(n, 86400, 1, 43200, 7200, "hello")); got != good {
		t.Fatalf("LinkNewRequest wrote %s", got)
	}
	// Proves SPEC §10: the link-new request in its one spelling is accepted, with its options.
	r, err := ParseRequest([]byte(good))
	if err != nil || r.Kind != RequestLinkNew || r.Name != n || r.TTL != 86400 || r.Uses != 1 ||
		r.Session != 43200 || r.Idle != 7200 || r.Payload != "hello" || r.ID != "" {
		t.Fatalf("parsed %+v, %v", r, err)
	}
	// Proves SPEC §6: a payload may be empty, and the largest options are accepted.
	max := string(LinkNewRequest(n, MaxOption, MaxOption, MaxOption, MaxOption, ""))
	if r, err := ParseRequest([]byte(max)); err != nil || r.TTL != MaxOption || r.Payload != "" {
		t.Fatalf("largest options: %+v, %v", r, err)
	}
	num := func(field, v string) string {
		return strings.Replace(good, `"`+field+`":`+map[string]string{"ttl": "86400", "uses": "1", "session": "43200", "idle": "7200"}[field], `"`+field+`":`+v, 1)
	}
	bad := []struct{ what, in string }{
		// Proves SPEC §10: the fields in another order are refused.
		{"order", `{"name":"wiki.example.test","request":"link-new",` + newTail},
		// Proves SPEC §10: another order of the options is refused.
		{"option order", newHead + `"uses":1,"ttl":86400,"session":43200,"idle":7200,"payload":"hello"}`},
		// Proves SPEC §10: a space is refused.
		{"space", strings.Replace(good, `,"ttl"`, `, "ttl"`, 1)},
		// Proves SPEC §10: a trailing line feed is refused.
		{"line feed", good + "\n"},
		// Proves SPEC §10: trailing bytes are refused.
		{"trailing", good + "x"},
		// Proves SPEC §10: an extra field is refused.
		{"extra", strings.TrimSuffix(good, "}") + `,"uid":0}`},
		// Proves SPEC §6: nothing about identity is taken from the message.
		{"uid", strings.Replace(good, `"payload"`, `"uid":0,"payload"`, 1)},
		// Proves SPEC §10: a repeated field is refused.
		{"duplicate", strings.Replace(good, `"uses":1,`, `"uses":1,"uses":1,`, 1)},
		// Proves SPEC §10: an option left out is refused.
		{"missing", strings.Replace(good, `"idle":7200,`, ``, 1)},
		// Proves SPEC §10: a number with a sign is refused.
		{"plus", num("ttl", "+5")},
		// Proves SPEC §10: a negative number is refused.
		{"minus", num("uses", "-1")},
		// Proves SPEC §10: a number with a leading zero is refused.
		{"leading zero", num("session", "01")},
		// Proves SPEC §10: a number with an exponent is refused.
		{"exponent", num("idle", "1e3")},
		// Proves SPEC §10: a number with a fraction is refused.
		{"fraction", num("ttl", "1.0")},
		// Proves SPEC §10: a number of 0 is refused.
		{"zero", num("uses", "0")},
		// Proves SPEC §10: a number above 2147483647 is refused.
		{"too big", num("ttl", "2147483648")},
		// Proves SPEC §10: a number written as a string is refused.
		{"string number", num("ttl", `"5"`)},
		// Proves SPEC §6: a payload over 1024 bytes is refused.
		{"payload 1025", newHead + strings.Replace(newTail, "hello", strings.Repeat("a", 1025), 1)},
		// Proves SPEC §6: a payload with a control byte is refused.
		{"payload control", newHead + strings.Replace(newTail, "hello", "a\x01b", 1)},
		// Proves SPEC §6: a payload with a leading space is refused, as link refuses it.
		{"payload leading space", newHead + strings.Replace(newTail, "hello", " hello", 1)},
		// Proves SPEC §6: a payload with a trailing space is refused, as link refuses it.
		{"payload trailing space", newHead + strings.Replace(newTail, "hello", "hello ", 1)},
		// Proves SPEC §6: a payload with a control byte written as an escape is refused.
		{"payload escaped control", newHead + strings.Replace(newTail, "hello", `a\`+`u0001b`, 1)},
		// Proves SPEC §6: a payload with a byte beyond ASCII is refused.
		{"payload non-ascii", newHead + strings.Replace(newTail, "hello", "caf\xc3\xa9", 1)},
		// Proves SPEC §6: a payload with a delete byte is refused.
		{"payload delete", newHead + strings.Replace(newTail, "hello", "a\x7f", 1)},
		// Proves SPEC §10: a printable character written with a \u escape is refused.
		{"payload u escape", newHead + strings.Replace(newTail, "hello", `\`+`u0061`, 1)},
		// Proves SPEC §10: a payload of the wrong JSON type is refused.
		{"payload null", newHead + strings.Replace(newTail, `"hello"`, `null`, 1)},
		// Proves SPEC §10: a name in capitals, another spelling of the same name, is refused.
		{"capitals", strings.Replace(good, "wiki", "Wiki", 1)},
		// Proves SPEC §10: a name with a trailing dot is refused.
		{"trailing dot", strings.Replace(good, ".test", ".test.", 1)},
		// Proves SPEC §10: an escaped spelling of the name is refused.
		{"escaped name", strings.Replace(good, "wiki", `wik`+`\`+`u0069`, 1)},
		// Proves SPEC §10: an empty name is refused.
		{"empty name", strings.Replace(good, "wiki.example.test", "", 1)},
		// Proves SPEC §10: a link-new request over 4 KiB is refused.
		{"over 4 KiB", good + strings.Repeat(" ", MaxRequest)},
	}
	for _, tc := range bad {
		if _, err := ParseRequest([]byte(tc.in)); err != ErrRequest {
			t.Errorf("%s: %q: err %v; want ErrRequest", tc.what, tc.in, err)
		}
	}
}

// Proves SPEC §10: a payload of 1024 bytes fits a request of 4096 bytes
// even when every byte must be escaped, or is one Go's default encoder
// would write as six bytes, and it parses back to the same payload.
func TestLinkNewPayloadFits(t *testing.T) {
	n := mustName(t, sampleName)
	for _, c := range []string{`"`, `\`, `<`, `>`, `&`, "~", " "} {
		p := strings.Repeat(c, MaxPayload)
		if c == " " {
			// A payload neither begins nor ends with a space.
			p = "a" + strings.Repeat(c, MaxPayload-2) + "a"
		}
		b := LinkNewRequest(n, MaxOption, MaxOption, MaxOption, MaxOption, p)
		if len(b) > MaxRequest {
			t.Errorf("payload of %q: request of %d bytes", c, len(b))
			continue
		}
		r, err := ParseRequest(b)
		if err != nil || r.Payload != p {
			t.Errorf("payload of %q did not parse back: %v", c, err)
		}
	}
}

func TestLinkNameRequests(t *testing.T) {
	n := mustName(t, sampleName)
	for _, tc := range []struct {
		kind  RequestKind
		spell string
		make  []byte
		id    string
	}{
		// Proves SPEC §10: the link-list request is written in its one spelling and parses.
		{RequestLinkList, `{"request":"link-list","name":"wiki.example.test"}`, LinkListRequest(n), ""},
		// Proves SPEC §10: the link-revoke request is written in its one spelling and parses.
		{RequestLinkRevoke, `{"request":"link-revoke","name":"wiki.example.test","id":"` + sampleID + `"}`, LinkRevokeRequest(n, sampleID), sampleID},
		// Proves SPEC §10: the link-revoke-all request is written in its one spelling and parses.
		{RequestLinkRevokeAll, `{"request":"link-revoke-all","name":"wiki.example.test"}`, LinkRevokeAllRequest(n), ""},
	} {
		if string(tc.make) != tc.spell {
			t.Errorf("constructor wrote %s; want %s", tc.make, tc.spell)
		}
		r, err := ParseRequest([]byte(tc.spell))
		if err != nil || r.Kind != tc.kind || r.Name != n || r.ID != tc.id || r.TTL != 0 || r.Payload != "" {
			t.Errorf("%s: %+v, %v", tc.spell, r, err)
		}
		bad := []string{
			// Proves SPEC §10: a space is refused.
			strings.Replace(tc.spell, `,"name"`, `, "name"`, 1),
			// Proves SPEC §10: a trailing line feed is refused.
			tc.spell + "\n",
			// Proves SPEC §10: trailing bytes are refused.
			tc.spell + " ",
			// Proves SPEC §10: an extra field is refused.
			strings.TrimSuffix(tc.spell, "}") + `,"x":1}`,
			// Proves SPEC §10: a repeated field is refused.
			strings.TrimSuffix(tc.spell, "}") + `,"name":"wiki.example.test"}`,
			// Proves SPEC §10: a name in capitals is refused.
			strings.Replace(tc.spell, "wiki", "WIKI", 1),
			// Proves SPEC §10: a name with a trailing dot is refused.
			strings.Replace(tc.spell, ".test\"", ".test.\"", 1),
			// Proves SPEC §10: a request word written with an escape is refused.
			strings.Replace(tc.spell, `"request":"link-`, `"request":"link`+`\`+`u002d`, 1),
		}
		for _, in := range bad {
			if _, err := ParseRequest([]byte(in)); err != ErrRequest {
				t.Errorf("%q: err %v; want ErrRequest", in, err)
			}
		}
	}
	// Proves SPEC §10: the fields in another order are refused.
	for _, in := range []string{
		`{"name":"wiki.example.test","request":"link-list"}`,
		`{"name":"wiki.example.test","request":"link-revoke-all"}`,
		`{"request":"link-revoke","id":"` + sampleID + `","name":"wiki.example.test"}`,
		`{"name":"wiki.example.test","request":"link-revoke","id":"` + sampleID + `"}`,
	} {
		if _, err := ParseRequest([]byte(in)); err != ErrRequest {
			t.Errorf("%q: err %v; want ErrRequest", in, err)
		}
	}
	rv := `{"request":"link-revoke","name":"wiki.example.test","id":"%s"}`
	for _, tc := range []struct{ what, id string }{
		// Proves SPEC §6: an identifier in upper case is refused.
		{"upper", strings.ToUpper(sampleID)},
		// Proves SPEC §6: an identifier of 31 digits is refused.
		{"31", sampleID[:31]},
		// Proves SPEC §6: an identifier of 33 digits is refused.
		{"33", sampleID + "0"},
		// Proves SPEC §6: an identifier of another alphabet is refused.
		{"non-hex", strings.Replace(sampleID, "0", "g", 1)},
		// Proves SPEC §6: an empty identifier is refused.
		{"empty", ""},
	} {
		if _, err := ParseRequest([]byte(fmt.Sprintf(rv, tc.id))); err != ErrRequest {
			t.Errorf("id %s: err %v; want ErrRequest", tc.what, err)
		}
	}
	// Proves SPEC §10: link-revoke needs an identifier, and link-list takes none.
	for _, in := range []string{
		`{"request":"link-revoke","name":"wiki.example.test"}`,
		`{"request":"link-list","name":"wiki.example.test","id":"` + sampleID + `"}`,
		`{"request":"link-revoke-all","name":"wiki.example.test","id":"` + sampleID + `"}`,
	} {
		if _, err := ParseRequest([]byte(in)); err != ErrRequest {
			t.Errorf("%q: err %v; want ErrRequest", in, err)
		}
	}
}

func sampleLinkList() *LinkList {
	return &LinkList{
		Links: []LinkInfo{
			{ID: sampleID, Made: 1_800_000_000, Expires: 1_800_086_400, UsesLeft: 1, Session: 43200, Idle: 7200},
			{ID: sampleID2, Made: 1_800_000_001, Expires: 1_800_086_401, UsesLeft: 10, Session: 1, Idle: 1},
		},
		Sessions: []SessionInfo{
			{ID: sampleID, Link: sampleID2, Made: 1_800_000_100, Expires: 1_800_043_300, Last: 1_800_000_200},
		},
	}
}

func TestLinkListSpelling(t *testing.T) {
	b, err := sampleLinkList().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §10: the link-list answer is written in its one spelling.
	want := `{"links":[{"id":"` + sampleID + `","made":1800000000,"expires":1800086400,"uses_left":1,"session":43200,"idle":7200},` +
		`{"id":"` + sampleID2 + `","made":1800000001,"expires":1800086401,"uses_left":10,"session":1,"idle":1}],` +
		`"sessions":[{"id":"` + sampleID + `","link":"` + sampleID2 + `","made":1800000100,"expires":1800043300,"last":1800000200}]}`
	if string(b) != want {
		t.Fatalf("answer %s", b)
	}
	// Proves SPEC §10: the answer in its one spelling is accepted and read back.
	l, err := ParseLinkList(b)
	if err != nil || len(l.Links) != 2 || len(l.Sessions) != 1 || l.Links[1].UsesLeft != 10 {
		t.Fatalf("parsed %+v, %v", l, err)
	}
	// Proves SPEC §10: both arrays are written as [] when empty, and so accepted.
	empty := `{"links":[],"sessions":[]}`
	if b, err := (&LinkList{Links: []LinkInfo{}, Sessions: []SessionInfo{}}).Marshal(); err != nil || string(b) != empty {
		t.Fatalf("empty list: %s, %v", b, err)
	}
	if _, err := ParseLinkList([]byte(empty)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*LinkList)
	}{
		// Proves SPEC §10: a null array of links is refused.
		{"nil links", func(l *LinkList) { l.Links = nil }},
		// Proves SPEC §10: a null array of sessions is refused.
		{"nil sessions", func(l *LinkList) { l.Sessions = nil }},
		// Proves SPEC §6: links out of order of id are refused.
		{"links unordered", func(l *LinkList) { l.Links[0], l.Links[1] = l.Links[1], l.Links[0] }},
		// Proves SPEC §6: a link id twice is refused.
		{"links duplicate", func(l *LinkList) { l.Links[1].ID = l.Links[0].ID }},
		// Proves SPEC §6: sessions out of order of id are refused.
		{"sessions unordered", func(l *LinkList) {
			l.Sessions = append(l.Sessions, SessionInfo{ID: "00000000000000000000000000000001", Link: sampleID, Made: 1, Expires: 1, Last: 1})
		}},
		// Proves SPEC §6: a session id twice is refused.
		{"sessions duplicate", func(l *LinkList) { l.Sessions = append(l.Sessions, l.Sessions[0]) }},
		// Proves SPEC §6: an identifier in upper case is refused.
		{"id upper", func(l *LinkList) { l.Links[0].ID = strings.ToUpper(sampleID) }},
		// Proves SPEC §6: an identifier of 31 digits is refused.
		{"id 31", func(l *LinkList) { l.Links[0].ID = sampleID[:31] }},
		// Proves SPEC §6: an identifier of 33 digits is refused.
		{"id 33", func(l *LinkList) { l.Links[0].ID = sampleID + "0" }},
		// Proves SPEC §6: a session's link identifier is 32 lower-case hexadecimal digits.
		{"session link", func(l *LinkList) { l.Sessions[0].Link = strings.ToUpper(sampleID2) }},
		// Proves SPEC §6: a link's time of making is at least 1.
		{"made 0", func(l *LinkList) { l.Links[0].Made = 0 }},
		// Proves SPEC §6: a link's expiry is at least 1.
		{"expires 0", func(l *LinkList) { l.Links[0].Expires = 0 }},
		// Proves SPEC §6: uses left is at least 1.
		{"uses 0", func(l *LinkList) { l.Links[0].UsesLeft = 0 }},
		// Proves SPEC §6: uses left is at most 10.
		{"uses 11", func(l *LinkList) { l.Links[0].UsesLeft = 11 }},
		// Proves SPEC §6: a session's lifetime is at least 1.
		{"session 0", func(l *LinkList) { l.Links[0].Session = 0 }},
		// Proves SPEC §6: an idle timeout is at least 1.
		{"idle 0", func(l *LinkList) { l.Links[0].Idle = 0 }},
		// Proves SPEC §6: a session's times are at least 1.
		{"session made 0", func(l *LinkList) { l.Sessions[0].Made = 0 }},
		{"session expires 0", func(l *LinkList) { l.Sessions[0].Expires = 0 }},
		{"session last 0", func(l *LinkList) { l.Sessions[0].Last = 0 }},
		// Proves SPEC §6: a name has at most 256 live links.
		{"257 links", func(l *LinkList) { l.Links = bigLinks(257) }},
		// Proves SPEC §6: a name has at most 1024 live sessions.
		{"1025 sessions", func(l *LinkList) { l.Sessions = bigSessions(1025) }},
	} {
		l := sampleLinkList()
		tc.edit(l)
		if _, err := l.Marshal(); err != ErrAnswer {
			t.Errorf("%s: Marshal err %v", tc.name, err)
		}
	}
	// Proves SPEC §10: an answer in another spelling, or a null array, is refused.
	s := string(b)
	for _, bad := range []string{
		" " + s, s + "\n", s + " ",
		strings.Replace(s, `"links":`, `"links": `, 1),
		`{"sessions":[],"links":[]}`,
		`{"links":null,"sessions":[]}`,
		`{"links":[],"sessions":null}`,
		`{"links":[],"sessions":[],"x":1}`,
		`{"links":[],"links":[],"sessions":[]}`,
		strings.Replace(s, `"made":1800000000`, `"made":1.8e9`, 1),
		strings.Replace(s, `"made":1800000000`, `"made":01800000000`, 1),
		strings.Replace(s, sampleID, strings.ToUpper(sampleID), 1),
		`{"refused":"no answer"}`,
	} {
		if _, err := ParseLinkList([]byte(bad)); err != ErrAnswer {
			t.Errorf("ParseLinkList accepted %q: %v", bad, err)
		}
	}
}

func idN(i int) string { return fmt.Sprintf("%032x", i) }

func bigLinks(n int) []LinkInfo {
	out := make([]LinkInfo, n)
	for i := range out {
		out[i] = LinkInfo{ID: idN(i + 1), Made: 2_147_483_647, Expires: 2_147_483_647, UsesLeft: 10, Session: 2_147_483_647, Idle: 2_147_483_647}
	}
	return out
}

func bigSessions(n int) []SessionInfo {
	out := make([]SessionInfo, n)
	for i := range out {
		out[i] = SessionInfo{ID: idN(i + 1), Link: idN(i + 1), Made: 2_147_483_647, Expires: 2_147_483_647, Last: 2_147_483_647}
	}
	return out
}

// Proves SPEC §10 (the 256 kB limit) and §6 (256 links, 1024 sessions): the
// largest valid list fits an answer, and is read back.
func TestLinkListLargestFits(t *testing.T) {
	l := &LinkList{Links: bigLinks(MaxListLinks), Sessions: bigSessions(MaxListSessions)}
	b, err := l.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > MaxAnswer {
		t.Fatalf("largest list is %d bytes", len(b))
	}
	if _, err := ParseLinkList(b); err != nil {
		t.Fatal(err)
	}
}

func TestLinkRevokedSpelling(t *testing.T) {
	for _, tc := range []struct {
		r    LinkRevoked
		want string
	}{
		// Proves SPEC §10: the revocation answer is written in its one spelling.
		{LinkRevoked{Revoked: true, Sessions: 3, Saved: true}, `{"revoked":true,"sessions":3,"saved":true}`},
		// Proves SPEC §10: the revocation answer says when the change was not saved.
		{LinkRevoked{Revoked: true, Sessions: 0, Saved: false}, `{"revoked":true,"sessions":0,"saved":false}`},
		// Proves SPEC §6: up to 1024 sessions may end.
		{LinkRevoked{Revoked: true, Sessions: 1024, Saved: true}, `{"revoked":true,"sessions":1024,"saved":true}`},
	} {
		b, err := tc.r.Marshal()
		if err != nil || string(b) != tc.want {
			t.Fatalf("wrote %s, %v", b, err)
		}
		if got, err := ParseLinkRevoked(b); err != nil || *got != tc.r {
			t.Fatalf("parsed %+v, %v", got, err)
		}
	}
	// Proves SPEC §10: a revocation answer that says nothing was revoked is not one.
	for _, r := range []LinkRevoked{{Revoked: false, Sessions: 0, Saved: true}, {Revoked: true, Sessions: -1}, {Revoked: true, Sessions: 1025}} {
		if _, err := r.Marshal(); err != ErrAnswer {
			t.Errorf("Marshal accepted %+v", r)
		}
	}
	// Proves SPEC §10: an answer in another spelling is refused.
	for _, bad := range []string{
		` {"revoked":true,"sessions":3,"saved":true}`,
		`{"revoked":true,"sessions":3,"saved":true}` + "\n",
		`{"revoked": true,"sessions":3,"saved":true}`,
		`{"sessions":3,"revoked":true,"saved":true}`,
		`{"revoked":false,"sessions":3,"saved":true}`,
		`{"revoked":true,"sessions":1025,"saved":true}`,
		`{"revoked":true,"sessions":-1,"saved":true}`,
		`{"revoked":true,"sessions":03,"saved":true}`,
		`{"revoked":true,"sessions":3.0,"saved":true}`,
		`{"revoked":true,"sessions":3e0,"saved":true}`,
		`{"revoked":true,"sessions":3}`,
		`{"revoked":true,"sessions":3,"saved":true,"x":1}`,
		`{"revoked":true,"revoked":true,"sessions":3,"saved":true}`,
		`{"refused":"no such link"}`,
	} {
		if _, err := ParseLinkRevoked([]byte(bad)); err != ErrAnswer {
			t.Errorf("ParseLinkRevoked accepted %q: %v", bad, err)
		}
	}
}

// Proves SPEC §10: the reasons a request is refused are a fixed list, now
// with those of the link options and revocations.
func TestNewRefusalReasons(t *testing.T) {
	for _, reason := range []string{ReasonOptionsNotAllowed, ReasonTooManyLinks, ReasonNoSuchLink} {
		b, err := (&Refusal{Refused: reason}).Marshal()
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if r, err := ParseRefusal(b); err != nil || r.Refused != reason {
			t.Fatalf("%s: %v", reason, err)
		}
	}
	for reason, want := range map[string]string{
		ReasonOptionsNotAllowed: "options not allowed",
		ReasonTooManyLinks:      "too many links",
		ReasonNoSuchLink:        "no such link",
	} {
		if reason != want {
			t.Errorf("reason %q; want %q", reason, want)
		}
	}
}
