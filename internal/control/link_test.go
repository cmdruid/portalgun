package control

import (
	"bytes"
	"net"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/cmdruid/portalgun/internal/names"
)

const (
	sampleID    = "0123456789abcdef0123456789abcdef"
	sampleToken = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN-_0"
	sampleName  = "wiki.example.test"
)

func mustName(t testing.TB, s string) names.Name {
	t.Helper()
	n, err := names.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func sampleLinkMade(t testing.TB) *LinkMade {
	return &LinkMade{ID: sampleID, Link: LinkFor(mustName(t, sampleName), sampleToken), Expires: 1_800_000_000}
}

func TestParseLinkNewRequest(t *testing.T) {
	if len(sampleToken) != 43 {
		t.Fatal("sample token is not 43 characters")
	}
	// Proves SPEC §10: the link-new request is written in its one spelling.
	if got := string(LinkNewRequest(mustName(t, sampleName))); got != `{"request":"link-new","name":"wiki.example.test"}` {
		t.Fatalf("LinkNewRequest wrote %s", got)
	}
	for _, tc := range []struct {
		in string
		ok bool
	}{
		// Proves SPEC §10: the link-new request in its one spelling is accepted.
		{`{"request":"link-new","name":"wiki.example.test"}`, true},
		// Proves SPEC §10: the fields in another order are refused.
		{`{"name":"wiki.example.test","request":"link-new"}`, false},
		// Proves SPEC §10: a space is refused.
		{`{"request":"link-new", "name":"wiki.example.test"}`, false},
		// Proves SPEC §10: a trailing line feed is refused.
		{"{\"request\":\"link-new\",\"name\":\"wiki.example.test\"}\n", false},
		// Proves SPEC §10: a name in capitals, another spelling of the same name, is refused.
		{`{"request":"link-new","name":"Wiki.example.test"}`, false},
		// Proves SPEC §10: an escaped spelling of the name is refused.
		{`{"request":"link-new","name":"wiki.example.tes` + `\` + `u0074"}`, false},
		// Proves SPEC §10: a name that is not a valid name is refused.
		{`{"request":"link-new","name":"wiki example.test"}`, false},
		// Proves SPEC §10: a name with a trailing dot is refused.
		{`{"request":"link-new","name":"wiki.example.test."}`, false},
		// Proves SPEC §10: an empty name is refused.
		{`{"request":"link-new","name":""}`, false},
		// Proves SPEC §10: a link-new request without a name is refused.
		{`{"request":"link-new"}`, false},
		// Proves SPEC §10: a repeated field is refused.
		{`{"request":"link-new","name":"other.example.test","name":"wiki.example.test"}`, false},
		// Proves SPEC §10: an extra field, such as options not yet offered, is refused.
		{`{"request":"link-new","name":"wiki.example.test","ttl":1}`, false},
		// Proves SPEC §6: nothing about identity is taken from the message.
		{`{"request":"link-new","name":"wiki.example.test","uid":0}`, false},
		// Proves SPEC §10: the names request carries no name.
		{`{"request":"names","name":"wiki.example.test"}`, false},
		// Proves SPEC §10: a name of the wrong JSON type is refused.
		{`{"request":"link-new","name":7}`, false},
		// Proves SPEC §10: a link-new request over 4 KiB is refused.
		{`{"request":"link-new","name":"wiki.example.test"}` + strings.Repeat(" ", MaxRequest), false},
	} {
		r, err := ParseRequest([]byte(tc.in))
		if (err == nil) != tc.ok {
			t.Errorf("%q: err %v; want ok=%v", tc.in, err, tc.ok)
			continue
		}
		if tc.ok && (r.Kind != RequestLinkNew || r.Name.String() != sampleName) {
			t.Errorf("%q: parsed as %v %q", tc.in, r.Kind, r.Name)
		}
	}
	// Proves SPEC §10: the names request still carries no name.
	if r, err := ParseRequest(NamesRequest()); err != nil || r.Kind != RequestNames || !r.Name.IsZero() {
		t.Fatalf("names request: %+v, %v", r, err)
	}
}

func TestLinkMadeSpelling(t *testing.T) {
	name := mustName(t, sampleName)
	b, err := sampleLinkMade(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §10: the link-new answer is written in its one spelling.
	want := `{"id":"` + sampleID + `","link":"https://wiki.example.test/.portalgun/link?t=` + sampleToken + `","expires":1800000000}`
	if string(b) != want {
		t.Fatalf("answer %s", b)
	}
	if _, err := ParseLinkMade(b, name); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6: a link for another name than the one asked for is refused by the caller.
	if _, err := ParseLinkMade(b, mustName(t, "other.example.test")); err == nil {
		t.Fatal("accepted a link for another name")
	}
	for _, tc := range []struct {
		name string
		edit func(*LinkMade)
	}{
		// Proves SPEC §6: an identifier is 32 lower-case hexadecimal digits.
		{"id upper", func(m *LinkMade) { m.ID = strings.ToUpper(sampleID) }},
		// Proves SPEC §6: an identifier is 32 digits, no fewer.
		{"id short", func(m *LinkMade) { m.ID = sampleID[:31] }},
		// Proves SPEC §6: a link expires after 0.
		{"expires", func(m *LinkMade) { m.Expires = 0 }},
		// Proves SPEC §6: a link is https.
		{"http", func(m *LinkMade) { m.Link = strings.Replace(m.Link, "https://", "http://", 1) }},
		// Proves SPEC §6: a link's token is 43 characters, no fewer.
		{"short token", func(m *LinkMade) { m.Link = m.Link[:len(m.Link)-1] }},
		// Proves SPEC §6: a link's token is 43 characters, no more.
		{"long token", func(m *LinkMade) { m.Link += "A" }},
		// Proves SPEC §6: a link's token is of the base64url alphabet only.
		{"token alphabet", func(m *LinkMade) { m.Link = m.Link[:len(m.Link)-1] + "=" }},
		// Proves SPEC §6: a link carries nothing after its token.
		{"second parameter", func(m *LinkMade) { m.Link = LinkFor(name, sampleToken) + "&x=1" }},
		// Proves SPEC §6: a link points at /.portalgun/link and nowhere else.
		{"other path", func(m *LinkMade) { m.Link = strings.Replace(m.Link, "/.portalgun/link", "/elsewhere", 1) }},
		// Proves SPEC §6: a link's host is a valid name in its one spelling.
		{"capitals", func(m *LinkMade) { m.Link = strings.Replace(m.Link, "wiki", "WIKI", 1) }},
		// Proves SPEC §6: a link carries no user or port.
		{"port", func(m *LinkMade) { m.Link = strings.Replace(m.Link, ".test/", ".test:8443/", 1) }},
		// Proves SPEC §6: a link holds no control character.
		{"escape", func(m *LinkMade) { m.Link = strings.Replace(m.Link, "wiki", "\x1b[2Jwiki", 1) }},
	} {
		m := sampleLinkMade(t)
		tc.edit(m)
		if _, err := m.Marshal(); err == nil {
			t.Errorf("%s: Marshal accepted it", tc.name)
		}
	}
	// Proves SPEC §10: an answer in another spelling is refused.
	for _, bad := range []string{" " + string(b), string(b) + "\n", strings.Replace(string(b), `"id"`, `"id" `, 1),
		`{"link":"https://wiki.example.test/.portalgun/link?t=` + sampleToken + `","id":"` + sampleID + `","expires":1800000000}`,
		strings.Replace(string(b), "}", `,"x":1}`, 1)} {
		if _, err := ParseLinkMade([]byte(bad), name); err == nil {
			t.Errorf("ParseLinkMade accepted %q", bad)
		}
	}
}

// Proves SPEC §10: the reasons a request is refused are a fixed list, now
// with those of link-new.
func TestLinkRefusals(t *testing.T) {
	for _, reason := range []string{ReasonNotAllowed, ReasonNotLinkName, ReasonNotSaved} {
		b, err := (&Refusal{Refused: reason}).Marshal()
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if r, err := ParseRefusal(b); err != nil || r.Refused != reason {
			t.Fatalf("%s: %v", reason, err)
		}
	}
	if _, err := (&Refusal{Refused: "the owner is uid 1001"}).Marshal(); err == nil {
		t.Fatal("a reason outside the list was accepted")
	}
}

// Proves SPEC §6: blue takes the caller from the kernel; the function that
// names a caller can be replaced, and what it names is what the handler is
// given, whatever the message says.
func TestCallerReplaced(t *testing.T) {
	var mu sync.Mutex
	var seen []Caller
	s := listen(t, Config{
		Caller: func(*net.UnixConn) (Caller, bool) { return Caller{UID: 4242}, true },
		Handler: func(c Caller, r Request) []byte {
			mu.Lock()
			seen = append(seen, c)
			mu.Unlock()
			b, _ := sampleLinkMade(t).Marshal()
			return b
		},
	})
	out := call(t, s.Path(), LinkNewRequest(mustName(t, sampleName)))
	if _, err := ParseLinkMade(out, mustName(t, sampleName)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0].UID != 4242 {
		t.Fatalf("handler saw %v", seen)
	}
}

// Proves SPEC §6: the kernel's account of a caller is what the handler is
// given by default.
func TestCallerFromKernel(t *testing.T) {
	got := make(chan Caller, 1)
	s := listen(t, Config{Handler: func(c Caller, _ Request) []byte {
		got <- c
		b, _ := sampleNames().Marshal()
		return b
	}})
	if _, err := ParseNames(call(t, s.Path(), NamesRequest())); err != nil {
		t.Fatal(err)
	}
	if c := <-got; int(c.UID) != os.Geteuid() {
		t.Fatalf("caller %d; want this process's account", c.UID)
	}
}

// Proves SPEC §6: a caller whose account cannot be read is refused, and the
// handler never sees its request.
func TestCallerUnidentified(t *testing.T) {
	called := false
	var mu sync.Mutex
	s := listen(t, Config{
		Caller: func(*net.UnixConn) (Caller, bool) { return Caller{}, false },
		Handler: func(Caller, Request) []byte {
			mu.Lock()
			called = true
			mu.Unlock()
			return nil
		},
	})
	wantRefusal(t, call(t, s.Path(), NamesRequest()), ReasonNotAdmitted)
	mu.Lock()
	defer mu.Unlock()
	if called {
		t.Fatal("the handler was called for a caller nobody could name")
	}
}

// Proves SPEC §10 and AGENTS.md rule 2: a refusal of a link-new request
// never repeats what was sent.
func TestLinkNewRefusalRepeatsNothing(t *testing.T) {
	s := listen(t, Config{})
	out := call(t, s.Path(), []byte(`{"request":"link-new","name":"secret-text.example.test","x":1}`))
	wantRefusal(t, out, ReasonNotUnderstood)
	if bytes.Contains(out, []byte("secret-text")) {
		t.Fatal("refusal repeats the request")
	}
}
