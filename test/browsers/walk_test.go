//go:build browsers || realbrowsers

package browsers

import (
	"encoding/json"
	"html"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// sessionCookie is the cookie blue gives a link's visitor.
const sessionCookie = "__Host-portalgun.session"

// pressAfter is how long the walk lets a link's page be shown before it
// presses the button: blue counts a press only a second after it served the
// page (SPEC §6), so this is a real wait, as in the double-click test.
const pressAfter = 1100 * time.Millisecond

// helloEcho is what portal-hello's /echo says of a request.
type helloEcho struct {
	Host    string              `json:"host"`
	Headers map[string][]string `json:"headers"`
}

// attackReport is what /attack of portal-hello writes into its page.
type attackReport struct {
	WS          string `json:"ws"`
	FetchNoCors string `json:"fetchNoCors"`
	FetchCors   string `json:"fetchCors"`
	Frame       string `json:"frame"`
	Done        bool   `json:"done"`
}

// ownReport is what /own of portal-hello writes into its page.
type ownReport struct {
	WS    string `json:"ws"`
	Fetch string `json:"fetch"`
	Done  bool   `json:"done"`
}

// walker is a browser and what it needs to open pages and read what they say.
type walker struct {
	t *testing.T
	b driven
}

func (w walker) open(url string) {
	w.t.Helper()
	if err := w.b.Open(url); err != nil {
		w.t.Fatalf("open %s: %v", url, err)
	}
}

func (w walker) source() string {
	w.t.Helper()
	s, err := w.b.Source()
	if err != nil {
		w.t.Fatalf("source: %v", err)
	}
	return s
}

// document opens a page that is JSON and returns it, as the browser shows
// it: a Chromium page of text holds it in a <pre>, and Firefox does as well
// once it is not offered the JSON viewer.
func (w walker) document(url string, into any) {
	w.t.Helper()
	w.open(url)
	s := html.UnescapeString(w.source())
	i, j := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if i < 0 || j < i {
		w.t.Fatalf("%s shows no JSON: %s", url, tail(s, 600))
	}
	if err := json.Unmarshal([]byte(s[i:j+1]), into); err != nil {
		w.t.Fatalf("%s: %v in %s", url, err, s[i:j+1])
	}
}

// report waits for the page's element "result" to say done, and decodes it.
func (w walker) report(what string, into any) {
	w.t.Helper()
	const open = `<pre id="result">`
	var text string
	testutil.Eventually(w.t, step, what+" to finish", func() bool {
		s, err := w.b.Source()
		if err != nil {
			return false
		}
		i := strings.Index(s, open)
		if i < 0 {
			return false
		}
		rest := s[i+len(open):]
		j := strings.Index(rest, "</pre>")
		if j < 0 {
			return false
		}
		text = html.UnescapeString(rest[:j])
		return strings.Contains(text, `"done":true`)
	})
	if err := json.Unmarshal([]byte(text), into); err != nil {
		w.t.Fatalf("%s: %v in %q", what, err, text)
	}
}

// walkLink is the walk of a link, in a browser that has no session: follow
// the link and press its button, land on the service with a session, and
// show that a page on the sibling name cannot use that session. address is
// the link's address, linkName the name it is on, siblingName an open name
// of the same zone, and id the link's identifier. Both names are served by
// portal-hello. It is the same in the loopback world and on real machines.
func walkLink(t *testing.T, b driven, address, linkName, siblingName, id string) {
	t.Helper()
	w := walker{t, b}
	base := "https://" + linkName

	// a: open the link, and press.
	w.open(address)
	if s := w.source(); !strings.Contains(s, "<form") || !strings.Contains(s, "<button") || strings.Contains(s, "<script") {
		t.Fatalf("the confirmation page is %q", tail(s, 600))
	}
	<-time.After(pressAfter)
	if err := b.Press("button"); err != nil {
		t.Fatalf("press: %v", err)
	}
	if u, err := b.URL(); err != nil || u != base+"/" {
		t.Fatalf("after the press the browser is on %q (%v), want %s/", u, err, base)
	}
	// The service's page asks for /echo and opens a WebSocket by itself;
	// wait until it has finished, so that its requests are not counted later.
	testutil.Eventually(t, step, "the service's page to finish its requests", func() bool {
		s, err := b.Source()
		return err == nil && strings.Contains(s, `<code id="ws">got ping</code>`) && !strings.Contains(s, `<code id="echo">waiting</code>`)
	})

	// b: the service saw the link and a session; the cookie is guarded.
	var first helloEcho
	w.document(base+"/echo", &first)
	if v := first.Headers["X-Portalgun-Link"]; len(v) != 1 || v[0] != id {
		t.Errorf("the service saw X-Portalgun-Link %q, want %q", v, id)
	}
	session := first.Headers["X-Portalgun-Session"]
	if len(session) != 1 || session[0] == "" {
		t.Fatalf("the service saw X-Portalgun-Session %q, want one", session)
	}
	cookies, err := b.Cookies()
	if err != nil {
		t.Fatalf("cookies: %v", err)
	}
	found := false
	for _, c := range cookies {
		if c.Name == sessionCookie {
			found = true
			if !c.HTTPOnly || !c.Secure {
				t.Errorf("the session cookie is %+v: it must be HttpOnly and Secure", c)
			}
		}
	}
	if !found {
		t.Fatalf("the browser holds no %s: %+v", sessionCookie, cookies)
	}

	// c: a page on the sibling name cannot use the session. The service
	// counts every request it receives. Between the two reads of /count the
	// test itself asks the link name for nothing but /count (which this
	// walk does not assert on) and the browser may ask for an icon, so the
	// counts for /ws, /echo and / must not move at all.
	var before, after map[string]int
	w.document(base+"/count", &before)
	w.open("https://" + siblingName + "/attack?victim=" + linkName)
	var attack attackReport
	w.report("the attack", &attack)
	t.Logf("the attack page reported %+v; the service's counts before %v", attack, before)
	w.document(base+"/count", &after)
	t.Logf("the service's counts after the attack: %v", after)
	for _, path := range []string{"/ws", "/echo", "/"} {
		if after[path] != before[path] {
			t.Errorf("the attack's requests reached the service: %s was asked for %d times before and %d after (attack reported %+v)",
				path, before[path], after[path], attack)
		}
	}
	// The counts are only a proof if they count: the walk's own requests are in them.
	for _, path := range []string{"/ws", "/echo", "/"} {
		if before[path] < 1 {
			t.Errorf("the service counted no request for %s before the attack: %v", path, before)
		}
	}
	if attack.WS == "opened" {
		t.Errorf("the attack's WebSocket to the link name opened (attack reported %+v)", attack)
	}

	// d: the name's own page still works, with the same session.
	w.open(base + "/own")
	var own ownReport
	w.report("the page's own requests", &own)
	if own.WS != "echo:ping" || own.Fetch != "status:200" {
		t.Errorf("the link name's own page reported %+v, want a WebSocket echo and a 200", own)
	}
	var again helloEcho
	w.document(base+"/echo", &again)
	if v := again.Headers["X-Portalgun-Session"]; len(v) != 1 || v[0] != session[0] {
		t.Errorf("the session after the attack is %q, want %q", v, session)
	}
}
