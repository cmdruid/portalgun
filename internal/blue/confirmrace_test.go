package blue

import (
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §6 ("Proposed for phase N"): a confirmation that comes while
// a grant that drops its link is being written makes its session under the
// grant still in force, and the new grant, once in force, has ended it in
// the same step: the session is gone at once (not at the next periodic
// pass), and its cookie, sent only then, serves nothing.
func TestConfirmDuringGrantWriteNotServed(t *testing.T) {
	var block atomic.Bool
	reached := make(chan struct{}, 1)
	release := make(chan struct{})
	w := startLife(t, func(o *fixtureOpts) {
		also(func(c *Config) { c.LinksEvery = time.Hour })(o)
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				if name == grantFile && block.Load() {
					block.Store(false)
					reached <- struct{}{}
					<-release
				}
				return orig(name, data)
			}
		}
	})
	m, tok := w.makeLink(t, linkHost, link.DefaultOptions())
	w.showPage(t, linkHost, tok)
	w.creds.mu.Lock()
	w.creds.links[linkHost] = slices.DeleteFunc(w.creds.links[linkHost], func(l grant.Link) bool { return l.ID == m.ID })
	es := append([]grant.Entry(nil), w.creds.entries...)
	w.creds.mu.Unlock()
	block.Store(true)
	go w.sendGrant(es...)
	<-reached
	rc := w.rawTo(t, linkHost)
	answered := make(chan *http.Response, 1)
	go func() {
		rc.write(request("POST", linkHost, link.Path, "t="+tok))
		resp, _ := rc.response("POST")
		answered <- resp
	}()
	testutil.Eventually(t, within, "the session made under the grant in force", func() bool {
		return w.liveSessions(t, linkHost) == 1
	})
	close(release)
	w.waitAccepted()
	if n := w.liveSessions(t, linkHost); n != 0 {
		t.Fatalf("%d sessions live once the grant that drops their link is in force", n)
	}
	resp := <-answered
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the confirmation: %d", resp.StatusCode)
	}
	if s := w.statusWith(t, linkHost, "/", sessionCookie(t, resp)); s != http.StatusUnauthorized {
		t.Fatalf("the session's cookie after the new grant: %d", s)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a confirmation is judged, once
// it holds the links' lock, by the grant in force then: one whose link was
// looked up in a grant since replaced changes nothing and is judged again,
// by the grant in force.
func TestConfirmJudgedByTheGrantInForce(t *testing.T) {
	w := startLife(t, also(func(c *Config) { c.LinksEvery = time.Hour }))
	m, tok := w.makeLink(t, linkHost, link.DefaultOptions())
	w.showPage(t, linkHost, tok)
	p := w.blue.impl
	name, tk := mustName(t, linkHost), tokenOf(t, tok)
	old := p.inForce()
	l, win := p.indexFor(old).listing(name, tk), p.window(old)
	if l == nil {
		t.Fatal("the link is not listed")
	}
	w.dropLink(linkHost, m.ID)
	later := time.Now().Add(time.Hour)
	if _, _, _, err := p.confirmLocked(name, tk, old, l, win, p.timeNow(), "", false, later, 0); !errors.Is(err, errGrantChanged) {
		t.Fatalf("judged by a grant replaced: %v", err)
	}
	if n := w.liveSessions(t, linkHost); n != 0 {
		t.Fatalf("%d sessions made", n)
	}
	if _, u, err := p.confirmLink(name, tk, p.timeNow(), "", false, later, 0); err != nil || u != link.Unknown {
		t.Fatalf("judged again: %v %v; want unknown", u, err)
	}
}
