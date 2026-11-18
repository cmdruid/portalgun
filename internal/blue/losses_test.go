package blue

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// lossWorld is one state directory that blue starts on again and again, a
// link name on a service, and the clock they share.
type lossWorld struct {
	t   *testing.T
	s   *sameRed
	c   *testutil.Clock
	cfg func(*fixtureOpts)
	e   grant.Entry
}

func newLossWorld(t *testing.T) *lossWorld {
	t.Helper()
	svc := httptest.NewServer(&linkService{})
	t.Cleanup(svc.Close)
	return &lossWorld{
		t: t, s: newSameRed(t), c: testutil.NewClock(time.Now()),
		cfg: func(o *fixtureOpts) {
			o.config = func(c *Config) { c.OwnUID = selfUID; c.ReportSoon = 10 * time.Millisecond }
		},
		e: static(linkHost, grant.AccessRestricted, servicePort(t, svc)),
	}
}

// first starts blue on the new state, sends it a grant, makes a one-use link
// and spends it, and stops blue: it returns the link's token and the serial
// of the grant that lists it.
func (l *lossWorld) first() (string, int64) {
	l.t.Helper()
	f := l.s.start(l.c, l.cfg)
	f.sendAccepted(l.t, []grant.Entry{l.e}, nil)
	_, tok := f.makeLink(l.t, linkHost, link.DefaultOptions())
	f.confirm(l.t, linkHost, tok)
	f.stop()
	return tok, f.serial
}

// again starts blue on the state as it is, and waits until it serves the
// stored grant of serial.
func (l *lossWorld) again(serial int64) *fixture {
	l.t.Helper()
	f := l.s.start(l.c, l.cfg)
	f.serial = serial
	testutil.Eventually(l.t, within, "the stored grant served", func() bool { return f.servingIs(linkHost) })
	return f
}

// remove removes a file of the state directory.
func (l *lossWorld) remove(file string) {
	l.t.Helper()
	if err := os.Remove(filepath.Join(l.s.dir.Path(), file)); err != nil {
		l.t.Fatal(err)
	}
}

// judged is how blue judges tok on linkHost now.
func judged(t *testing.T, f *fixture, tok string) link.Unusable {
	t.Helper()
	p := f.blue.impl
	_, u := p.checkLink(mustName(t, linkHost), tokenOf(t, tok), p.timeNow())
	return u
}

// savedLinksFrom is the links_from the links file holds.
func (l *lossWorld) savedLinksFrom() int64 {
	l.t.Helper()
	b, err := os.ReadFile(filepath.Join(l.s.dir.Path(), linksFile))
	if err != nil {
		l.t.Fatal(err)
	}
	s, err := link.Decode(b)
	if err != nil {
		l.t.Fatal(err)
	}
	return s.LinksFrom()
}

// Proves SPEC §6 ("Proposed for phase N"): a spent link stays spent under
// the same grant after two separate losses: the links file lost once
// (links_from raised past the grant, and kept in the links file as well as
// in the memory), and later the memory file alone lost: the links file
// still refuses the link.
func TestSpentLinkStaysSpentAfterTwoLosses(t *testing.T) {
	l := newLossWorld(t)
	tok, serial := l.first()
	l.remove(linksFile)
	h := l.again(serial)
	if u := judged(t, h, tok); u != link.Lost {
		t.Fatalf("after the links file was lost: %v; want lost", u)
	}
	h.stop()
	if got := l.savedLinksFrom(); got != serial+1 {
		t.Fatalf("the links file holds links_from %d; want %d", got, serial+1)
	}
	l.remove(memoryFile)
	i := l.again(serial)
	if u := judged(t, i, tok); u != link.Lost {
		t.Fatalf("after the memory file was lost too: %v; want lost", u)
	}
	if m, err := readMemory(l.s.dir); err != nil || m.LinksFrom != serial+1 {
		t.Fatalf("memory: links_from %d, %v; want %d", m.LinksFrom, err, serial+1)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): losing the memory file alone
// while a stored grant is taken up refuses every link that grant or an
// earlier one lists (links_from past its serial, in both files): blue can no
// longer vouch for what was spent under them.
func TestMemoryLostRefusesListedLinks(t *testing.T) {
	l := newLossWorld(t)
	f := l.s.start(l.c, l.cfg)
	f.sendAccepted(t, []grant.Entry{l.e}, nil)
	_, unused := f.makeLink(t, linkHost, link.DefaultOptions())
	f.stop()
	l.remove(memoryFile)
	g := l.again(f.serial)
	if u := judged(t, g, unused); u != link.Lost {
		t.Fatalf("a link listed before the memory was lost: %v; want lost", u)
	}
	if !logged(g.log, "no memory file; links listed before the next grant are refused") {
		t.Fatal("the loss is not logged")
	}
	g.stop()
	if got := l.savedLinksFrom(); got != f.serial+1 {
		t.Fatalf("the links file holds links_from %d; want %d", got, f.serial+1)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a links file put back from an
// older moment, which has counted fewer uses than blue's memory records, is
// not trusted: a link spent after the copy was taken is refused (every link
// listed before is), and the links alarm is raised.
func TestOlderLinksFileRefused(t *testing.T) {
	l := newLossWorld(t)
	f := l.s.start(l.c, l.cfg)
	f.sendAccepted(t, []grant.Entry{l.e}, nil)
	_, tok := f.makeLink(t, linkHost, link.DefaultOptions())
	copyOf, err := os.ReadFile(filepath.Join(l.s.dir.Path(), linksFile))
	if err != nil {
		t.Fatal(err)
	}
	f.confirm(t, linkHost, tok)
	f.stop()
	if m, err := readMemory(l.s.dir); err != nil || m.LinksConfirmed != 1 {
		t.Fatalf("memory: links_confirmed %d, %v; want 1", m.LinksConfirmed, err)
	}
	if err := l.s.dir.Write(linksFile, copyOf); err != nil {
		t.Fatal(err)
	}
	g := l.again(f.serial)
	if u := judged(t, g, tok); u != link.Lost {
		t.Fatalf("the link spent after the copy: %v; want lost", u)
	}
	if raised(g.log, alarmLinks, linksUnread) != 1 {
		t.Fatal("the links alarm is not raised")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a use whose count cannot be
// recorded in blue's memory gives no session cookie (the visitor is told to
// try later), and stays counted.
func TestConfirmCountNotRecorded(t *testing.T) {
	var failing atomic.Bool
	w := startLife(t, func(o *fixtureOpts) {
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				if name == memoryFile && failing.Load() {
					return errTestWrite
				}
				return orig(name, data)
			}
		}
	})
	_, tok := w.makeLink(t, linkHost, link.DefaultOptions())
	w.showPage(t, linkHost, tok)
	failing.Store(true)
	rc := w.rawTo(t, linkHost)
	rc.write(request("POST", linkHost, link.Path, "t="+tok))
	resp, _ := rc.response("POST")
	failing.Store(false)
	if resp.StatusCode != http.StatusServiceUnavailable || len(resp.Cookies()) != 0 {
		t.Fatalf("the confirmation: %d, %d cookies; want 503 and none", resp.StatusCode, len(resp.Cookies()))
	}
	if u := judged(t, w.fixture, tok); u != link.Spent {
		t.Fatalf("the link after: %v; want spent", u)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): with only the stored grant lost,
// the record of spent uses stands: once red sends the grant again, a spent
// link is still spent.
func TestStoredGrantLostKeepsSpent(t *testing.T) {
	l := newLossWorld(t)
	f := l.s.start(l.c, l.cfg)
	f.sendAccepted(t, []grant.Entry{l.e}, nil)
	_, tok := f.makeLink(t, linkHost, link.DefaultOptions())
	f.confirm(t, linkHost, tok)
	f.stop()
	l.remove(grantFile)
	g := l.s.start(l.c, l.cfg)
	f.creds.mu.Lock()
	links, entries := f.creds.links, f.creds.entries
	f.creds.mu.Unlock()
	g.creds.mu.Lock()
	g.creds.links = links
	g.creds.mu.Unlock()
	g.serial = f.serial
	g.sendAccepted(t, entries, nil)
	if u := judged(t, g, tok); u != link.Spent {
		t.Fatalf("after the stored grant was lost: %v; want spent", u)
	}
}
