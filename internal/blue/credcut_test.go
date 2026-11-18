package blue

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// timerOnly is a configuration in which nothing periodic looks at the
// credentials within a test's time: only servedLoop's timer, and a grant
// accepted, cut what they let through.
func timerOnly(c *Config) {
	c.LinksEvery = time.Hour
	c.AlarmEvery = time.Hour
}

// Proves SPEC §6 ("Proposed for phase N"): when blue's time reaches the
// credentials_until of the grant in force, a session's WebSocket and its
// streamed answer are cut at once, by the timer armed for it, while an open
// name's WebSocket and streamed answer are not touched; the session is not
// ended, and a later grant with a later window serves it again.
func TestWindowCutsWhatSessionsHaveOpen(t *testing.T) {
	w := startLife(t, also(timerOnly))
	_, tok := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, tok)
	ws := w.openWSWith(t, linkHost, cookie)
	st := w.openDrip(t, linkHost, "s", cookie)
	open := w.openWSWith(t, openHost, "")
	openSt := w.openDrip(t, openHost, "o", "")
	now := w.blueTime().Unix()
	w.creds.mu.Lock()
	es := append([]grant.Entry(nil), w.creds.entries...)
	w.creds.mu.Unlock()
	w.sendAccepted(t, es, func(g *grant.Grant) { g.CredentialsUntil = now + 1 })
	wsEchoes(t, ws)
	w.clock.Advance(2 * time.Second)
	wsClosed(t, ws)
	testutil.Eventually(t, within, "the session's stream cut", func() bool {
		_, err := st.body.Read(make([]byte, 1))
		return err != nil
	})
	if !logged(w.log, "requests ended: their credential can no longer be used") {
		t.Fatal("the cut is not logged")
	}
	wsEchoes(t, open)
	openSt.flows(t)
	if _, ok := w.liveSession(t, linkHost, cookie); !ok {
		t.Fatal("the session was ended; it is only not usable")
	}
	if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusUnauthorized {
		t.Fatalf("a request past the window: %d", s)
	}
	w.sendAccepted(t, es, nil)
	if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusOK {
		t.Fatalf("a request under a later window: %d", s)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a grant with a later window
// re-arms the cut: what a session has open stays open past the earlier
// grant's credentials_until.
func TestLaterWindowKeepsWhatIsOpen(t *testing.T) {
	w := startLife(t, also(timerOnly))
	_, tok := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, tok)
	ws := w.openWSWith(t, linkHost, cookie)
	now := w.blueTime().Unix()
	w.creds.mu.Lock()
	es := append([]grant.Entry(nil), w.creds.entries...)
	w.creds.mu.Unlock()
	w.sendAccepted(t, es, func(g *grant.Grant) { g.CredentialsUntil = now + 1 })
	w.sendAccepted(t, es, func(g *grant.Grant) { g.CredentialsUntil = now + 3600 })
	w.clock.Advance(2 * time.Second)
	// The pass looks too: nothing is cut.
	w.blue.impl.cutCredentials()
	wsEchoes(t, ws)
}

// hangingKey is a blue serving keyPort, restricted, on a port whose service
// answers the route /hang only when the request ends.
func hangingKey(t *testing.T) *fixture {
	t.Helper()
	svc := httptest.NewServer(&linkService{})
	t.Cleanup(svc.Close)
	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		c.OwnUID = selfUID
		c.ReportSoon = 10 * time.Millisecond
		timerOnly(c)
	}})
	f.sendGrant(keyedEntry(keyPort, grant.AccessRestricted, servicePort(t, svc), "", "/hang"))
	f.waitServing(keyPort)
	return f
}

// hang sends a key's request that the service holds, and waits until blue
// has n key requests in flight, this one among them.
func hang(t *testing.T, f *fixture, k keyMade, n int) *rawConn {
	t.Helper()
	rc := f.rawTo(t, keyPort)
	rc.write("GET /hang HTTP/1.1\r\nHost: " + keyPort + "\r\nAuthorization: Bearer " + k.Key + "\r\n\r\n")
	p := f.blue.impl
	testutil.Eventually(t, within, "the key's request in flight", func() bool {
		p.fmu.Lock()
		defer p.fmu.Unlock()
		return len(p.keyForwards) == n
	})
	return rc
}

// Proves SPEC §6 ("Proposed for phase O"): a request in flight carried by a
// bearer key is cut, with no answer, when its key leaves the grant, when the
// key expires (by the timer armed for its expiry), and when blue's time
// reaches the grant's credentials_until; a key that stays listed keeps its
// request (N-16).
func TestKeyRequestsCutWhenTheKeyEnds(t *testing.T) {
	t.Run("removed", func(t *testing.T) {
		f := hangingKey(t)
		gone := f.makeKey(t, keyPort, 0)
		kept := f.makeKey(t, keyPort, 0)
		rc := hang(t, f, gone, 1)
		hang(t, f, kept, 2)
		f.dropKey(keyPort, gone.ID)
		rc.closed()
		p := f.blue.impl
		p.fmu.Lock()
		n := len(p.keyForwards)
		p.fmu.Unlock()
		if n != 1 {
			t.Fatalf("%d key requests in flight; want the listed key's one", n)
		}
	})
	t.Run("expired", func(t *testing.T) {
		f := hangingKey(t)
		k := f.makeKey(t, keyPort, 2*time.Second)
		rc := hang(t, f, k, 1)
		f.clock.Advance(3 * time.Second)
		rc.closed()
	})
	t.Run("window", func(t *testing.T) {
		f := hangingKey(t)
		k := f.makeKey(t, keyPort, 0)
		now := f.blueTime().Unix()
		f.creds.mu.Lock()
		es := append([]grant.Entry(nil), f.creds.entries...)
		f.creds.mu.Unlock()
		f.sendAccepted(t, es, func(g *grant.Grant) { g.CredentialsUntil = now + 1 })
		rc := hang(t, f, k, 1)
		f.clock.Advance(2 * time.Second)
		rc.closed()
	})
}

// Proves SPEC §6 ("Proposed for phase N"): the next moment at which a
// credential stops is the grant's credentials_until, or the expiry of a key
// it lists if that comes first; none once the window has passed.
func TestCredentialsDeadline(t *testing.T) {
	g := &grant.Grant{CredentialsUntil: 1000, Entries: []grant.Entry{
		{Keys: []grant.Key{{Expires: 0}, {Expires: 400}, {Expires: 2000}}},
		{Keys: []grant.Key{{Expires: 300}}},
	}}
	for _, row := range []struct {
		name string
		now  int64
		want int64
	}{
		{"the earliest key expiry first", 100, 300},
		{"a key expiry passed is skipped", 300, 400},
		{"then the window", 400, 1000},
		{"a key past the window does not count", 999, 1000},
		{"none once the window has passed", 1000, 0},
	} {
		if got := credentialsDeadline(g, row.now); got != row.want {
			t.Errorf("%s: %d; want %d", row.name, got, row.want)
		}
	}
}
