package blue

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// Proves SPEC §6 ("Proposed for phase O"): the 401's log line is gated by the clock blue's handler is given, never the machine's own: two refusals a second apart by that clock are each logged, a third at once is not.
func TestNoSessionLogTakesTheGivenClock(t *testing.T) {
	w := startKeys(t)
	clock := newSteady()
	h := testHandler(w.fixture, clock.Now, nil)
	lines := func() int {
		n := 0
		for _, l := range w.log.all() {
			if strings.Contains(l, " request answered by blue") && strings.Contains(l, "rule="+ruleNoSession) {
				n++
			}
		}
		return n
	}
	refuse := func() {
		t.Helper()
		if rec, _ := serve(h, handlerRequest("GET", keySock, "/x", "", nil)); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%d", rec.Code)
		}
	}
	refuse()
	clock.advance(2 * time.Second)
	refuse()
	refuse()
	if n := lines(); n != 2 {
		t.Fatalf("%d log lines; want 2 (one for each second of the given clock)", n)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): the log line of a refused socket is gated by the clock blue's handler is given, never the machine's own: two refusals a second apart by that clock are each logged, a third at once is not.
func TestSocketRefusedLogTakesTheGivenClock(t *testing.T) {
	s := newTestSockets(t)
	socketService(t, s, "svc")
	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		s.config(c)
		c.OwnUID = s.me
	}})
	f.sendGrant(socketEntry(sockName, s.path("svc")))
	f.waitServing(sockName)
	clock := newSteady()
	h := testHandler(f, clock.Now, nil)
	h.fwd.sockets = f.blue.impl.socketDialer()
	h.fwd.socketRefused = f.blue.impl.socketRefused
	before := f.log.count("socket refused")
	refuse := func() {
		t.Helper()
		if rec, _ := serve(h, handlerRequest("GET", sockName, "/", "", nil)); rec.Code != http.StatusBadGateway {
			t.Fatalf("%d", rec.Code)
		}
	}
	refuse()
	clock.advance(2 * time.Second)
	refuse()
	refuse()
	if n := f.log.count("socket refused") - before; n != 2 {
		t.Fatalf("%d log lines; want 2 (one for each second of the given clock)", n)
	}
}
