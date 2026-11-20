package red

import (
	"net/http"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

func TestRelaySeen(t *testing.T) {
	keys := make([]signed.PublicKey, 3)
	for i := range keys {
		keys[i] = newPortal(t, "m").pub
	}
	n := func(i int) relayNonce { return relayNonce{byte(i), byte(i >> 8), 0xa5} }
	const m = 1000 // the credentials' minute, and red's at the start
	type step struct {
		key   int
		nonce int
		m     int64 // the credential's minute
		now   int64 // red's minute
		el    time.Duration
		want  string
	}
	cases := []struct {
		name       string
		perMachine int
		max        int
		steps      []step
	}{
		// Proves SPEC §10: a credential's nonce is taken once; the same nonce from the same machine again is a replay.
		{"replay", 4, 16, []step{
			{0, 1, m, m, 0, seenNew},
			{0, 1, m, m, time.Second, seenReplay},
		}},
		// Proves SPEC §10: the same nonce from another machine is another credential.
		{"other machine", 4, 16, []step{
			{0, 1, m, m, 0, seenNew},
			{1, 1, m, m, 0, seenNew},
		}},
		// Proves SPEC §10: a nonce is still refused at the last minute its credential's minute is within five of red's.
		{"kept through the window", 4, 16, []step{
			{0, 1, m - 5, m - 5, 0, seenNew},
			{0, 1, m - 5, m, 5 * time.Minute, seenReplay},
		}},
		// Proves SPEC §10: a nonce is not forgotten while measured time since it was taken is under eleven minutes, though red's minute has passed the window (a clock that stepped forward).
		{"clock stepped forward", 4, 16, []step{
			{0, 1, m, m, 0, seenNew},
			{0, 2, m, m + 60, time.Minute, seenNew},
			{0, 1, m, m, 2 * time.Minute, seenReplay},
		}},
		// Proves SPEC §10: a nonce is not forgotten while its minute is within the window, though eleven minutes of measured time have passed (a clock that stepped back).
		{"clock stepped back", 4, 16, []step{
			{0, 1, m, m, 0, seenNew},
			{0, 2, m, m, relaySeenKeep, seenNew},
			{0, 1, m, m, relaySeenKeep, seenReplay},
		}},
		// Proves SPEC §10: when a machine's nonces are as many as it may keep, a new one is refused, not an old one forgotten.
		{"machine full", 2, 16, []step{
			{0, 1, m, m, 0, seenNew},
			{0, 2, m, m, 0, seenNew},
			{0, 3, m, m, 0, seenFull},
			{0, 1, m, m, 0, seenReplay},
			{1, 3, m, m, 0, seenNew},
		}},
		// Proves SPEC §10: when red keeps as many nonces as it may in all, a new one is refused, not an old one forgotten.
		{"all full", 4, 2, []step{
			{0, 1, m, m, 0, seenNew},
			{1, 1, m, m, 0, seenNew},
			{2, 1, m, m, 0, seenFull},
			{0, 1, m, m, 0, seenReplay},
		}},
		// Proves SPEC §10: a nonce whose minute is out of the window and eleven minutes old is forgotten, making room for a new one.
		{"lapsed makes room", 1, 16, []step{
			{0, 1, m, m, 0, seenNew},
			{0, 2, m + 6, m + 6, relaySeenKeep - time.Second, seenFull},
			{0, 2, m + 6, m + 6, relaySeenKeep, seenNew},
		}},
		// Proves SPEC §10: in all, the lapsed nonces of every machine are forgotten before a new one is refused.
		{"lapsed makes room in all", 4, 2, []step{
			{0, 1, m, m, 0, seenNew},
			{1, 1, m, m, 0, seenNew},
			{2, 1, m + 6, m + 6, relaySeenKeep, seenNew},
			{2, 2, m + 6, m + 6, relaySeenKeep, seenNew},
			{2, 3, m + 6, m + 6, relaySeenKeep, seenFull},
		}},
	}
	for _, c := range cases {
		s := newRelaySeen(c.perMachine, c.max)
		for i, st := range c.steps {
			if got := s.take(keys[st.key], n(st.nonce), st.m, st.now, st.el); got != st.want {
				t.Errorf("%s, step %d: %q, want %q", c.name, i, got, st.want)
			}
			sum := 0
			for _, ns := range s.by {
				sum += len(ns)
				if len(ns) > c.perMachine {
					t.Errorf("%s, step %d: %d nonces of one machine", c.name, i, len(ns))
				}
			}
			if sum != s.total || s.total > c.max {
				t.Errorf("%s, step %d: total %d, counted %d", c.name, i, s.total, sum)
			}
		}
	}
}

// Proves SPEC §11: red keeps at most 128 nonces of one machine and 4096 in all, and each for eleven minutes.
func TestRelaySeenLimits(t *testing.T) {
	if relaySeenPerMachine != 128 || relaySeenMax != 4096 || relaySeenKeep != 11*time.Minute {
		t.Error("the bounds of the nonces kept differ from the specification's")
	}
}

// Proves SPEC §10: a credential red took is refused when it comes again, on a new connection, and nothing is dialled for it; a credential the limits refused cannot be used once they allow it.
func TestRelayReplayRefused(t *testing.T) {
	w := newRelayWorld(t, true, false, nil)
	cred := credential(w.jail, relayHost, nowMinute())
	c, br, resp := w.ask(t, connectHead(w.target(relayHost), cred))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first use: %d", resp.StatusCode)
	}
	_ = w.tlsOver(t, c, br).Close()
	before := w.auth.dialled(t)
	_, br, resp = w.ask(t, connectHead(w.target(relayHost), cred))
	expectRefusal(t, resp, br, http.StatusProxyAuthRequired, relayRefuseCredential)
	if after := w.auth.dialled(t); after != before {
		t.Error("a replayed credential was dialled")
	}
	if why := w.why(t, connectHead(w.target(relayHost), cred)); why != relayRefuseReplay {
		t.Errorf("a replay refused for %q", why)
	}

	// Four open: a fifth credential is refused for the limit, and once one
	// closes it is refused again as taken.
	var open []func() error
	for range relayMaxOpenPerMachine {
		c, br := w.open(t, w.jail)
		open = append(open, w.tlsOver(t, c, br).Close)
	}
	fifth := credential(w.jail, relayHost, nowMinute())
	_, br, resp = w.ask(t, connectHead(w.target(relayHost), fifth))
	expectRefusal(t, resp, br, http.StatusTooManyRequests, relayRefuseLimit)
	_ = open[0]()
	testutil.Eventually(t, within, "a relay ends", func() bool { return w.openRelays() == relayMaxOpenPerMachine-1 })
	_, br, resp = w.ask(t, connectHead(w.target(relayHost), fifth))
	expectRefusal(t, resp, br, http.StatusProxyAuthRequired, relayRefuseCredential)
	if why := w.why(t, connectHead(w.target(relayHost), fifth)); why != relayRefuseReplay {
		t.Errorf("a credential the limits refused, used again, refused for %q", why)
	}
	for _, cl := range open[1:] {
		_ = cl()
	}
}
