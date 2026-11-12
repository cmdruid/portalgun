package red

import (
	"net"
	"testing"
)

// Proves SPEC §11: one source cannot hold all of a name's challenge places: of eight stalled challenge handshakes from one source only its share (three by default) exist, each newer one closing that source's own oldest.
func TestChallengePlacesPerSource(t *testing.T) {
	f := limitsFixture(t, nil)
	var stalled []net.Conn
	for range 8 {
		stalled = append(stalled, f.echoFrom("127.0.0.1", "app."+zone, challengeProto))
	}
	for _, c := range stalled[:5] {
		expectClosed(t, c)
	}
	f.waitLog("limit=" + evictedChallenge + " full=" + limitChallengesSource)
	f.waitCounts("three challenge handshakes", func(c counts) bool { return c.browsers == 3 && c.total == 3 })
	for _, c := range stalled[5:] {
		roundTrip(t, c, []byte("still here"), true)
	}
	// Another source still has its own places.
	f.echoFrom("127.0.0.2", "app."+zone, challengeProto)
	f.echoFrom("127.0.0.2", "app."+zone, challengeProto)
	f.waitCounts("five challenge handshakes", func(c counts) bool { return c.browsers == 5 })
}

// Proves SPEC §11: when a name's eight challenge places are full, a new challenge handshake from a new source is admitted and the name's oldest is closed.
func TestChallengePlacesEvictOldest(t *testing.T) {
	f := limitsFixture(t, nil)
	var stalled []net.Conn
	for _, ip := range []string{"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"} {
		for range 2 {
			stalled = append(stalled, f.echoFrom(ip, "app."+zone, challengeProto))
		}
	}
	f.waitCounts("eight challenge handshakes", func(c counts) bool { return c.browsers == 8 })
	newest := f.echoFrom("127.0.0.5", "app."+zone, challengeProto)
	expectClosed(t, stalled[0])
	f.waitLog("limit=" + evictedChallenge + " full=" + limitChallenges)
	f.waitCounts("eight challenge handshakes again", func(c counts) bool { return c.browsers == 8 && c.total == 8 })
	for _, c := range append(stalled[1:], newest) {
		roundTrip(t, c, []byte("still here"), true)
	}
	// Another name's challenge places are its own.
	f.echoFrom("127.0.0.5", "other."+zone, challengeProto)
}
