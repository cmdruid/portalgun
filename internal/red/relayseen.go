package red

import (
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
)

// The outcomes of relaySeen.take.
const (
	seenNew    = ""          // taken now
	seenReplay = "replay"    // taken before
	seenFull   = "seen-full" // no room to keep it
)

// relaySeenKeep is the least measured time a nonce is kept: as long as a
// credential's minute can be within relayMinuteSlack of red's, by a clock
// that does not jump.
const relaySeenKeep = (2*relayMinuteSlack + 1) * time.Minute

// relaySeen keeps the (machine key, nonce) of each relay credential red
// took, so that each credential is taken once (SPEC §10, "The relay
// request"). It is bounded: at most perMachine nonces for one key and max
// in all; when there is no room it refuses rather than forget a nonce that
// could still be used. A nonce is forgotten only once its credential's
// minute is out of the window by red's minute and relaySeenKeep has passed
// since it was taken, so that neither a minute nor a measured time alone,
// and no clock that steps back, brings a taken credential back. Its clock
// is its caller's; its caller holds state.mu.
type relaySeen struct {
	by         map[signed.PublicKey]map[relayNonce]seenAt
	total      int
	perMachine int
	max        int
}

// seenAt is when a nonce was taken: its credential's minute and red's
// measured time.
type seenAt struct {
	minute int64
	at     time.Duration
}

func newRelaySeen(perMachine, max int) *relaySeen {
	return &relaySeen{by: make(map[signed.PublicKey]map[relayNonce]seenAt), perMachine: perMachine, max: max}
}

// take records key's nonce, of a credential for minute m, at red's minute
// now and measured time el. It returns seenNew if the nonce was not taken
// before and is kept now, seenReplay if it was taken before, and seenFull
// if there is no room to keep it (and so it is not taken).
func (s *relaySeen) take(key signed.PublicKey, nonce relayNonce, m, now int64, el time.Duration) string {
	if _, ok := s.by[key][nonce]; ok {
		return seenReplay
	}
	s.forget(key, now, el)
	if len(s.by[key]) >= s.perMachine {
		return seenFull
	}
	if s.total >= s.max {
		for k := range s.by {
			s.forget(k, now, el)
		}
		if s.total >= s.max {
			return seenFull
		}
	}
	ns := s.by[key]
	if ns == nil {
		ns = make(map[relayNonce]seenAt)
		s.by[key] = ns
	}
	ns[nonce] = seenAt{minute: m, at: el}
	s.total++
	return seenNew
}

// forget drops key's nonces that can no longer be used.
func (s *relaySeen) forget(key signed.PublicKey, now int64, el time.Duration) {
	ns := s.by[key]
	for n, a := range ns {
		if !relayInWindow(a.minute, now) && el-a.at >= relaySeenKeep {
			delete(ns, n)
			s.total--
		}
	}
	if ns != nil && len(ns) == 0 {
		delete(s.by, key)
	}
}
