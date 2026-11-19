package red

import (
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
)

// The pace of tunnels for one machine key ("Proposed for phase P", P-C16;
// audit D2): a burst of four, as many as one source may have in their
// handshake at once, then one every fifteen seconds, the tunnel's own
// handshake time limit. Blue's backoff (1 s, doubling to 60 s) stays inside
// it.
const (
	defaultTunnelBurst = 4
	defaultTunnelEvery = 15 * time.Second
	// paceLogEvery is the least measured time between two lines logged for
	// tunnels refused for their pace, in all.
	paceLogEvery = time.Minute
)

// tunnelPace counts the tunnels each machine key has had accepted, as a
// bucket of burst tunnels that fills again by one every every. It is the
// generic cell rate algorithm: for each key it keeps only the measured time
// at which its bucket is next full, so that a key it holds costs one map
// entry. Nothing in it touches the network, a disk or a clock: the caller
// gives the time. Its caller holds state.mu.
type tunnelPace struct {
	burst int
	every time.Duration
	full  map[signed.PublicKey]time.Duration
}

func newTunnelPace(burst int, every time.Duration) *tunnelPace {
	return &tunnelPace{burst: burst, every: every, full: make(map[signed.PublicKey]time.Duration)}
}

// allow reports whether a tunnel for key, whose key has been proven, may be
// accepted at now, measured time, and counts it if so. A tunnel refused is
// not counted: a machine that keeps trying waits no longer for it.
func (t *tunnelPace) allow(key signed.PublicKey, now time.Duration) bool {
	full := max(t.full[key], now)
	if full-now > time.Duration(t.burst-1)*t.every {
		return false
	}
	t.full[key] = full + t.every
	return true
}

// keep forgets every key for which in returns false, so that the table holds
// no key that has left the file, and every key whose bucket is full again at
// now, which holds nothing worth keeping.
func (t *tunnelPace) keep(in func(signed.PublicKey) bool, now time.Duration) {
	for key, full := range t.full {
		if !in(key) || full <= now {
			delete(t.full, key)
		}
	}
}

// paceOf returns the pace of cfg, each zero replaced by its default; it
// refuses a negative one.
func paceOf(cfg Config) (burst int, every time.Duration, ok bool) {
	if cfg.TunnelBurst < 0 || cfg.TunnelEvery < 0 {
		return 0, 0, false
	}
	burst, every = cfg.TunnelBurst, cfg.TunnelEvery
	if burst == 0 {
		burst = defaultTunnelBurst
	}
	if every == 0 {
		every = defaultTunnelEvery
	}
	return burst, every, true
}

// paced is the known function a tunnel's handshake is given (tunnel.Accept
// calls it with the key the machine has just proven, before anything else
// is sent and before any tunnel is displaced): it reports whether key is
// the machine key of a grant in force and within its pace. When the key is
// known but over its pace, it sets *overPace to the machine's name from its
// grant. A key in no grant is never counted, so the table holds only keys of
// the file in force, however many keys strangers prove.
func (s *state) paced(overPace *string) func(signed.PublicKey) bool {
	return func(key signed.PublicKey) bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.file == nil || s.file.grants[key] == nil {
			return false
		}
		if !s.pace.allow(key, s.cfg.Clock.Elapsed()) {
			*overPace = s.file.grants[key].grant.Portal
			return false
		}
		return true
	}
}

// refusedForPace logs a tunnel refused for its pace, at most once every
// paceLogEvery in all, with the count of those not logged since the last
// line. name is the machine's name from its grant.
func (s *state) refusedForPace(name, logClient string) {
	s.mu.Lock()
	due, unlogged := s.paceLog.dueEvery(s.cfg.Clock.Elapsed(), paceLogEvery)
	s.mu.Unlock()
	if due {
		s.log.Info("tunnel refused: the machine reconnects too often", "portal", name, "client", logClient, "not_logged", unlogged)
	}
}

// strangerLogEvery is the least measured time between two lines logged for
// tunnels refused because their key is in no grant, in all.
const strangerLogEvery = time.Minute

// refusedStranger logs a tunnel refused because its key is in no grant, at
// most once every strangerLogEvery in all, with the count of those not
// logged since the last line.
func (s *state) refusedStranger(logClient string) {
	s.mu.Lock()
	due, unlogged := s.strangerLog.dueEvery(s.cfg.Clock.Elapsed(), strangerLogEvery)
	s.mu.Unlock()
	if due {
		s.log.Info("tunnel refused", "client", logClient, "reason", "portal key is in no grant", "not_logged", unlogged)
	}
}
