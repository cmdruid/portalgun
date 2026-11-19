package red

import (
	"slices"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// The challenge values red holds for a wildcard (SPEC §8, "Proposed for the
// first wildcard").
const (
	// MaxChallengeValues is how many values red holds at once for one
	// wildcard, so that a renewal and an order under way can overlap. A
	// value beyond it is not taken.
	MaxChallengeValues = 4
	// ChallengeLife is how long red keeps a value after taking it.
	ChallengeLife = 10 * time.Minute
)

// heldValue is one challenge value and the measured time it was taken.
type heldValue struct {
	value string
	at    time.Duration
}

// heldValues returns the values now held for the challenge name name, fully
// qualified and in lower case (as dnsanswer.Asked gives it): those of the
// machines whose grants in force hold its label, as their wildcard or as a
// wildcard portal (P-C8). A value past its life is
// not given. It reads the grants of that one name alone; the DNS listener
// calls it only for a question dnsanswer.Asked has found to be at a
// challenge name, so that a question red refuses takes none of red's state.
func (s *state) heldValues(name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	now := s.cfg.Clock.Elapsed()
	var vs []string
	for _, key := range s.file.challenges[name] {
		if pt := s.portals[key]; pt != nil {
			pt.values = liveValues(pt.values, now)
			for _, v := range pt.values {
				vs = append(vs, v.value)
			}
		}
	}
	return vs
}

// zone is the zone, taken from the tunnel's name "tunnel.<zone>".
func (s *state) zone() string {
	_, rest, _ := strings.Cut(s.cfg.TunnelName.String(), ".")
	return rest
}

// liveValues returns vs without the values taken ChallengeLife or more
// before now. It reuses vs's array.
func liveValues(vs []heldValue, now time.Duration) []heldValue {
	out := vs[:0]
	for _, v := range vs {
		if now-v.at < ChallengeLife {
			out = append(out, v)
		}
	}
	return out
}

// anyWildcard reports whether any grant in the file holds a wildcard: the
// machine's own or a wildcard portal ("Proposed for phase P", P-C8).
func (f *file) anyWildcard() bool {
	return len(f.challenges) > 0
}

// challengeValue handles a challenge from pt, and reports whether the tunnel
// must be closed: it must be if the machine's grant in force holds no
// wildcard, neither its own nor a wildcard portal (P-C8). A value carries no
// label: it is answered at each of the machine's challenge names, and at no
// other. The value is held, and red tells the machine it is served, unless
// four are held already, in which case red does nothing but log it, at most
// once a second for the tunnel: the machine's wait ends by its own time
// limit. The value is never logged.
func (s *state) challengeValue(pt *portal, value string) (closeTunnel bool) {
	s.mu.Lock()
	pg := s.file.grantOf(pt.key)
	if pg == nil || len(pg.challenges) == 0 || s.portals[pt.key] != pt {
		s.mu.Unlock()
		return true
	}
	now := s.cfg.Clock.Elapsed()
	pt.values = liveValues(pt.values, now)
	held := false
	for _, v := range pt.values {
		if v.value == value {
			held = true
		}
	}
	if !held {
		if len(pt.values) >= MaxChallengeValues {
			s.mu.Unlock()
			if due, unlogged := pt.fullLog.due(now); due {
				s.log.Info("challenge value not taken: the wildcard holds the most", "portal", pt.name, "not_logged", unlogged)
			}
			return false
		}
		pt.values = append(pt.values, heldValue{value: value, at: now})
	}
	s.mu.Unlock()
	// A send that fails closes the tunnel, and ends the machine's values with it.
	s.send(pt, tunnel.Message{Type: tunnel.TypeChallengeServed, Value: value})
	return false
}

// withdrawValue drops a value the machine held. A value not held is ignored.
func (s *state) withdrawValue(pt *portal, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pt.values = slices.DeleteFunc(pt.values, func(v heldValue) bool { return v.value == value })
}

// grantOf returns the grant of key in the file, or nil.
func (f *file) grantOf(key signed.PublicKey) *portalGrant {
	if f == nil {
		return nil
	}
	return f.grants[key]
}
