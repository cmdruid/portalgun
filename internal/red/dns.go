package red

import (
	"slices"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/dnsanswer"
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

// heldChallenges returns, for every wildcard in the file in force, its
// challenge name and the values now held for it. A value past its life, or
// held by a portal that no longer has the wildcard, is not given.
func (s *state) heldChallenges() dnsanswer.Held {
	s.mu.Lock()
	defer s.mu.Unlock()
	held := dnsanswer.Held{}
	if s.file == nil {
		return held
	}
	now := s.cfg.Clock.Elapsed()
	zone := s.zone()
	for key, pg := range s.file.grants {
		if pg.grant.Wildcard == "" {
			continue
		}
		name := dnsanswer.Name(pg.grant.Wildcard, zone)
		vs := held[name]
		if vs == nil {
			vs = []string{}
		}
		if pt := s.portals[key]; pt != nil {
			pt.values = liveValues(pt.values, now)
			for _, v := range pt.values {
				vs = append(vs, v.value)
			}
		}
		held[name] = vs
	}
	return held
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

// anyWildcard reports whether any grant in the file holds a wildcard.
func (f *file) anyWildcard() bool {
	for _, pg := range f.grants {
		if pg.grant.Wildcard != "" {
			return true
		}
	}
	return false
}

// challengeValue handles a challenge from pt, and reports whether the tunnel
// must be closed: it must be if the portal's grant in force holds no
// wildcard. The value is held, and red tells the portal it is served, unless
// four are held already, in which case red does nothing: the portal's wait
// ends by its own time limit. The value is never logged.
func (s *state) challengeValue(pt *portal, value string) (closeTunnel bool) {
	s.mu.Lock()
	pg := s.file.grantOf(pt.key)
	if pg == nil || pg.grant.Wildcard == "" || s.portals[pt.key] != pt {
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
			s.log.Info("challenge value not taken: the wildcard holds the most", "portal", pt.name)
			return false
		}
		pt.values = append(pt.values, heldValue{value: value, at: now})
	}
	s.mu.Unlock()
	// A send that fails closes the tunnel, and ends the portal's values with it.
	s.send(pt, tunnel.Message{Type: tunnel.TypeChallengeServed, Value: value})
	return false
}

// withdrawValue drops a value the portal held. A value not held is ignored.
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
