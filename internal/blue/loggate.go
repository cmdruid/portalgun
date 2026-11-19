package blue

import (
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

// nameLogGate is the per-name log gate: it keeps, for each name, what its
// refusals of one kind keep to be logged at most once every busyLogEvery,
// for at most maxGateNames names at once. Its zero value is ready.
type nameLogGate = logGate[names.Name]

// logGate is a log gate by key, as nameLogGate is by name. Its zero value
// is ready.
type logGate[K comparable] struct {
	mu    sync.Mutex
	names map[K]*logEvery
}

// logEvery is when a name's refusals were last logged, and how many since.
type logEvery struct {
	logged   time.Time
	unlogged uint64
}

// maxGateNames is the most names a nameLogGate keeps count of at once. A
// name's count is forgotten once it was logged at least busyLogEvery ago
// and nothing has been left unlogged since, when room is needed; while every
// place holds a name logged within busyLogEvery or with refusals not yet
// logged, the refusals of other names are not logged.
const maxGateNames = 1024

// due says whether a refusal of name is to be logged at now: the first of a
// name, and then one every busyLogEvery, with how many were not logged
// before it.
func (g *logGate[K]) due(name K, now time.Time) (bool, uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.names[name]
	if s == nil {
		if g.names == nil {
			g.names = map[K]*logEvery{}
		}
		if len(g.names) >= maxGateNames {
			for n, o := range g.names {
				if o.unlogged == 0 && now.Sub(o.logged) >= busyLogEvery {
					delete(g.names, n)
				}
			}
		}
		if len(g.names) >= maxGateNames {
			return false, 0
		}
		g.names[name] = &logEvery{logged: now}
		return true, 0
	}
	if now.Sub(s.logged) >= busyLogEvery {
		n := s.unlogged
		s.logged, s.unlogged = now, 0
		return true, n
	}
	s.unlogged++
	return false, 0
}
