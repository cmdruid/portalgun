package grant

import "github.com/cmdruid/portalgun/internal/names"

// Lookup returns the entry of a valid grant that covers the name n, and true,
// or nil and false if the grant does not provision n. A static or fixed name
// is covered by the entry that names it; a random name by the random entry
// whose list holds it. Nothing else is covered: a name under the wildcard
// that is neither fixed nor in the list is not provisioned (SPEC §5).
//
// The returned pointer is into g.Entries.
func (g *Grant) Lookup(n names.Name) (*Entry, bool) {
	if g == nil || n.IsZero() {
		return nil, false
	}
	s := n.String()
	for i := range g.Entries {
		e := &g.Entries[i]
		switch e.Kind {
		case KindStatic, KindFixed:
			if e.Name == s {
				return e, true
			}
		case KindRandom:
			for _, r := range e.Names {
				if r == s {
					return e, true
				}
			}
		}
	}
	return nil, false
}
