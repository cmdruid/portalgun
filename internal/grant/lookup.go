package grant

import (
	"strings"

	"github.com/cmdruid/portalgun/internal/names"
)

// Lookup returns the entry of a valid grant that covers the name n, and true,
// or nil and false if the grant does not provision n ("Proposed for phase
// P", P-C5). It is the one rule, for red and for blue alike, of which entry a
// server name reaches:
//
//   - a static or fixed entry covers the name it holds, exactly;
//   - else a wildcard entry covers each name exactly one label under its
//     own name: Parent(n) is the entry's name.
//
// Nothing else is covered: a name under the machine's wildcard that is not
// fixed (SPEC §5), a wildcard entry's own name, and a name two or more
// labels under it. n is a names.Name, so it is already lower case with no
// trailing dot; a name of another spelling is refused where it is made.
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
		}
	}
	p, ok := Parent(n)
	if !ok {
		return nil, false
	}
	for i := range g.Entries {
		e := &g.Entries[i]
		if e.Kind == KindWildcard && e.Name == p.String() {
			return e, true
		}
	}
	return nil, false
}

// Parent returns n with its first label removed, and true; or the zero Name
// and false if n has one label only. A wildcard entry named Parent(n) covers
// n (Lookup): red keys the names a wildcard portal holds by it, so that red
// and blue agree on what an entry covers.
func Parent(n names.Name) (names.Name, bool) {
	_, rest, ok := strings.Cut(n.String(), ".")
	if !ok {
		return names.Name{}, false
	}
	p, err := names.Parse(rest)
	if err != nil {
		return names.Name{}, false
	}
	return p, true
}
