package blue

import (
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/names"
)

// view is what blue serves at one moment: the grant in force, with the
// index of its credentials.
type view struct {
	g   *grant.Grant
	idx *credIndex
}

// currentView is what blue serves now.
func (p *portal) currentView() view {
	g := p.inForce()
	return view{g: g, idx: p.indexFor(g)}
}

// dest is where a served name leads: the grant's entry that covers it (its
// access and its route), the port or the socket's path (exactly one is
// set), as they were when the name was looked up. A request is judged by
// what it was routed by, never by a grant read again later: on a restricted
// portal, by the keys that grant lists under the name and its
// credentials_until.
type dest struct {
	e          *grant.Entry
	port       int
	socket     string
	keys       map[key.Hash]*grant.Key
	credsUntil int64
}

// restricted reports whether the portal is restricted (SPEC §6, "Proposed
// for phase O", O-9): only a listed key or a live session of one of its
// links is forwarded, and /.portalgun/ is blue's own.
func (d dest) restricted() bool { return d.e.Access.Restricted() }

// lookup is the rule of what blue serves: a static or fixed entry of the
// grant, or a wildcard portal one label above n (lookupServed); nothing
// without a grant. A wildcard portal is open: no key is ever looked up
// for it.
func (v view) lookup(n names.Name) (dest, bool) {
	if v.g == nil {
		return dest{}, false
	}
	e, ok := lookupServed(v.g, n)
	if !ok {
		return dest{}, false
	}
	d := dest{e: e, port: e.Port, socket: e.Socket, credsUntil: v.g.CredentialsUntil}
	if e.Access.Restricted() && v.idx != nil {
		d.keys = v.idx.keys[n]
	}
	return d, true
}
