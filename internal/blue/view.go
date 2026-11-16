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

// grantView is a view of g.
func grantView(g *grant.Grant) view { return view{g: g, idx: indexOf(g)} }

// currentView is what blue serves now.
func (p *portal) currentView() view {
	g := p.inForce()
	return view{g: g, idx: p.indexFor(g)}
}

// dest is where a served name leads: the grant's entry that covers it, the
// port or the socket's path (exactly one is set), the access mode, and the
// owner, if it has one: the account whose service alone may take the name's
// connections, as it was when the name was looked up. A request is judged by
// what it was routed by, never by a grant read again later: on a name that
// takes keys, by the keys that grant lists under the name and its
// credentials_until.
type dest struct {
	e          *grant.Entry
	port       int
	socket     string
	mode       grant.Mode
	owner      uint32
	owned      bool
	keys       map[key.Hash]*grant.Key
	credsUntil int64
}

// lookup is the rule of what blue serves: a static or fixed entry of the
// grant (lookupServed), with the entry's owner (grant.Grant.Owner) if it
// has one; nothing without a grant.
func (v view) lookup(n names.Name) (dest, bool) {
	if v.g == nil {
		return dest{}, false
	}
	e, ok := lookupServed(v.g, n)
	if !ok {
		return dest{}, false
	}
	d := dest{e: e, port: e.Port, socket: e.Socket, mode: e.Mode, credsUntil: v.g.CredentialsUntil}
	if a := v.g.Owner(e); a != nil {
		d.owner, d.owned = a.UID, true
	}
	if e.Mode.HasKey() && v.idx != nil {
		d.keys = v.idx.keys[n]
	}
	return d, true
}
