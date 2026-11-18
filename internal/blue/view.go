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

// ways is what blue lets in on a portal, read from its grant entry: a
// link's session, a key in the path, or both. It stands until bearer keys
// replace path keys (SPEC §6, "Proposed for phase O"; step O2): every
// restricted portal takes links (O-9), and a restricted portal with a route
// takes keys in the path, as a portal whose access had key always had a
// route. An open portal takes neither.
type ways struct{ link, key bool }

// waysOf is the ways in to the portal of entry e.
func waysOf(e *grant.Entry) ways {
	r := e.Access.Restricted()
	return ways{link: r, key: r && e.Route != nil}
}

// HasLink reports whether a link is a way in.
func (w ways) HasLink() bool { return w.link }

// HasKey reports whether a key in the path is a way in.
func (w ways) HasKey() bool { return w.key }

// dest is where a served name leads: the grant's entry that covers it, the
// port or the socket's path (exactly one is set) and its ways in, as
// they were when the name was looked up. A request is judged by
// what it was routed by, never by a grant read again later: on a name that
// takes keys, by the keys that grant lists under the name and its
// credentials_until.
type dest struct {
	e          *grant.Entry
	port       int
	socket     string
	mode       ways
	keys       map[key.Hash]*grant.Key
	credsUntil int64
}

// lookup is the rule of what blue serves: a static or fixed entry of the
// grant (lookupServed); nothing without a grant.
func (v view) lookup(n names.Name) (dest, bool) {
	if v.g == nil {
		return dest{}, false
	}
	e, ok := lookupServed(v.g, n)
	if !ok {
		return dest{}, false
	}
	d := dest{e: e, port: e.Port, socket: e.Socket, mode: waysOf(e), credsUntil: v.g.CredentialsUntil}
	if d.mode.HasKey() && v.idx != nil {
		d.keys = v.idx.keys[n]
	}
	return d, true
}
