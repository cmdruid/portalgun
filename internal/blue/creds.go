package blue

import (
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
)

// Credentials (SPEC §6, "Proposed for phase N"). The keys and links of a
// name are those the grant lists under it; blue makes none. A key is a
// program's way in, judged at each request against the grant in force
// (usableKey); blue keeps nothing of keys. A link is judged against the
// grant in force and blue's own record of the uses spent (package link),
// which outlives the grant: a use stays counted until the link's expiry.

// credIndex is what blue looks the credentials of one grant up by, made
// once when the grant is taken up (indexOf): the keys and links of each name
// by their hash, every link the grant lists by its hash, and, for each
// restricted portal, where it leads and which links it lists (link.Served).
// A nil grant has an empty index.
type credIndex struct {
	g      *grant.Grant
	keys   map[names.Name]map[key.Hash]*grant.Key
	links  map[names.Name]map[link.Hash]*grant.Link
	listed map[link.Hash]*grant.Link
	served map[names.Name]link.Served
}

// indexOf makes the index of g. Only the names blue serves are in it
// (lookupServed); a valid grant's hashes are valid, and any that is not is
// left out rather than trusted.
func indexOf(g *grant.Grant) *credIndex {
	x := &credIndex{
		g:      g,
		keys:   map[names.Name]map[key.Hash]*grant.Key{},
		links:  map[names.Name]map[link.Hash]*grant.Link{},
		listed: map[link.Hash]*grant.Link{},
		served: map[names.Name]link.Served{},
	}
	for _, n := range servedNames(g) {
		e, ok := lookupServed(g, n)
		if !ok {
			continue
		}
		if !e.Access.Restricted() {
			// An open portal lists no credential, and none is judged on it.
			continue
		}
		ks := map[key.Hash]*grant.Key{}
		for i := range e.Keys {
			if h, ok := key.ParseHash(e.Keys[i].Hash); ok {
				ks[h] = &e.Keys[i]
			}
		}
		x.keys[n] = ks
		ls := map[link.Hash]*grant.Link{}
		ids := map[link.ID]bool{}
		for i := range e.Links {
			if h, ok := link.ParseHash(e.Links[i].Hash); ok {
				ls[h] = &e.Links[i]
				x.listed[h] = &e.Links[i]
				ids[link.ID(e.Links[i].ID)] = true
			}
		}
		x.links[n] = ls
		x.served[n] = link.Served{Place: placeOf(e), Links: ids}
	}
	return x
}

// placeOf is where the entry e leads, and its state, as a session records
// them (SPEC §6, "Proposed for phase O", O-16).
func placeOf(e *grant.Entry) link.Place {
	return link.Place{Access: e.Access, Port: e.Port, Socket: e.Socket}
}

// listedExpiries is, by hash, the expiry of each link x lists: what the
// pruning of the record of spent uses keeps a record for (link.Store.Prune).
func (x *credIndex) listedExpiries() map[link.Hash]int64 {
	out := make(map[link.Hash]int64, len(x.listed))
	for h, l := range x.listed {
		out[h] = l.Expires
	}
	return out
}

// listing is the link with t's hash that x lists under name, as package
// link judges it, or nil if x lists none there.
func (x *credIndex) listing(name names.Name, t link.Token) *link.Listed {
	l := x.links[name][t.Hash()]
	if l == nil {
		return nil
	}
	return &link.Listed{
		ID: link.ID(l.ID), Since: l.Since, Expires: l.Expires, Uses: l.Uses,
		Session: time.Duration(l.Session) * time.Second, Idle: time.Duration(l.Idle) * time.Second,
		Payload: l.Payload, Place: x.served[name].Place,
	}
}

// keeps reports whether x, the index of the grant in force, keeps the
// session s usable at now, blue's time in seconds: a grant is in force,
// now is before its credentials_until, and its entry for the session's name
// leads to the same place and lists the session's link (SPEC §6, "Proposed
// for phase N", N-23, V-7). It is a pure function.
func (x *credIndex) keeps(s link.Session, now int64) bool {
	if x == nil || x.g == nil || now >= x.g.CredentialsUntil {
		return false
	}
	cur, ok := x.served[s.Name]
	return ok && cur.Keeps(s)
}

// indexFor returns the index of g: the one made when g was taken up, or a
// new one if g is not the grant last taken up.
func (p *portal) indexFor(g *grant.Grant) *credIndex {
	if x := p.creds.Load(); x != nil && x.g == g {
		return x
	}
	return indexOf(g)
}

// usableKey is the rule of a key on a request (SPEC §6, "Proposed for phase
// N", N-15): the key whose hash is h is one of keys, those the grant the
// request was routed by lists under its name; its expiry is 0 or after now,
// blue's time in seconds; and now is before that grant's credentials_until.
// The lookup is by hash in a map: a key is never compared as text. It is a
// pure function.
func usableKey(keys map[key.Hash]*grant.Key, credentialsUntil int64, h key.Hash, now int64) (grant.Key, bool) {
	k := keys[h]
	if k == nil || now >= credentialsUntil || (k.Expires != 0 && now >= k.Expires) {
		return grant.Key{}, false
	}
	return *k, true
}
