package blue

import (
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

// loadStored takes up, at start, the grant and the statement blue last
// accepted, from the envelopes kept in its state directory (SPEC §7), so that
// a restarted blue serves its names, and reports what it holds, without
// waiting for red, which may withhold them.
//
// Each envelope must open under the admin's key and parse, and the grant
// must carry blue's own key and name its tunnel, the statement name it.
// Its payload must have the very serial number and hash the memory records
// for it, or a higher serial number: the state a write cut short leaves.
// Blue writes an envelope's file before the memory that records it, and
// only once it has accepted what the file holds, so a file ahead of the
// memory holds what blue accepted last. It is taken up, and the memory with
// it (serial number, hash, the grant's signing time, the floor raised to
// its signing time), rather than ignored: an ignored grant would leave none
// in force and end every session at start, judged against none. The same
// serial number with another hash is never such a state, and is ignored.
//
// A stored grant or statement of another format (one the programs of phase
// M wrote) does not parse (grant.ErrFormat, or grant.ErrSpelling for the
// fields format 4 does not have) and is ignored so: blue serves nothing
// until red hands it a grant of format 4, which the memory's serial number
// still orders, and nothing is counted or raised for it (N-29).
//
// The grant is put in force if blue's time is before its expiry, and is the
// grant last accepted, against which a new one's link entries are compared,
// whatever its expiry. An envelope that fails any of this, or is missing
// while the memory records one, is ignored with one fixed log line: the
// memory's serial number and hash still stand, so what blue accepts next is
// ordered as before. No acceptance rule is applied again and nothing is
// counted as refused: these are what blue itself accepted and recorded.
//
// It is called by newPortal, before anything else runs.
func (p *portal) loadStored() {
	if g, ok := p.storedGrant(); ok {
		p.accepted = g
		p.creds.Store(indexOf(g))
		if p.floor.Now(p.clock) < g.Expires {
			p.grant.Store(g)
		}
		if p.mem.GrantSigned == 0 {
			// A memory written before blue kept the signing time.
			p.mem.GrantSigned = g.Signed
		}
	} else if p.mem.Grant.Serial > 0 {
		p.log.Warn("stored grant ignored")
	}
	if st, ok := p.storedStatement(); ok {
		p.stmt.Store(st)
	} else if p.mem.Statement.Serial > 0 {
		p.log.Warn("stored statement ignored")
	}
}

// storedGrant reads and checks the stored grant, and takes up with it, in
// the memory, one newer than the memory records.
func (p *portal) storedGrant() (*grant.Grant, bool) {
	env, err := p.cfg.State.Read(grantFile, maxStoredGrant)
	if err != nil {
		return nil, false
	}
	payload, err := signed.Open(signed.Grant, env, p.cfg.AdminKey, grant.MaxGrant)
	if err != nil {
		return nil, false
	}
	g, err := grant.ParseGrant(payload)
	if err != nil {
		return nil, false
	}
	if p.pub.Portal.IsZero() || g.PortalKey != p.pub.Portal.String() || g.Tunnel != p.cfg.TunnelName.String() {
		return nil, false
	}
	h := grant.Hash(payload)
	if g.Serial == p.mem.Grant.Serial && h == p.mem.Grant.Hash {
		return g, true
	}
	if g.Serial <= p.mem.Grant.Serial {
		return nil, false
	}
	p.mem.Grant = grant.Accepted{Serial: g.Serial, Hash: h}
	p.mem.GrantSigned = g.Signed
	p.floor = p.floor.Raise(g.Signed, p.clock)
	p.log.Warn("stored grant newer than the memory taken up", "serial", g.Serial)
	return g, true
}

// storedStatement reads and checks the stored statement, and takes up with
// it, in the memory, one newer than the memory records.
func (p *portal) storedStatement() (*grant.Statement, bool) {
	env, err := p.cfg.State.Read(statementFile, maxStoredStatement)
	if err != nil {
		return nil, false
	}
	payload, err := signed.Open(signed.Statement, env, p.cfg.AdminKey, grant.MaxStatement)
	if err != nil {
		return nil, false
	}
	st, err := grant.ParseStatement(payload)
	if err != nil {
		return nil, false
	}
	if st.Tunnel != p.cfg.TunnelName.String() {
		return nil, false
	}
	h := grant.Hash(payload)
	if st.Serial == p.mem.Statement.Serial && h == p.mem.Statement.Hash {
		return st, true
	}
	if st.Serial <= p.mem.Statement.Serial {
		return nil, false
	}
	p.mem.Statement = grant.Accepted{Serial: st.Serial, Hash: h}
	p.floor = p.floor.Raise(st.Signed, p.clock)
	p.log.Warn("stored statement newer than the memory taken up", "serial", st.Serial)
	return st, true
}
