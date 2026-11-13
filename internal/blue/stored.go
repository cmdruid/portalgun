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
// Each envelope must open under the admin's key and parse, and its payload
// must have the very serial number and hash the memory records for it; the
// grant must also carry blue's own key and name its tunnel. The grant is put
// in force if blue's time is before its expiry, and is the grant last
// accepted, against which a new one's link entries are compared, whatever
// its expiry. An envelope that fails any of
// this, or is missing, is ignored with one fixed log line: the memory's
// serial number and hash still stand, so what blue accepts next is ordered as
// before. No acceptance rule is applied again and nothing is counted as
// refused: these are what blue itself accepted and recorded.
//
// It is called by newPortal, before anything else runs.
func (p *portal) loadStored() {
	if p.mem.Grant.Serial > 0 {
		if g, ok := p.storedGrant(); ok {
			p.accepted = g
			if p.floor.Now(p.clock) < g.Expires {
				p.grant.Store(g)
			}
			if p.mem.GrantSigned == 0 {
				// A memory written before blue kept the signing time.
				p.mem.GrantSigned = g.Signed
			}
		} else {
			p.log.Warn("stored grant ignored")
		}
	}
	if p.mem.Statement.Serial > 0 {
		if st, ok := p.storedStatement(); ok {
			p.stmt.Store(st)
		} else {
			p.log.Warn("stored statement ignored")
		}
	}
}

// storedGrant reads and checks the stored grant.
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
	if g.Serial != p.mem.Grant.Serial || grant.Hash(payload) != p.mem.Grant.Hash {
		return nil, false
	}
	if p.pub.Portal.IsZero() || g.PortalKey != p.pub.Portal.String() || g.Tunnel != p.cfg.TunnelName.String() {
		return nil, false
	}
	return g, true
}

// storedStatement reads and checks the stored statement.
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
	if st.Serial != p.mem.Statement.Serial || grant.Hash(payload) != p.mem.Statement.Hash || st.Tunnel != p.cfg.TunnelName.String() {
		return nil, false
	}
	return st, true
}
