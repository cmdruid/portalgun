package blue

import (
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

// clockSlack is how far, in seconds, the wall clock may be behind the time
// floor before blue says that its clock has gone back.
const clockSlack = 300

// Kinds of what blue judges, as a refusal records them.
const (
	whatGrant     = "grant"
	whatStatement = "statement"
)

// blueNow is blue's time: the later of its wall clock and its time floor.
func (p *portal) blueNow() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.floor.Now(p.clock)
}

// inForce returns the grant in force, or nil: the grant last accepted counts
// only while blue's time is before its expiry. The handshake gate, the
// request rule and Serving all go through here.
func (p *portal) inForce() *grant.Grant {
	g := p.grant.Load()
	if g == nil || p.blueNow() >= g.Expires {
		return nil
	}
	return g
}

// verifyStatement judges the statement red presents in the handshake and,
// if it is accepted, records it before the tunnel is taken up. An error
// makes tunnel.Dial close the connection.
func (p *portal) verifyStatement(envelope []byte, redKey signed.PublicKey) error {
	p.judge.Lock()
	defer p.judge.Unlock()
	p.mu.Lock()
	held, now := p.mem.Statement, p.floor.Now(p.clock)
	p.mu.Unlock()
	st, next, serial, err := checkStatement(envelope, redKey, p.cfg.AdminKey, p.cfg.TunnelName, held, now)
	if err != nil {
		p.refuse(whatStatement, serial, err)
		return err
	}
	if err := p.remember(func(m *memory) { m.Statement = next }, st.Signed); err != nil {
		p.refuse(whatStatement, serial, errNotRecorded)
		return errNotRecorded
	}
	p.log.Info("statement accepted", "serial", st.Serial)
	return nil
}

// acceptGrant judges a grant's envelope and, if it is accepted, records it
// and only then puts it in force. It returns the grant now in force, or nil
// if the grant was refused and the one in force stays.
func (p *portal) acceptGrant(envelope []byte) *grant.Grant {
	p.judge.Lock()
	defer p.judge.Unlock()
	p.mu.Lock()
	held, now := p.mem.Grant, p.floor.Now(p.clock)
	p.mu.Unlock()
	g, next, serial, err := checkGrant(envelope, p.cfg.AdminKey, p.pub.Portal, p.cfg.TunnelName, held, now)
	if err != nil {
		p.refuse(whatGrant, serial, err)
		return nil
	}
	if err := p.remember(func(m *memory) { m.Grant = next }, g.Signed); err != nil {
		p.refuse(whatGrant, serial, errNotRecorded)
		return nil
	}
	p.grant.Store(g)
	p.log.Info("grant accepted", "serial", g.Serial)
	// The grant is in force only now: report it, and look again at whether
	// a grant is overdue.
	p.nudgeReport()
	p.nudgeChecks()
	return g
}

// remember writes the memory as change leaves it, with the floor raised to
// signed, and only once that is on disk takes it, and the raised floor, as
// blue's own. If the write fails nothing changes. The caller holds judge.
func (p *portal) remember(change func(*memory), signed int64) error {
	p.wmu.Lock()
	p.mu.Lock()
	next := p.mem
	floor := p.floor.Raise(signed, p.clock)
	next.Floor = floor.Value(p.clock)
	p.mu.Unlock()
	change(&next)
	if err := p.save(next); err != nil {
		p.wmu.Unlock()
		return err
	}
	p.mu.Lock()
	p.mem, p.floor = next, floor
	p.mu.Unlock()
	p.wmu.Unlock()
	p.checkClock()
	p.nudgeReport()
	return nil
}

// refuse counts and records a refusal, with a fixed reason chosen from err,
// logs it with the same reason, and raises the alarm. The caller holds
// judge. The count rises even if the record cannot be written; the next
// write carries it.
func (p *portal) refuse(what string, serial int64, err error) {
	why := reason(err)
	p.wmu.Lock()
	p.mu.Lock()
	p.mem.Refused++
	p.mem.LastRefusal = &grant.Refusal{What: what, Serial: max(serial, 0), Reason: why, Time: p.floor.Now(p.clock)}
	p.mem.Floor = p.floor.Value(p.clock)
	next := p.mem
	p.mu.Unlock()
	p.log.Warn(what+" refused", "reason", why)
	if err := p.save(next); err != nil {
		p.log.Warn("refusal not recorded", "reason", "could not be recorded")
	}
	p.wmu.Unlock()
	p.nudgeReport()
	p.alarmEvent(alarmRefused, what)
}

// save writes m to the memory file, through p.write. The caller holds wmu
// from taking m out of p.mem until the write is done, so that no write
// carries less than one made before it.
func (p *portal) save(m memory) error {
	data, err := m.encode()
	if err != nil {
		return err
	}
	return p.write(data)
}

// checkClock warns, and raises the alarm, when the wall clock is well behind
// the time floor: it has been set back, or was wrong when something was
// accepted. Nothing is refused on that account.
func (p *portal) checkClock() {
	p.mu.Lock()
	behind := p.floor.ClockBehind(p.clock, clockSlack)
	p.mu.Unlock()
	if behind {
		p.log.Warn("clock is behind the time floor")
	}
	p.alarmCondition(alarmClockBehind, "", behind)
}

// status returns a copy of the memory as it stands.
func (p *portal) status() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := Status{
		Grant:         p.mem.Grant,
		Statement:     p.mem.Statement,
		Floor:         p.floor.Value(p.clock),
		Refused:       p.mem.Refused,
		Alarms:        p.mem.Alarms,
		Displacements: p.mem.Displacements,
		StateCreated:  p.mem.StateCreated,
	}
	if r := p.mem.LastRefusal; r != nil {
		c := *r
		s.LastRefusal = &c
	}
	return s
}
