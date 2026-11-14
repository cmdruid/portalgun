package blue

import (
	"github.com/cmdruid/portalgun/internal/clock"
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
//
// The very statement blue holds, delivered again (as every reconnection
// does, and as red may do as often as it likes), is accepted and costs
// nothing: no write, no log line, no report.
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
	if cur := p.stmt.Load(); next == held && cur != nil && cur.Serial == st.Serial {
		return nil
	}
	take := func() { p.stmt.Store(st) }
	if err := p.remember(func(m *memory) { m.Statement = next }, st.Signed, statementFile, envelope, take); err != nil {
		p.refuse(whatStatement, serial, errNotRecorded)
		return errNotRecorded
	}
	p.log.Info("statement accepted", "serial", st.Serial)
	p.checkClock()
	p.nudgeReport()
	return nil
}

// acceptGrant judges a grant's envelope and, if it is accepted, records it
// and only then puts it in force. It returns the grant now in force, or nil
// if the grant was refused and the one in force stays, and whether the
// grant in force changed.
//
// The very grant in force, delivered again, is accepted and costs nothing:
// no write, no log line, no report, and the caller has nothing to do. If it
// is the grant blue remembers but not in force (its stored copy could not
// be read at start), it is recorded and put in force as a new one is.
func (p *portal) acceptGrant(envelope []byte) (*grant.Grant, bool) {
	p.judge.Lock()
	defer p.judge.Unlock()
	p.mu.Lock()
	held, now := p.mem.Grant, p.floor.Now(p.clock)
	p.mu.Unlock()
	g, next, serial, err := checkGrant(envelope, p.cfg.AdminKey, p.pub.Portal, p.cfg.TunnelName, held, now)
	if err != nil {
		p.refuse(whatGrant, serial, err)
		return nil, false
	}
	if cur := p.inForce(); next == held && cur != nil && cur.Serial == g.Serial {
		return cur, false
	}
	// Every link and session not made under its name's link entry in the
	// new grant ends (SPEC §6, "a change to the name ends its links").
	// The order matters (SPEC §6, "Before phase B is built", item 9): the
	// endings are saved first, under lmu alone, which comes after judge and
	// is let go before remember takes wmu and mu; only then is the grant
	// recorded and put in force; then what the ended sessions had open is
	// closed, with no lock held but judge. If the endings cannot be saved,
	// the grant is refused as one that could not be recorded, and the old
	// grant and the links stay. If they were saved and the grant then cannot
	// be recorded, the links stay ended under the old grant: that fails
	// closed. No link is made meanwhile, since newLink takes judge.
	ended, err := p.endChangedLinks(g)
	if err != nil {
		p.log.Warn("grant not accepted: the links it ends could not be saved")
		p.alarmLinks(linksUnsaved, "")
		p.refuse(whatGrant, serial, errNotRecorded)
		return nil, false
	}
	// Every key not made under its name's entry in the new grant ends too
	// (SPEC §6, "Proposed for phase K"), in the same way and order: saved
	// before the grant is in force, under kmu alone, let go before remember.
	// If the endings cannot be saved, the grant is refused as one that could
	// not be recorded, and the old grant and the keys stay (the links ended
	// just now stay ended: that fails closed). A grant then not recorded
	// leaves them ended under the old grant, as for links.
	if err := p.endChangedKeys(g); err != nil {
		p.log.Warn("grant not accepted: the keys it ends could not be saved")
		p.alarmKeys(keysUnsaved)
		p.refuse(whatGrant, serial, errNotRecorded)
		p.closeEnded(ended)
		return nil, false
	}
	change := func(m *memory) { m.Grant, m.GrantSigned = next, g.Signed }
	take := func() { p.grant.Store(g); p.accepted = g }
	if err := p.remember(change, g.Signed, grantFile, envelope, take); err != nil {
		p.refuse(whatGrant, serial, errNotRecorded)
		p.closeEnded(ended)
		return nil, false
	}
	p.closeEnded(ended)
	p.log.Info("grant accepted", "serial", g.Serial)
	// A request for a name the grant now serves has arrived (SPEC §6), under
	// judge, so that none is made for it meanwhile.
	p.dropGranted(g)
	// Every mapping the new grant does not keep ends (SPEC §8): the random
	// name, the wildcard or its account gone, or the port out of the block.
	// The caller closes their connections (applyGrant, sweepConns).
	p.endMappings(g, "the grant no longer allows it")
	p.checkClock()
	// The grant is in force only now: report it, and look again at whether
	// a grant is overdue.
	p.nudgeReport()
	p.nudgeChecks()
	return g, true
}

// remember writes envelope to file and then the memory as change leaves it,
// with the floor raised for something signed at signed (grant.Floor.Raise),
// and only once both are on disk takes the change, the raised floor and,
// through take, the accepted object as blue's own, in one step under mu. If
// a write fails nothing changes. The caller holds judge.
func (p *portal) remember(change func(*memory), signed int64, file string, envelope []byte, take func()) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.mu.Lock()
	next := p.mem
	floor := p.floor.Raise(signed, p.clock)
	p.mu.Unlock()
	change(&next)
	if err := p.write(file, envelope); err != nil {
		return err
	}
	if err := p.persist(next, floor); err != nil {
		return err
	}
	p.mu.Lock()
	change(&p.mem)
	p.floor = floor
	take()
	p.mu.Unlock()
	return nil
}

// refuse counts and records a refusal, with a fixed reason chosen from err,
// logs it with the same reason, and raises the alarm. The caller holds
// judge.
//
// The count rises in memory at once, and the report and the alarm hear of
// every refusal. But the memory file is written, and the refusal logged, at
// most once every RefusalWriteEvery: a red that sends refused grants in a
// stream costs blue one write and one log line in each interval, the line
// saying how many refusals went unlogged before it. What is not yet written
// is written by persistLoop once the interval has passed, by any other write
// of the memory, and when Run ends.
func (p *portal) refuse(what string, serial int64, err error) {
	why := reason(err)
	p.mu.Lock()
	r := clock.Read(p.clock)
	now := r.Elapsed
	p.mem.Refused++
	p.mem.LastRefusal = &grant.Refusal{What: what, Serial: max(serial, 0), Reason: why, Time: p.floor.NowAt(r)}
	due := !p.refusalOutSet || now-p.refusalOut >= p.cfg.refusalWriteEvery()
	unlogged := p.refusalsUnlogged
	if due {
		p.refusalOut, p.refusalOutSet, p.refusalsUnlogged = now, true, 0
	} else {
		p.refusalsUnlogged++
	}
	p.mu.Unlock()
	if due {
		if unlogged > 0 {
			p.log.Warn(what+" refused", "reason", why, "not_logged", unlogged)
		} else {
			p.log.Warn(what+" refused", "reason", why)
		}
		if err := p.flush(); err != nil {
			p.log.Warn("refusal not recorded", "reason", "could not be recorded")
		}
	}
	p.nudgeReport()
	p.alarmEvent(alarmRefused, what)
}

// flushRefusals writes the refusals counted since the memory file was last
// written, and logs how many refusals went unlogged, if the interval since
// the last refusal written or logged has passed, or if final is set (Run is
// ending). A write that fails is tried again the next time.
func (p *portal) flushRefusals(final bool) {
	now := p.clock.Elapsed()
	p.wmu.Lock()
	p.mu.Lock()
	dirty := p.mem.Refused != p.refusedOnDisk
	unlogged := p.refusalsUnlogged
	due := final || !p.refusalOutSet || now-p.refusalOut >= p.cfg.refusalWriteEvery()
	if !due || (!dirty && unlogged == 0) {
		p.mu.Unlock()
		p.wmu.Unlock()
		return
	}
	p.refusalOut, p.refusalOutSet, p.refusalsUnlogged = now, true, 0
	next, floor := p.mem, p.floor
	p.mu.Unlock()
	var err error
	if dirty {
		err = p.persist(next, floor)
	}
	p.wmu.Unlock()
	if unlogged > 0 {
		p.log.Warn("refusals not logged", "count", unlogged)
	}
	if err != nil {
		p.log.Warn("refusal not recorded", "reason", "could not be recorded")
	}
}

// update changes the memory as change says (nothing, if change is nil) and
// writes it, with the time floor's present value. The change is kept even
// if the write fails; the next write carries it.
func (p *portal) update(change func(*memory)) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.mu.Lock()
	if change != nil {
		change(&p.mem)
	}
	next, floor := p.mem, p.floor
	p.mu.Unlock()
	return p.persist(next, floor)
}

// flush writes the memory as it stands, with the time floor's present
// value.
func (p *portal) flush() error {
	return p.update(nil)
}

// persist writes m to the memory file, through p.write, with the value of
// floor at this moment: every write of the memory carries the floor as blue
// has measured it, whoever makes it. The caller holds wmu from taking m out
// of p.mem until the write is done, so that no write carries less than one
// made before it.
func (p *portal) persist(m memory, floor grant.Floor) error {
	m.Floor = floor.Value(p.clock)
	data, err := m.encode()
	if err != nil {
		return err
	}
	if err := p.write(memoryFile, data); err != nil {
		return err
	}
	p.refusedOnDisk = m.Refused
	return nil
}

// checkClock warns, and raises the alarm, when the wall clock is well behind
// the time floor: it has been set back, or was wrong when something was
// accepted. Nothing is refused on that account.
func (p *portal) checkClock() {
	p.mu.Lock()
	r := clock.Read(p.clock)
	behind := p.floor.ClockBehindAt(r, clockSlack)
	p.mu.Unlock()
	if behind {
		p.log.Warn("clock is behind the time floor")
	}
	p.alarmCondition(alarmClockBehind, "", behind, r.Elapsed)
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
