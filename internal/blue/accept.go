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

// acceptGrant judges a grant's envelope and, if it is accepted, puts it in
// force, recorded if it can be. It returns the grant now in force, or nil if
// the grant was refused and the one in force stays, and whether the grant in
// force changed.
//
// The very grant in force, delivered again, is accepted and costs nothing:
// no write, no log line, no report, and the caller has nothing to do. If it
// is the grant blue remembers but not in force (its stored copy could not
// be read at start), it is recorded and put in force as a new one is.
//
// A grant that passes every check takes effect even when it cannot be saved
// (SPEC §6, "Before phase B is built", item 9, as changed by the owner on
// 2026-11-14): otherwise anyone who fills the filesystem holding blue's
// state would keep in force what the admin took away. What it ends is ended
// in memory, it is put in force, blue raises its lasting alarm ("grant
// unsaved") and the periodic pass records it later (grantPass). Only a
// failed check refuses a grant.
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
	// new grant ends (SPEC §6, "a change to the name ends its links"), and
	// every key not made under its name's entry (SPEC §6, "Proposed for
	// phase K"). The order matters (SPEC §6, "Before phase B is built",
	// item 9): the endings first, each in force in memory at once and saved
	// if it can be, under lmu, then kmu, alone, which come after judge and
	// are let go before rememberGrant takes wmu and mu; only then is the
	// grant put in force, recorded or not; then what the ended sessions had
	// open is closed, with no lock held but judge. So at no instant is a link
	// or key the new grant ends usable under it. Until the grant is in force
	// the old one is, with those links and keys already ended: that fails
	// closed. No link or key is made meanwhile, since newLink and NewKey take
	// judge. Endings not saved are saved by the periodic passes (linksPass,
	// keysPass); a restart before then reads the grant recorded, whose
	// endings at start (endUnservedLinks, endUnservedKeys) end them again if
	// it is this one.
	ended, linksErr := p.endChangedLinks(g)
	keysErr := p.endChangedKeys(g)
	recordErr := p.rememberGrant(g, next, envelope)
	p.closeEnded(ended)
	if linksErr != nil {
		p.log.Warn("links change not saved; it is in force until blue restarts")
		p.alarmLinks(linksUnsaved, "")
	}
	if keysErr != nil {
		p.log.Warn("keys change not saved; it is in force until blue restarts")
		p.alarmKeys(keysUnsaved)
	}
	p.log.Info("grant accepted", "serial", g.Serial)
	if recordErr != nil {
		p.log.Warn(logGrantUnsaved, "serial", g.Serial)
		p.alarmCondition(alarmGrant, grantUnsaved, true, p.clock.Elapsed())
	}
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

// The log lines of a grant in force that is not recorded: when it is
// accepted, when Run ends with it still not recorded, and when it is.
const (
	logGrantUnsaved      = "grant in force not recorded: a restart would bring back the grant recorded before it until red sends this one again"
	logGrantUnsavedFinal = "grant in force not recorded as blue stops: a restart brings back the grant recorded before it until red sends this one again"
	logGrantRecorded     = "grant in force recorded"
)

// unsavedGrant is a grant in force that is not recorded: its envelope and
// its record, to be written by grantPass, and the grant record that the
// files in the state directory hold meanwhile, which every other write of
// the memory carries (persist).
type unsavedGrant struct {
	envelope       []byte
	next           grant.Accepted
	signed         int64
	recorded       grant.Accepted
	recordedSigned int64
}

// rememberGrant writes g's envelope and then the memory recording it, with
// the floor raised for g's signing time, and in one step under mu puts g in
// force, with the memory changed and the floor raised, whether or not the
// writes succeeded. If one failed, g is kept as unsaved (the newest grant
// in force, replacing any earlier one not recorded, whose record is carried
// over) and the error is returned; if both succeeded, nothing is unsaved
// any more. The caller holds judge.
func (p *portal) rememberGrant(g *grant.Grant, next grant.Accepted, envelope []byte) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.mu.Lock()
	m := p.mem
	floor := p.floor.Raise(g.Signed, p.clock)
	p.mu.Unlock()
	m.Grant, m.GrantSigned = next, g.Signed
	err := p.write(grantFile, envelope)
	if err == nil {
		err = p.persistAs(m, floor)
	}
	p.mu.Lock()
	var u *unsavedGrant
	if err != nil {
		u = &unsavedGrant{envelope: envelope, next: next, signed: g.Signed, recorded: p.mem.Grant, recordedSigned: p.mem.GrantSigned}
		if old := p.unsaved; old != nil {
			u.recorded, u.recordedSigned = old.recorded, old.recordedSigned
		}
	}
	p.unsaved = u
	p.mem.Grant, p.mem.GrantSigned = next, g.Signed
	p.floor = floor
	p.grant.Store(g)
	p.accepted = g
	p.mu.Unlock()
	return err
}

// recordGrant writes the grant in force, if it is not recorded: its
// envelope and then the memory as it stands, which records it. It reports
// whether there was one to write, and the error of the writes. It writes
// only the grant in force at this moment, under wmu, which every
// acceptance holds while it puts a grant in force: an older grant is never
// written over a newer record. The caller holds judge, or Run has ended.
func (p *portal) recordGrant() (bool, error) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.mu.Lock()
	u := p.unsaved
	m, floor := p.mem, p.floor
	p.mu.Unlock()
	if u == nil {
		return false, nil
	}
	m.Grant, m.GrantSigned = u.next, u.signed
	if err := p.write(grantFile, u.envelope); err != nil {
		return true, err
	}
	if err := p.persistAs(m, floor); err != nil {
		return true, err
	}
	p.mu.Lock()
	p.unsaved = nil
	p.mu.Unlock()
	return true, nil
}

// grantPass records the grant in force if it is not recorded, beside the
// periodic passes over the links and keys; once it is, the alarm clears and
// the log says so. A failure is not logged: the log said so when the grant
// was accepted, and the lasting alarm says it again.
func (p *portal) grantPass() {
	p.judge.Lock()
	tried, err := p.recordGrant()
	p.judge.Unlock()
	if !tried || err != nil {
		return
	}
	p.log.Info(logGrantRecorded)
	p.alarmCondition(alarmGrant, grantUnsaved, false, p.clock.Elapsed())
	p.nudgeReport()
}

// finalGrant is grantPass as Run ends, once more, logged if it fails.
func (p *portal) finalGrant() {
	tried, err := p.recordGrant()
	if !tried {
		return
	}
	if err != nil {
		p.log.Warn(logGrantUnsavedFinal)
		return
	}
	p.log.Info(logGrantRecorded)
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
// made before it. While the grant in force is not recorded (unsaved), m
// carries the grant record the state directory holds in its place, so that
// the memory file names no grant the grant file may not hold.
func (p *portal) persist(m memory, floor grant.Floor) error {
	if u := p.unsaved; u != nil {
		m.Grant, m.GrantSigned = u.recorded, u.recordedSigned
	}
	return p.persistAs(m, floor)
}

// persistAs is persist with m written as it is: for the record of a grant.
// The caller holds wmu.
func (p *portal) persistAs(m memory, floor grant.Floor) error {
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
