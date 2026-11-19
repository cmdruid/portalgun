package blue

import (
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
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
// if it is accepted, takes it as held, recorded if it can be, before the
// tunnel is taken up. An error makes tunnel.Dial close the connection: only
// a failed check gives one.
//
// A statement that passes every check is held even when it cannot be
// recorded (SPEC §6, "Before phase B is built", item 9, as changed by the
// owner on 2026-11-14), as a grant is: refusing it would close every tunnel
// a full disk meets, and so keep out the grant that ends what the admin took
// away. Blue raises the lasting alarm ("memory unsaved"), and the periodic
// pass records it later (recordPass).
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
	recordErr := p.rememberStatement(st, next, envelope)
	p.log.Info("statement accepted", "serial", st.Serial)
	if recordErr != nil {
		p.log.Warn(logStatementUnsaved, "serial", st.Serial)
		p.alarmCondition(alarmMemory, memoryUnsaved, true, p.clock.Elapsed())
	}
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
// in memory, it is put in force, blue raises its lasting alarm ("memory
// unsaved") and the periodic pass records it later (recordPass). Only a
// failed check refuses a grant.
func (p *portal) acceptGrant(envelope []byte) (*grant.Grant, bool) {
	p.judge.Lock()
	defer p.judge.Unlock()
	p.mu.Lock()
	held, now := p.mem.Grant, p.floor.Now(p.clock)
	p.mu.Unlock()
	g, next, serial, err := checkGrant(envelope, p.cfg.AdminKey, p.pub.Portal, p.cfg.TunnelName, held, now, p.cfg.AllowPorts)
	if err != nil {
		p.refuse(whatGrant, serial, err)
		return nil, false
	}
	if cur := p.inForce(); next == held && cur != nil && cur.Serial == g.Serial {
		return cur, false
	}
	// Every session the new grant does not keep ends (SPEC §6, "Proposed
	// for phase N": its link no longer listed under its name, or the name
	// gone or leading elsewhere). The grant is recorded if it can be, and
	// then put in force and the endings made in one step under mu and lmu
	// (rememberGrant): a confirmation judges its link under lmu against the
	// grant in force (confirmLink), and a request looks its session up under
	// lmu, so at no instant is a session the new grant ends usable under it,
	// and none is made under the grant before it once it is in force. The
	// endings are then saved if they can be, and what the ended sessions had
	// open is closed, with no lock held but judge. Keys need nothing: each
	// request's key is looked up in the grant in force, and those in flight
	// are cut by cutCredentials (applyGrant). Endings not saved are saved by
	// the periodic pass (linksPass); a restart before then reads the grant
	// recorded, whose endings at start (endUnservedLinks) end them again if
	// it is this one.
	ended, recordErr := p.rememberGrant(g, next, envelope)
	p.lmu.Lock()
	linksErr := p.saveLinksLocked()
	p.lmu.Unlock()
	p.forgetPages()
	p.closeEnded(ended)
	if linksErr != nil {
		p.log.Warn("links change not saved; it is in force until blue restarts")
		p.alarmLinks(linksUnsaved, "")
	}
	p.log.Info("grant accepted", "serial", g.Serial)
	if recordErr != nil {
		p.log.Warn(logGrantUnsaved, "serial", g.Serial)
		p.alarmCondition(alarmMemory, memoryUnsaved, true, p.clock.Elapsed())
	}
	p.checkClock()
	// The grant is in force only now: report it, and look again at whether
	// a grant is overdue.
	p.nudgeReport()
	p.nudgeChecks()
	return g, true
}

// The log lines of what blue holds that is not recorded: a grant in force
// or a statement held when it is accepted, either when Run ends with it
// still not recorded, and both once they are.
const (
	logGrantUnsaved     = "grant in force not recorded: a restart would bring back the grant recorded before it until red sends this one again"
	logStatementUnsaved = "statement held not recorded: a restart would bring back the statement recorded before it until red presents this one again"
	logUnsavedFinal     = "what blue holds is not recorded as blue stops: a restart brings back what was recorded before it until red sends it again"
	logRecorded         = "what blue holds is recorded"
)

// unsavedRecord is a grant in force, or a statement held, that is not
// recorded: its envelope and its record, to be written by recordPass, and
// the record that the files in the state directory hold meanwhile, which
// every other write of the memory carries (persist). signed and
// recordedSigned are the grant's signing times; a statement has none in the
// memory.
type unsavedRecord struct {
	envelope       []byte
	next           grant.Accepted
	signed         int64
	recorded       grant.Accepted
	recordedSigned int64
}

// unsavedAfter is the record of something accepted at next (signed at
// signed) whose writes failed, while recorded and recordedSigned are what
// the memory holds and old the earlier one not recorded, if any: the files
// still hold what old says they hold, else what the memory held.
func unsavedAfter(old *unsavedRecord, envelope []byte, next grant.Accepted, signed int64, recorded grant.Accepted, recordedSigned int64) *unsavedRecord {
	u := &unsavedRecord{envelope: envelope, next: next, signed: signed, recorded: recorded, recordedSigned: recordedSigned}
	if old != nil {
		u.recorded, u.recordedSigned = old.recorded, old.recordedSigned
	}
	return u
}

// recordable is m as the memory file may hold it: while the grant in force
// or the statement held is not recorded, with the record the files in the
// state directory hold in its place. The caller holds wmu or mu.
func (p *portal) recordable(m memory) memory {
	if u := p.unsaved; u != nil {
		m.Grant, m.GrantSigned = u.recorded, u.recordedSigned
	}
	if u := p.unsavedStmt; u != nil {
		m.Statement = u.recorded
	}
	return m
}

// rememberGrant writes g's envelope and then the memory recording it, with
// the floor raised for g's signing time, and in one step under mu and lmu
// puts g in force, with the memory changed and the floor raised, whether or
// not the writes succeeded, ends every session g does not keep
// (link.Store.EndOthers: its name is not a link name of g, leads elsewhere,
// or no longer lists its link) and gives the links the links_from it set. It
// returns the sessions it ended, in force at once and not yet saved. If a
// write failed, g is kept as unsaved (the newest grant in force, replacing
// any earlier one not recorded, whose record is carried over) and the error
// is returned; if both succeeded, the grant is not unsaved any more. The
// caller holds judge.
func (p *portal) rememberGrant(g *grant.Grant, next grant.Accepted, envelope []byte) ([]link.ID, error) {
	idx := indexOf(g)
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.mu.Lock()
	m := p.recordable(p.mem)
	floor := p.floor.Raise(g.Signed, p.clock)
	linksFrom, linksLost := p.mem.LinksFrom, p.mem.LinksLost
	p.mu.Unlock()
	if linksLost {
		// The record of spent uses was lost before any grant was recorded:
		// every link this grant lists is refused (SPEC §6, "Proposed for
		// phase N", N-30).
		linksFrom, linksLost = max(linksFrom, g.Serial+1), false
	}
	m.Grant, m.GrantSigned = next, g.Signed
	m.LinksFrom, m.LinksLost = linksFrom, linksLost
	err := p.write(grantFile, envelope)
	if err == nil {
		err = p.persistAs(m, floor)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var u *unsavedRecord
	if err != nil {
		u = unsavedAfter(p.unsaved, envelope, next, g.Signed, p.mem.Grant, p.mem.GrantSigned)
	}
	p.unsaved = u
	p.mem.Grant, p.mem.GrantSigned = next, g.Signed
	p.mem.LinksFrom, p.mem.LinksLost = linksFrom, linksLost
	p.floor = floor
	p.lmu.Lock()
	ended := p.links.EndOthers(idx.served)
	p.links.RaiseLinksFrom(linksFrom)
	p.creds.Store(idx)
	p.grant.Store(g)
	p.accepted = g
	p.lmu.Unlock()
	return ended, err
}

// rememberStatement is rememberGrant for a statement: written if it can be,
// held in any case, kept as unsaved if a write failed. The caller holds
// judge.
func (p *portal) rememberStatement(st *grant.Statement, next grant.Accepted, envelope []byte) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.mu.Lock()
	m := p.recordable(p.mem)
	floor := p.floor.Raise(st.Signed, p.clock)
	p.mu.Unlock()
	m.Statement = next
	err := p.write(statementFile, envelope)
	if err == nil {
		err = p.persistAs(m, floor)
	}
	p.mu.Lock()
	var u *unsavedRecord
	if err != nil {
		u = unsavedAfter(p.unsavedStmt, envelope, next, 0, p.mem.Statement, 0)
	}
	p.unsavedStmt = u
	p.mem.Statement = next
	p.floor = floor
	p.stmt.Store(st)
	p.mu.Unlock()
	return err
}

// recordUnsaved writes the grant in force and the statement held, those of
// them not recorded: their envelopes and then the memory as it stands,
// which records both. It reports whether there was anything to write, and
// the error of the writes. It writes only what is in force at this moment,
// under wmu, which every acceptance holds while it takes what it accepted:
// an older grant or statement is never written over a newer record. The
// caller holds judge, or Run has ended.
func (p *portal) recordUnsaved() (bool, error) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.mu.Lock()
	ug, us := p.unsaved, p.unsavedStmt
	m, floor := p.mem, p.floor
	p.mu.Unlock()
	if ug == nil && us == nil {
		return false, nil
	}
	if us != nil {
		if err := p.write(statementFile, us.envelope); err != nil {
			return true, err
		}
		m.Statement = us.next
	}
	if ug != nil {
		if err := p.write(grantFile, ug.envelope); err != nil {
			return true, err
		}
		m.Grant, m.GrantSigned = ug.next, ug.signed
	}
	if err := p.persistAs(m, floor); err != nil {
		return true, err
	}
	p.mu.Lock()
	p.unsaved, p.unsavedStmt = nil, nil
	p.mu.Unlock()
	return true, nil
}

// recordPass records the grant in force and the statement held, if either
// is not recorded, beside the periodic passes over the links and keys; once
// they are, the alarm clears and the log says so. A failure is not logged:
// the log said so at the acceptance, and the lasting alarm says it again.
func (p *portal) recordPass() {
	p.judge.Lock()
	tried, err := p.recordUnsaved()
	p.judge.Unlock()
	if !tried || err != nil {
		return
	}
	p.log.Info(logRecorded)
	p.alarmCondition(alarmMemory, memoryUnsaved, false, p.clock.Elapsed())
	p.nudgeReport()
}

// finalRecord is recordPass as Run ends, once more, logged if it fails.
func (p *portal) finalRecord() {
	tried, err := p.recordUnsaved()
	if !tried {
		return
	}
	if err != nil {
		p.log.Warn(logUnsavedFinal)
		return
	}
	p.log.Info(logRecorded)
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
// made before it. While the grant in force or the statement held is not
// recorded, m carries the record the state directory holds in its place
// (recordable), so that the memory file names nothing its envelope's file
// may not hold.
func (p *portal) persist(m memory, floor grant.Floor) error {
	return p.persistAs(p.recordable(m), floor)
}

// persistAs is persist with m written as it is: for the record of what was
// accepted.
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
