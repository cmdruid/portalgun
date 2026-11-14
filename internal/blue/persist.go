package blue

import (
	"context"
	"time"
)

// The defaults of Config.FloorEvery, Config.RefusalWriteEvery and
// Config.LinksEvery.
const (
	defaultFloorEvery        = time.Minute
	defaultRefusalWriteEvery = 5 * time.Second
	defaultLinksEvery        = 15 * time.Second
)

// linksFailLogEvery is the least time between two log lines for a periodic
// save of the links that keeps failing.
const linksFailLogEvery = 5 * time.Minute

func (c Config) floorEvery() time.Duration {
	return orDefault(c.FloorEvery, defaultFloorEvery)
}

func (c Config) linksEvery() time.Duration {
	return orDefault(c.LinksEvery, defaultLinksEvery)
}

func (c Config) ownersEvery() time.Duration {
	return orDefault(c.OwnersEvery, defaultLinksEvery)
}

func (c Config) ownersDeadline() time.Duration {
	return orDefault(c.OwnersDeadline, defaultOwnersDeadline)
}

// ownersLoop is the check of every served name's owner, for the whole of
// Run, every OwnersEvery until ctx ends (ownersPass: SPEC §8, "How often a
// port's owner is checked, for now": in the pass that runs every fifteen
// seconds). The first pass runs at once as Run starts: until one has ended,
// nothing with an owner is served (serveExtra.unjudged), so that what was
// restored from the state directory is judged against the machine as it is
// now before it is served (a review of phase C). A pass asked for
// (nudgeOwners) runs at once too.
func (p *portal) ownersLoop(ctx context.Context) {
	t := time.NewTicker(p.cfg.ownersEvery())
	defer t.Stop()
	for {
		p.ownersPass()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-p.ownersNudge:
		}
	}
}

// linksLoop is the periodic pass over the links, for the whole of Run, every
// LinksEvery until ctx ends (linksPass), with the requests'
// (requestsPass).
func (p *portal) linksLoop(ctx context.Context) {
	t := time.NewTicker(p.cfg.linksEvery())
	defer t.Stop()
	var failing linksSaveFailures
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		failing.note(p, p.linksPass())
		p.requestsPass()
	}
}

// linksPass removes the links and sessions that are no longer live at blue's
// time (link.Store.Prune), and those not made under their name's entry in
// the grant last accepted (linkEntries), closes at once every connection
// that carried a request of a session it ended, and saves the store if it
// differs from what was last saved: a prune, or a session's activity
// (SPEC §6: last activity is saved at least once a minute). It returns the
// save's error. It holds judge, so that the grant last accepted does not
// change under it.
//
// Before it judges, it sets the last activity of every session with a
// request in flight to now (the owner's decision of 2026-11-12: an open
// WebSocket or an answer still in flight is the session's activity), so a
// session in use is never pruned as idle, while its own lifetime still ends
// it. The sessions are read under fmu, which is let go before lmu is taken
// (fmu is never taken while lmu is held). The touch and the judgement are
// in one hold of lmu at the same now, so no pass can find idle a session
// that had something in flight when it began; a forward records its end as
// activity before it is forgotten (holdForward), so one that returns
// meanwhile is either still read here or already recorded.
//
// Between passes (every LinksEvery, fifteen seconds by default) nothing
// moves an in-flight session's activity. With an idle timeout shorter than
// that interval (it may be as short as a second) such a session can look
// idle to a new request between two passes, which is then refused as
// having no session, while what it has in flight stays open; the next pass
// makes it live again. It is never ended for idleness while something of it
// is in flight, since only this pass ends a session for idleness.
func (p *portal) linksPass() error {
	p.judge.Lock()
	defer p.judge.Unlock()
	keep := linkEntries(p.accepted)
	now := p.timeNow()
	busy := p.sessionsInFlight()
	p.lmu.Lock()
	for _, id := range busy {
		p.links.Touch(id, now)
	}
	ended := p.links.Prune(now)
	other, gone := p.links.EndOthers(keep)
	p.forgetPagesLocked()
	err := p.saveLinksLocked()
	p.lmu.Unlock()
	for _, id := range ended {
		p.log.Info("session ended", "session", string(id), "reason", "expired or idle")
	}
	for _, n := range gone {
		p.log.Info("links ended: the name's entry changed", "name", n.String())
	}
	ended = append(ended, other...)
	if len(ended) > 0 {
		p.closeSessions(ended, nil)
	}
	return err
}

// linksSaveFailures keeps the periodic pass from logging a save that keeps
// failing on every pass: it is logged once, and then again only after a save
// has succeeded or linksFailLogEvery has passed (measured time). Each
// failure raises the alarm, whose own rule keeps it from being raised more
// than once an hour.
type linksSaveFailures struct {
	failing bool
	logged  time.Duration
}

func (f *linksSaveFailures) note(p *portal, err error) {
	if err == nil {
		if f.failing {
			p.log.Info("links saved again")
		}
		f.failing = false
		return
	}
	now := p.clock.Elapsed()
	if !f.failing || now-f.logged >= linksFailLogEvery {
		p.log.Warn("links not saved", "reason", "could not be saved")
		f.logged = now
	}
	f.failing = true
	p.alarmLinks(linksUnsaved, "")
}

// finalLinks saves the links as Run ends, if they differ from what was last
// saved.
func (p *portal) finalLinks() {
	p.lmu.Lock()
	err := p.saveLinksLocked()
	p.lmu.Unlock()
	if err != nil {
		p.log.Warn("links not saved", "reason", "could not be saved")
	}
}

func (c Config) refusalWriteEvery() time.Duration {
	return orDefault(c.RefusalWriteEvery, defaultRefusalWriteEvery)
}

// persistLoop writes the memory, for the whole of Run, until ctx ends: every
// FloorEvery, so that the time floor's value on disk is never much behind
// the time blue has measured (SPEC §4), and every RefusalWriteEvery, the
// refusals not yet written (refuse). A write that fails is logged with a
// fixed line and tried again at the next tick; it stops nothing.
func (p *portal) persistLoop(ctx context.Context) {
	floor := time.NewTicker(p.cfg.floorEvery())
	defer floor.Stop()
	refusals := time.NewTicker(p.cfg.refusalWriteEvery())
	defer refusals.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-floor.C:
			p.writeFloor()
		case <-refusals.C:
			p.flushRefusals(false)
		}
	}
}

// writeFloor writes the memory with the time floor's present value.
func (p *portal) writeFloor() {
	if err := p.flush(); err != nil {
		p.log.Warn("time floor not recorded", "reason", "could not be recorded")
	}
}

// finalWrite is the last write of Run: the refusals not yet written or
// logged, and the time floor as measured.
func (p *portal) finalWrite() {
	p.mu.Lock()
	unlogged := p.refusalsUnlogged
	p.refusalsUnlogged = 0
	p.mu.Unlock()
	if unlogged > 0 {
		p.log.Warn("refusals not logged", "count", unlogged)
	}
	p.writeFloor()
}
