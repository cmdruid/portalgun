package blue

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// ownerState is what one check of a port (portCheck) found of its owner.
type ownerState int

const (
	// ownerHere: the owner's service takes connections on the port.
	ownerHere ownerState = iota
	// ownerNobody: nothing took blue's connection to 127.0.0.1 on the port:
	// the service is down. Nobody else has the port either.
	ownerNobody
	// ownerOther: another account's socket took blue's connection.
	ownerOther
	// ownerUnknown: the machine's sockets could not be read, or blue's
	// connection was never seen in them, or never with an owner (not
	// accepted in time, or root's: portUnaccepted): who has the port is not
	// known. Only another account's number, never 0, is ownerOther.
	ownerUnknown
)

// ownerStateOf reads portCheck's answer. A connection that nothing took is
// told apart from one another account took by the connection itself: a
// connection refused (or not taken in time) means nothing listens; a
// connection taken is found in the kernel's tables, with the number of the
// account whose socket took it (portRule). It is a pure function.
func ownerStateOf(ok bool, reason string) ownerState {
	switch {
	case ok:
		return ownerHere
	case reason == portReasonNoTaker:
		return ownerNobody
	case reason == portReasonNotMine:
		return ownerOther
	}
	return ownerUnknown
}

// ownerVerdict is the rule of the periodic pass for one served name with an
// owner (SPEC §8, "How often a port's owner is checked, for now"), given
// what the check of its port found and, for a mapping, whether the account
// file still gives the recorded number to the recorded name alone
// (accountHeld). A mapping ends when its owner is no longer its recorded
// owner: the account file no longer says so, or another account takes
// connections on its port. A static or fixed name is held (not served) while
// another account takes connections on its port. Whoever cannot be known is
// held, not ended (standing rule 7: when in doubt, refuse; an ending cannot
// be undone). A port nothing listens on is neither: a service that is down
// keeps its name. It is a pure function.
func ownerVerdict(st ownerState, accountHeld, isMapping bool) (end, hold bool) {
	if isMapping && (!accountHeld || st == ownerOther) {
		return true, false
	}
	switch st {
	case ownerOther, ownerUnknown:
		return false, true
	}
	return false, false
}

// ownedPort is a port to check and the account that should own it.
type ownedPort struct {
	port int
	uid  uint32
}

// The pass of the owners (ownersPass): how many connections it opens at
// once, and how long it may take by default.
const (
	ownersWorkers         = 16
	defaultOwnersDeadline = 5 * time.Second
)

// ownersOrder is the order in which the pass checks the ports of ats: as
// given (the grant's names first, then the mappings), but every port in
// slow after every other, so that ports whose openings waited their whole
// time in the last pass cannot keep the others from being checked. It is a
// pure function.
func ownersOrder(ats []ownedPort, slow map[int]bool) []ownedPort {
	out := slices.Clone(ats)
	slices.SortStableFunc(out, func(a, b ownedPort) int {
		switch {
		case !slow[a.port] && slow[b.port]:
			return -1
		case slow[a.port] && !slow[b.port]:
			return 1
		}
		return 0
	})
	return out
}

// ownersPass is the check of every served name's owner that runs every
// OwnersEvery (fifteen seconds by default; ownersLoop): each
// static or fixed name of the grant in force whose entry has an owner
// (grant.Grant.Owner), and each mapping, is checked by connecting to its
// port as register does, each port and owner once, with no lock held but
// omu: the ports side by side and the tables read once for all of them
// (checkPorts), the whole within OwnersDeadline. A port whose check did not
// finish in it counts as an owner not known for this pass, and is logged
// once, as a count. Then, under judge and mmu: a mapping whose owner has
// changed ends and is saved (an ending that cannot be saved still ends,
// and raises the alarm); a name whose port another account has taken is
// held, not served, until a later pass finds its owner back, and raises
// the alarm once as it is held. The connections of what is no longer
// served are closed.
func (p *portal) ownersPass() {
	p.omu.Lock()
	defer p.omu.Unlock()
	g := p.inForce()
	if g == nil {
		// Nothing is served; what a grant put in force later serves is
		// judged by the pass it asks for (applyGrant).
		return
	}
	x := p.extra.Load()
	type item struct {
		name    names.Name
		at      ownedPort
		mapping *mapping
	}
	var items []item
	for i := range g.Entries {
		e := &g.Entries[i]
		if !servedInThisStep(e) {
			continue
		}
		a := g.Owner(e)
		if a == nil {
			continue
		}
		n, err := names.Parse(e.Name)
		if err != nil {
			continue
		}
		items = append(items, item{name: n, at: ownedPort{port: e.Port, uid: a.UID}})
	}
	for _, m := range x.mappedList() {
		if !mappingKept(g, m) {
			continue
		}
		m := m
		items = append(items, item{name: m.name, at: ownedPort{port: m.port, uid: m.owner.UID}, mapping: &m})
	}
	if len(items) == 0 && len(x.heldNames()) == 0 {
		p.judged(g)
		return
	}
	var passwd []byte
	if x != nil && len(x.mapped) > 0 {
		passwd = p.accountFile()
	}
	ats := make([]ownedPort, 0, len(items))
	for _, it := range items {
		ats = append(ats, it.at)
	}
	sockets, dial, wait := p.portPieces()
	deadline := p.cfg.ownersDeadline()
	readCtx, cancelRead := context.WithTimeout(context.Background(), deadline)
	dialCtx, cancelDial := context.WithTimeout(readCtx, deadline/2)
	res, slow := checkPorts(dialCtx, readCtx, dial, sockets, pauseFor(portAcceptPause), wait, ownersWorkers, ownersOrder(ats, p.slowPorts))
	cancelDial()
	cancelRead()
	p.slowPorts = slow
	unfinished := 0
	for _, why := range res {
		if why == portReasonUnfinished {
			unfinished++
		}
	}
	if unfinished > 0 {
		p.log.Warn("owners' pass: checks not finished in time; their names are held for this pass", "ports", unfinished, "checked", len(res))
	}

	held := map[names.Name]bool{}
	taken := map[names.Name]bool{}
	// late holds the names held because their check did not finish: they
	// are logged as a count, above, not one by one.
	late := map[names.Name]bool{}
	// unaccepted holds the names held because blue's connection to their
	// port never had an owner while it waited (portReasonUnaccepted).
	unaccepted := map[names.Name]bool{}
	var ends []mapping
	unknown := false
	for _, it := range items {
		st := ownerStateOf(res[it.at] == "", res[it.at])
		accountHeld := true
		if it.mapping != nil {
			if passwd == nil {
				// The account file could not be read (accountFile logs
				// it): who holds the number is not known, which holds the
				// name and ends nothing.
				st = ownerUnknown
			} else {
				accountHeld = accountHolds(passwd, it.mapping.owner.Name, it.mapping.owner.UID)
			}
		}
		end, hold := ownerVerdict(st, accountHeld, it.mapping != nil)
		switch {
		case end:
			ends = append(ends, *it.mapping)
		case hold:
			held[it.name] = true
			taken[it.name] = st == ownerOther
			late[it.name] = res[it.at] == portReasonUnfinished
			unaccepted[it.name] = res[it.at] == portReasonUnaccepted && st == ownerUnknown
			unknown = unknown || st == ownerUnknown
		}
	}

	p.judge.Lock()
	p.mmu.Lock()
	cur := p.extra.Load()
	next := cur.clone()
	var gone []mapping
	for _, m := range ends {
		// Only the very mapping that was checked: one made again meanwhile
		// is judged by the next pass.
		if was, ok := next.mapped[m.name]; ok && was == m {
			delete(next.mapped, m.name)
			gone = append(gone, m)
		}
	}
	next.held = held
	// What this pass judged is served from now on, if it is not held; a
	// mapping made meanwhile was judged by map itself. A grant put in force
	// meanwhile was not judged: the next pass, asked for at once, does.
	again := cur.unjudged && p.inForce() != g
	next.unjudged = again
	var newly []names.Name
	for n := range held {
		if !cur.held[n] {
			newly = append(newly, n)
		}
	}
	var back []names.Name
	for n := range cur.held {
		if !held[n] {
			back = append(back, n)
		}
	}
	changed := len(gone) > 0 || len(newly) > 0 || len(back) > 0 || cur.unjudged != next.unjudged
	var err error
	if changed {
		p.extra.Store(next)
	}
	if len(gone) > 0 {
		err = p.saveMappingsLocked(next)
	}
	p.mmu.Unlock()
	p.judge.Unlock()

	for _, m := range gone {
		p.log.Warn("mapping ended", "name", m.name.String(), "port", m.port, "reason", "its owner changed", "saved", err == nil)
		p.alarmOwnerOf(ownerWordTaken, m.name.String())
	}
	if err != nil {
		p.log.Warn("mappings not saved", "reason", "could not be saved")
		p.alarmMappings(mappingsUnsaved)
	}
	for _, n := range newly {
		if taken[n] {
			p.log.Warn("name not served: another account takes connections on its port", "name", n.String())
			p.alarmOwnerOf(ownerWordTaken, n.String())
		} else if unaccepted[n] {
			p.log.Warn("name not served: the connection to its port was not taken by an account in time", "name", n.String())
		} else if !late[n] {
			p.log.Warn("name not served: the machine's sockets cannot be read to know who takes connections on its port", "name", n.String())
		}
	}
	if unknown && len(newly) > 0 {
		p.alarmOwnerOf(ownerWordUnknown, "")
	}
	for _, n := range back {
		p.log.Info("name served again: its owner takes connections on its port", "name", n.String())
	}
	if changed {
		p.sweepConns()
		p.nudgeReport()
	}
	if again {
		p.nudgeOwners()
	}
}

// judged records that an owners' pass over g has ended in this run with
// nothing to judge (serveExtra.unjudged), unless another grant was put in
// force meanwhile: then the next pass is asked for at once.
func (p *portal) judged(g *grant.Grant) {
	p.judge.Lock()
	p.mmu.Lock()
	again := false
	if cur := p.extra.Load(); cur != nil && cur.unjudged {
		if again = p.inForce() != g; !again {
			next := cur.clone()
			next.unjudged = false
			p.extra.Store(next)
		}
	}
	p.mmu.Unlock()
	p.judge.Unlock()
	if again {
		p.nudgeOwners()
	}
}

// nudgeOwners asks the owners' loop for a pass now, if one is not already
// asked for.
func (p *portal) nudgeOwners() {
	select {
	case p.ownersNudge <- struct{}{}:
	default:
	}
}

// heldNames lists the names held, in no order.
func (x *serveExtra) heldNames() []names.Name {
	if x == nil {
		return nil
	}
	return slices.Collect(maps.Keys(x.held))
}

// ownerOf is the owner of a served name, for the report: the entry's owner
// (grant.Grant.Owner) for a static or fixed name, the mapping's for a random
// one.
func ownerOf(g *grant.Grant, d dest, x *serveExtra, n names.Name) *uint32 {
	if d.e != nil && d.e.Kind == grant.KindRandom {
		if x != nil {
			if m, ok := x.mapped[n]; ok {
				uid := m.owner.UID
				return &uid
			}
		}
		return nil
	}
	if a := g.Owner(d.e); a != nil {
		uid := a.UID
		return &uid
	}
	return nil
}
