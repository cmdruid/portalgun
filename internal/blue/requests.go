package blue

import (
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	pending "github.com/cmdruid/portalgun/internal/request"
)

// requestsFile is the file of the state directory that holds the pending
// requests for names (request.Store's Encode).
const requestsFile = "requests"

// The errors of Register and CancelRequest. Their texts are fixed and hold
// nothing a caller sent.
var (
	// ErrRequestNotAllowed: the caller may not ask for a name: root, the
	// nobody account, blue's own account, or an account whose number has
	// not exactly one entry in the account file.
	ErrRequestNotAllowed = errors.New("blue: this account may not ask for a name")
	// ErrRequestMode: the mode is none of the four, or, for Register,
	// neither open nor link.
	ErrRequestMode = errors.New("blue: the mode cannot be asked for")
	// ErrRequestName: the name is not one label directly under the zone,
	// is reserved, or is already the grant's.
	ErrRequestName = errors.New("blue: that name cannot be asked for on this machine")
	// ErrRequestPort: the port is a privileged one.
	ErrRequestPort = errors.New("blue: that port cannot be asked for")
	// ErrPortNotYours: the caller's socket did not take blue's connection
	// to 127.0.0.1 on the port (another account's did, or nothing did, or
	// none accepted it in time), or blue could not ask the kernel to know.
	ErrPortNotYours = errors.New("blue: another account, or none, takes connections to 127.0.0.1 on that port")
	// ErrNameAskedFor: the name already has a pending request.
	ErrNameAskedFor = errors.New("blue: the name already has a pending request")
	// ErrTooManyRequests: the caller has four pending requests, or the
	// machine sixteen.
	ErrTooManyRequests = errors.New("blue: as many requests are pending as may be")
	// ErrRequestNotSaved: the change could not be saved, and so did not
	// happen.
	ErrRequestNotSaved = errors.New("blue: the request could not be saved")
	// ErrNoSuchRequest: the caller has no pending request for that name;
	// said alike whether there is none or it is another account's.
	ErrNoSuchRequest = errors.New("blue: no such request")
)

// The details of the requests alarm, the word after its kind.
const (
	requestsUnread = "unread" // the requests file could not be read at start; blue started with none
)

// Register records a request by the account numbered caller (as the kernel
// reported it) for name, to be served on port in mode, and returns its
// identifier (SPEC §6, "A name's account"). The request is saved before it
// is returned; one that cannot be saved was not made (ErrRequestNotSaved).
// Refused, in this order:
//
//   - a caller that is root, the nobody account (65534) or blue's own
//     account, or whose number has not exactly one entry in the account
//     file, or whose entry's name appears twice there, or is root or
//     nobody or outside the pattern of an account's name
//     (ErrRequestNotAllowed);
//   - a mode other than open or link (ErrRequestMode);
//   - a name that is not one label directly under the zone of blue's
//     tunnel name, whose label is reserved or is the grant's wildcard
//     label, or that the grant last accepted holds (ErrRequestName); a
//     caller that is the wildcard's account of that grant may also ask for
//     a fixed name, one label directly under the wildcard's label, not
//     reserved and not held (requestable); a name whose first label has an
//     unlisted portal's shape is refused alike, held or not;
//   - a port below 1024 (ErrRequestPort);
//   - a caller that is not the one accepting on the port: blue connects to
//     127.0.0.1 on the port, and the socket at the other end of that
//     connection must be accepted by the caller's process, as for every
//     connection to a port with an owner; a socket listening on another
//     address of the port is not judged (ownedDialer; ErrPortNotYours,
//     also when nothing takes the connection, it is not accepted within a
//     second, or the kernel cannot be asked);
//   - a name with a pending request (ErrNameAskedFor);
//   - a caller with four pending requests, or a machine with sixteen
//     (ErrTooManyRequests).
//
// The port is judged with no lock held; the name is judged again, and the
// request made, under the lock that judges grants, so that no name is
// asked for in the moment a grant that holds it is accepted. A report
// follows at once.
func (b *Blue) Register(caller uint32, name names.Name, port int, mode grant.Mode) (string, error) {
	return b.impl.register(caller, name, port, mode)
}

// CancelRequest withdraws the pending request for name: the caller's own,
// or anyone's if the caller is root or blue's own account. A caller with no
// request for the name is told ErrNoSuchRequest, whether there is none or
// it is another account's. A withdrawal that cannot be saved does not
// happen (ErrRequestNotSaved). A report follows at once.
func (b *Blue) CancelRequest(caller uint32, name names.Name) error {
	return b.impl.cancelRequest(caller, name)
}

// asker returns the account of the caller numbered uid, if it may ask for
// a name: not root, nobody or blue's own account, and named by exactly one
// entry of the account file (accountNamed) with a name that can be a
// name's account.
//
// passwd is the account file as the caller read it (accountFile): nil, when
// it could not be read, holds no account.
func (p *portal) asker(passwd []byte, uid uint32) (grant.Account, bool) {
	if uid == 0 || uid == 65534 || uid == p.selfUID() {
		return grant.Account{}, false
	}
	name, ok := accountNamed(passwd, uid)
	if !ok {
		return grant.Account{}, false
	}
	a := grant.Account{Name: name, UID: uid}
	if !pending.ValidAsker(a) {
		return grant.Account{}, false
	}
	return a, true
}

// requestable reports whether asker may ask for name on this machine: not
// a name whose first label has an unlisted portal's shape (grant.DoorShaped:
// refused alike whether or not the grant holds it, so that nobody learns
// whether such a portal exists, and a chosen name never looks unlisted); one
// label directly under the zone of the tunnel's name, not reserved, not the
// wildcard label of g, and not a name g holds; or, if asker is g's
// wildcard's account by name and number (SPEC §8: only that account may
// ask for a fixed name under it), one label, not reserved, directly under
// the wildcard's label, and not a name g holds (a fixed or random name).
// Nothing deeper, and nothing under another label. g is the grant last
// accepted, or nil.
func requestable(name names.Name, tunnel names.Name, g *grant.Grant, asker grant.Account) bool {
	if grant.DoorShaped(name.String()) {
		return false
	}
	labels := tunnel.Labels()
	if len(labels) < 2 || labels[0] != "tunnel" {
		return false
	}
	zone, err := names.Parse(strings.Join(labels[1:], "."))
	if err != nil {
		return false
	}
	below, ok := name.Below(zone)
	if !ok || names.Reserved(below[0]) {
		return false
	}
	switch len(below) {
	case 1:
		if g != nil && g.Wildcard != "" && g.Wildcard == below[0] {
			return false
		}
	case 2:
		if g == nil || g.Wildcard == "" || below[1] != g.Wildcard ||
			g.WildcardAccount == nil || *g.WildcardAccount != asker {
			return false
		}
	default:
		return false
	}
	if g != nil {
		if _, held := g.Lookup(name); held {
			return false
		}
	}
	return true
}

// requestZone is the zone requestable judges a name against: the tunnel's
// name without its first label, "tunnel", written as names.Parse gives it
// back; empty when the tunnel's name is not "tunnel.<zone>".
func requestZone(tunnel names.Name) string {
	labels := tunnel.Labels()
	if len(labels) < 2 || labels[0] != "tunnel" {
		return ""
	}
	zone, err := names.Parse(strings.Join(labels[1:], "."))
	if err != nil {
		return ""
	}
	return zone.String()
}

// MyRequests returns the pending requests the account numbered caller (as
// the kernel reported it) may see: its own, or all of them for root and
// blue's own account, who may withdraw all (CancelRequest). At most sixteen
// are pending in all, which bounds the answer.
func (b *Blue) MyRequests(caller uint32) []grant.Request {
	return b.impl.myRequests(caller)
}

func (p *portal) myRequests(caller uint32) []grant.Request {
	return visibleRequests(p.requestList(), caller, p.selfUID())
}

// visibleRequests is the requests of all that the caller may see: all of
// them for root and self, the caller's own for any other account. It is a
// pure function; the order of all is kept.
func visibleRequests(all []grant.Request, caller, self uint32) []grant.Request {
	out := []grant.Request{}
	for _, q := range all {
		if caller == 0 || caller == self || q.Account.UID == caller {
			out = append(out, q)
		}
	}
	return out
}

func (p *portal) register(caller uint32, name names.Name, port int, mode grant.Mode) (string, error) {
	return p.ask(caller, AskSpec{Name: name, Port: port, Mode: mode}, true)
}

func (p *portal) cancelRequest(caller uint32, name names.Name) error {
	privileged := caller == 0 || caller == p.selfUID()
	p.rmu.Lock()
	next := p.requests.Clone()
	q, found := next.Cancel(name, caller, privileged)
	var err error
	if found {
		err = p.saveRequestsLocked(next)
		if err == nil {
			p.requests = next
		}
	}
	p.rmu.Unlock()
	if !found {
		p.log.Warn("request not withdrawn", "uid", caller, "name", name.String(), "reason", "no such request")
		return ErrNoSuchRequest
	}
	if err != nil {
		p.log.Warn("request not withdrawn", "uid", caller, "name", name.String(), "reason", "could not be saved")
		return ErrRequestNotSaved
	}
	p.log.Info("request withdrawn", "request", q.ID, "name", q.Name, "uid", caller)
	p.nudgeReport()
	return nil
}

// errRequestsNotSaved is a change to the requests that could not be
// written.
var errRequestsNotSaved = errors.New("blue: the requests could not be saved")

// saveRequestsLocked writes s as the requests file, if it differs from what
// was last saved. The caller holds rmu.
func (p *portal) saveRequestsLocked(s *pending.Store) error {
	data, err := s.Encode()
	if err != nil {
		return errRequestsNotSaved
	}
	h := encodedHash(data)
	if h == p.requestsSaved {
		return nil
	}
	if err := p.write(requestsFile, data); err != nil {
		return errRequestsNotSaved
	}
	p.requestsSaved = h
	return nil
}

// endRequests is an ending change to the requests (a lapse, an arrival):
// f removes what it removes from the store in force, which stays removed
// whether or not it could be saved, since a request grants nothing and one
// brought back by a restart lapses or arrives again. The store is then
// saved if it differs from what was last saved; a save that fails is
// logged once until one succeeds, and tried again by the periodic pass.
func (p *portal) endRequests(f func(s *pending.Store) []grant.Request) []grant.Request {
	p.rmu.Lock()
	gone := f(p.requests)
	err := p.saveRequestsLocked(p.requests)
	logFail := err != nil && !p.requestsFailing
	logBack := err == nil && p.requestsFailing
	p.requestsFailing = err != nil
	p.rmu.Unlock()
	if logFail {
		p.log.Warn("requests not saved", "reason", "could not be saved")
	}
	if logBack {
		p.log.Info("requests saved again")
	}
	if len(gone) > 0 {
		p.nudgeReport()
	}
	return gone
}

// requestsPass removes the requests that have lapsed by blue's time, and
// saves the requests if they differ from what was last saved.
func (p *portal) requestsPass() {
	now := p.timeNow()
	for _, q := range p.endRequests(func(s *pending.Store) []grant.Request { return s.Prune(now) }) {
		p.log.Info("request lapsed", "request", q.ID, "name", q.Name)
	}
}

// heldNames lists every name g holds, of any kind, as requestable refuses
// them: the name of each static and fixed entry, each random name, and the
// wildcard's label as a name directly under the zone.
func heldNames(g *grant.Grant) []names.Name {
	if g == nil {
		return nil
	}
	var out []names.Name
	add := func(s string) {
		// A valid grant's names are valid; Parse again rather than trust it.
		if n, err := names.Parse(s); err == nil {
			out = append(out, n)
		}
	}
	for i := range g.Entries {
		e := &g.Entries[i]
		switch e.Kind {
		case grant.KindStatic, grant.KindFixed:
			add(e.Name)
		case grant.KindRandom:
			for _, r := range e.Names {
				add(r)
			}
		}
	}
	if z := g.Zone(); g.Wildcard != "" && !z.IsZero() {
		add(g.Wildcard + "." + z.String())
	}
	return out
}

// dropGranted removes the requests that g answers: those for every name g
// holds (heldNames), whoever's account its entry names, which have arrived
// or can no longer be asked for; and those whose identifier is on an entry
// of g owned by the account that asked (request.Store.DropGranted). A
// request whose identifier is on an entry another account owns is kept and
// logged, once while it stays pending, with its identifier alone: the admin
// approved it for another account than the asker's, which blue does not
// take as the asker's answer. The caller holds judge.
func (p *portal) dropGranted(g *grant.Grant) {
	held := heldNames(g)
	var byID, foreign []grant.Request
	for _, q := range p.endRequests(func(s *pending.Store) []grant.Request {
		byName := s.Drop(held)
		byID, foreign = s.DropGranted(g)
		return append(byName, byID...)
	}) {
		if q.Name != "" && !slices.ContainsFunc(byID, func(r grant.Request) bool { return r.ID == q.ID }) {
			p.log.Info("request dropped: the grant holds the name", "request", q.ID, "name", q.Name)
			continue
		}
		p.log.Info("request dropped: the grant holds its portal", "request", q.ID)
	}
	p.rmu.Lock()
	var tell []string
	still := map[string]bool{}
	for _, q := range p.requests.List() {
		still[q.ID] = true
	}
	for id := range p.foreignSaid {
		if !still[id] {
			delete(p.foreignSaid, id)
		}
	}
	for _, q := range foreign {
		if !p.foreignSaid[q.ID] {
			if p.foreignSaid == nil {
				p.foreignSaid = map[string]bool{}
			}
			p.foreignSaid[q.ID] = true
			tell = append(tell, q.ID)
		}
	}
	p.rmu.Unlock()
	for _, id := range tell {
		p.log.Warn("request kept: the grant holds its identifier on another account's portal", "request", id)
	}
}

// requestList returns the pending requests as a report holds them.
func (p *portal) requestList() []grant.Request {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	return p.requests.List()
}

// loadRequests reads the requests file at start. A missing file is no
// requests. A file that cannot be read or does not decode is logged, the
// alarm is raised ("requests unread"), and blue starts with none; the file
// is left as it is until the first change that is saved replaces it. Then
// the requests for names the stored grant serves are dropped, and those
// that have lapsed removed.
func (p *portal) loadRequests() {
	s := pending.NewStore()
	b, err := p.cfg.State.Read(requestsFile, pending.MaxState)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		p.log.Warn("the requests file cannot be read; starting with no requests")
		p.alarmRequests(requestsUnread)
	default:
		if d, derr := pending.Decode(b); derr != nil {
			p.log.Warn("the requests file is not valid; starting with no requests")
			p.alarmRequests(requestsUnread)
		} else {
			s = d
		}
	}
	p.rmu.Lock()
	p.requests = s
	if data, err := s.Encode(); err == nil {
		p.requestsSaved = encodedHash(data)
	}
	p.rmu.Unlock()
	p.dropGranted(p.accepted)
	p.requestsPass()
}
