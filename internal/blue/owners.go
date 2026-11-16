package blue

import (
	"context"
	"errors"
	"github.com/cmdruid/portalgun/internal/names"
	"net/netip"
	"time"
)

// Whose a destination is, as blue's other rules ask it (SPEC §8, "Proposed:
// the owner is checked at every connection"): map asks the
// question every forwarded connection asks (ownedDialer), on a connection
// opened for the purpose; the account file is looked at every
// AccountsEvery for the mappings' accounts. Nothing is ended or held by
// what the kernel shows.

// peerOf is Config.PeerOf, or the kernel's own answer.
func (p *portal) peerOf() func(local, remote netip.AddrPort) (Peer, error) {
	if p.cfg.PeerOf != nil {
		return p.cfg.PeerOf
	}
	return kernelPeer(time.Now)
}

// checkDialer is the ownedDialer of register and map: Config.DialPort (or a
// real connection), the kernel's answer, and the machine's clock, which the
// data path's limits run on too; the opening within PortWait.
func (p *portal) checkDialer() ownedDialer {
	dial := p.cfg.DialPort
	if dial == nil {
		dial = dialLoopback
	}
	return ownedDialer{dial: dial, peerOf: p.peerOf(), now: time.Now, after: machineAfter, connectWait: p.cfg.PortWait}
}

// ErrPortNotYours: the caller's socket did not take blue's connection to
// 127.0.0.1 on the port (another account's did, or nothing did, or none
// accepted it in time), or blue could not ask the kernel to know.
var ErrPortNotYours = errors.New("blue: another account, or none, takes connections to 127.0.0.1 on that port")

// portYours is the rule of who may map a random name to a port (SPEC §6,
// "A name's account"): blue connects to
// 127.0.0.1 on the port and the other end of that connection must be
// accepted by asker's process (ownedDialer.open). The connection is closed
// having carried nothing. It returns true, or false and the reason.
func (p *portal) portYours(port int, asker uint32) (bool, string) {
	c, why := p.checkDialer().open(context.Background(), port, asker, true)
	if c == nil {
		return false, why
	}
	c.Close()
	return true, ""
}

// refusalAlarm is the rule of which alarm a refusal of a request whose
// connection was not the owner's raises, by its reason: another account's
// acceptance, or a socket file of another account's, raises "owner taken
// <name>" (byName); a kernel that cannot be asked, a directory of sockets
// that did not pass and a socket file that cannot be looked at raise "owner
// unknown"; a kernel too slow to answer about a socket raises "kernel
// slow"; every other reason (a service that did not accept in time, or
// closed its end, a socket file of the wrong mode) raises none (kind ""),
// and is only logged. It is a pure function.
func refusalAlarm(reason string) (kind, word string, byName bool) {
	switch reason {
	case ownedReasonNotYours, sockReasonNotYours:
		return alarmOwner, ownerWordTaken, true
	case ownedReasonUnasked, sockReasonDir, sockReasonUnread:
		return alarmOwner, ownerWordUnknown, false
	case ownedReasonKernelSlow:
		return alarmKernel, kernelSlow, false
	}
	return "", "", false
}

// ownerRefused is what the forwarder does once it has refused a request
// because its connection was not the owner's: it raises the alarm of the
// reason (refusalAlarm), each detail, and for "owner taken" each name, at
// the alarm's own rate.
func (p *portal) ownerRefused(n names.Name, reason string) {
	kind, word, byName := refusalAlarm(reason)
	switch {
	case kind == alarmOwner && byName:
		p.alarmOwnerOf(word, n.String())
	case kind == alarmOwner:
		p.alarmOwnerOf(word, "")
	case kind != "":
		p.alarmEventAs(kind+" "+word, kind, word)
	}
}

// accountsEvery is Config.AccountsEvery, with its default.
func (c Config) accountsEvery() time.Duration {
	return orDefault(c.AccountsEvery, defaultLinksEvery)
}

// accountsLoop looks at the account file every AccountsEvery until ctx
// ends (accountsLook). Run looks once before it serves anything, and
// starts this loop after.
func (p *portal) accountsLoop(ctx context.Context) {
	t := time.NewTicker(p.cfg.accountsEvery())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		p.accountsLook()
	}
}

// accountsLook reads the account file for the mappings (SPEC §8: a mapping
// records its owner by name and number and is dropped when either
// changes). A mapping whose account the file no longer gives its number to
// alone (accountHolds) ends, is saved (an ending that cannot be saved still
// ends, and raises the alarm), raises "owner taken <name>", and its
// connections are closed. A file that cannot be read ends nothing: while it
// cannot, no random name is served (serveExtra.accountsUnread), and "owner
// unknown" is raised if a name is mapped.
func (p *portal) accountsLook() {
	passwd, readable := p.readAccounts()
	p.judge.Lock()
	p.mmu.Lock()
	cur := p.extra.Load()
	next := cur.clone()
	next.accountsUnread = !readable
	var gone []mapping
	if readable {
		for _, m := range cur.mappedList() {
			if !accountHolds(passwd, m.owner.Name, m.owner.UID) {
				delete(next.mapped, m.name)
				gone = append(gone, m)
			}
		}
	}
	changed := len(gone) > 0 || cur == nil || cur.accountsUnread != next.accountsUnread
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
		p.log.Warn("mapping ended", "name", m.name.String(), "port", m.port, "reason", "its account changed", "saved", err == nil)
		p.alarmOwnerOf(ownerWordTaken, m.name.String())
	}
	if err != nil {
		p.log.Warn("mappings not saved", "reason", "could not be saved")
		p.alarmMappings(mappingsUnsaved)
	}
	if !readable && len(next.mapped) > 0 {
		if cur == nil || !cur.accountsUnread {
			p.log.Warn("random names not served: the account file cannot be read", "mapped", len(next.mapped))
		}
		p.alarmOwnerOf(ownerWordUnknown, "")
	}
	if readable && cur != nil && cur.accountsUnread && len(next.mapped) > 0 {
		p.log.Info("random names served: the account file is read")
	}
	if changed {
		p.sweepConns()
		p.nudgeReport()
	}
	// The directory of sockets is judged with the same reading of the
	// account file, as often.
	p.socketsLook(passwd, readable)
}

// ownerOf is the owner of a served name, for the report: the one its
// destination carries (view.lookup).
func ownerOf(d dest) *uint32 {
	if !d.owned {
		return nil
	}
	uid := d.owner
	return &uid
}

// connOwnerDialer is the forwarder's ownedDialer: a real connection, the
// kernel's answer (peerOf), and the data path's clock.
func connOwnerDialer(peerOf func(local, remote netip.AddrPort) (Peer, error), now func() time.Time, after afterFunc) ownedDialer {
	return ownedDialer{dial: dialLoopback, peerOf: peerOf, now: now, after: after}
}
