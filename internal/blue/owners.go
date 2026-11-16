package blue

import (
	"context"
	"net/netip"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

// Whose a destination is, as blue's other rules ask it (SPEC §8, "Proposed:
// the owner is checked at every connection"): every forwarded connection asks
// (ownedDialer); the account file is looked at every AccountsEvery for the
// directory of sockets. Nothing is ended or held by what the kernel shows.

// peerOf is Config.PeerOf, or the kernel's own answer.
func (p *portal) peerOf() func(local, remote netip.AddrPort) (Peer, error) {
	if p.cfg.PeerOf != nil {
		return p.cfg.PeerOf
	}
	return kernelPeer(time.Now)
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

// accountsLook reads the account file and judges the directory of sockets
// with it.
func (p *portal) accountsLook() {
	passwd, readable := p.readAccounts()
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
