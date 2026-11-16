package blue

import (
	"context"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

// refusalAlarm is the rule of which alarm a refusal of a request to a socket
// raises, by its reason: a socket file of another account's raises "owner
// taken <name>" (byName); a directory of sockets that did not pass and a
// socket file that cannot be looked at raise "owner unknown"; every other
// reason (a socket file of the wrong mode) raises none (kind ""), and is
// only logged. It is a pure function.
func refusalAlarm(reason string) (kind, word string, byName bool) {
	switch reason {
	case sockReasonNotYours:
		return alarmOwner, ownerWordTaken, true
	case sockReasonDir, sockReasonUnread:
		return alarmOwner, ownerWordUnknown, false
	}
	return "", "", false
}

// ownerRefused is what the forwarder does once it has refused a request
// because its socket was not the owner's: it raises the alarm of the reason
// (refusalAlarm), each detail, and for "owner taken" each name, at the
// alarm's own rate.
func (p *portal) ownerRefused(n names.Name, reason string) {
	kind, word, byName := refusalAlarm(reason)
	switch {
	case kind == alarmOwner && byName:
		p.alarmOwnerOf(word, n.String())
	case kind == alarmOwner:
		p.alarmOwnerOf(word, "")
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
