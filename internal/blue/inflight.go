package blue

import (
	"context"
	"errors"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
)

// errSessionEnded is the cause with which a forwarded request is cancelled
// when its session ends.
var errSessionEnded = errors.New("blue: the request's session ended")

// forwardHold is one forwarded request of a session, in flight.
type forwardHold struct {
	cancel context.CancelCauseFunc
}

// holdForward records that a request of session id is being forwarded,
// with cancel ending it, and returns the function that forgets it, which
// the handler calls when the forward has returned. Taken under fmu alone.
//
// The moment a forward returns is the session's activity (the owner's
// decision of 2026-11-12: an open WebSocket or an answer in flight is not
// idle), so that once nothing of the session is in flight its idle timeout
// runs from then, not from when the request arrived. The forget function
// records it, with blue's time under lmu, before it forgets the forward
// under fmu: the periodic pass (linksPass) then either still finds the
// forward in flight or finds the activity recorded, and never judges the
// session idle in between. A session already ended is not brought back
// (link.Store.Touch finds none).
func (p *portal) holdForward(id link.ID, cancel context.CancelCauseFunc) func() {
	h := &forwardHold{cancel: cancel}
	p.fmu.Lock()
	m := p.forwards[id]
	if m == nil {
		m = make(map[*forwardHold]struct{})
		p.forwards[id] = m
	}
	m[h] = struct{}{}
	p.fmu.Unlock()
	return func() {
		now := p.timeNow()
		p.lmu.Lock()
		p.links.Touch(id, now)
		p.lmu.Unlock()
		p.fmu.Lock()
		if m := p.forwards[id]; m != nil {
			delete(m, h)
			if len(m) == 0 {
				delete(p.forwards, id)
			}
		}
		p.fmu.Unlock()
	}
}

// sessionsInFlight returns the sessions that have a forwarded request in
// flight: an open WebSocket, a streamed answer, a request the service has
// not yet answered. Taken under fmu alone, which is let go before it
// returns.
func (p *portal) sessionsInFlight() []link.ID {
	p.fmu.Lock()
	defer p.fmu.Unlock()
	ids := make([]link.ID, 0, len(p.forwards))
	for id := range p.forwards {
		ids = append(ids, id)
	}
	return ids
}

// cancelForwards cancels every forwarded request in flight of a session in
// ended, on whatever connection it is (SPEC §6: ending a session closes
// what it had open, at once). The proxy then ends what each was doing: a
// streamed answer is cut off (its HTTP/2 stream reset, its HTTP/1.1
// connection closed), a request still waiting for its answer gets none
// (forwarder.failed), and a WebSocket is closed on both sides. The cancel
// functions are called with fmu let go.
func (p *portal) cancelForwards(ended []link.ID) {
	var hs []*forwardHold
	p.fmu.Lock()
	for _, id := range ended {
		for h := range p.forwards[id] {
			hs = append(hs, h)
		}
		delete(p.forwards, id)
	}
	p.fmu.Unlock()
	for _, h := range hs {
		h.cancel(errSessionEnded)
	}
	if len(hs) > 0 {
		p.log.Info("requests ended: their session ended", "count", len(hs))
	}
}

// errCredentialsEnded is the cause with which a forwarded request is
// cancelled when the credential it came with can no longer be used, though
// nothing ended it: blue's time has reached the credentials_until of the
// grant in force, or the request's key is no longer listed or has expired.
var errCredentialsEnded = errors.New("blue: the request's credential can no longer be used")

// keyHold is one forwarded request of a key, in flight: the name it came
// on and its key's hash, by which the grant in force is asked whether the
// key is still usable (usableKey).
type keyHold struct {
	name   names.Name
	hash   key.Hash
	cancel context.CancelCauseFunc
}

// holdKeyForward records that a request of the key whose hash is h is being
// forwarded on name, with cancel ending it, and returns the function that
// forgets it, which the handler calls when the forward has returned. Taken
// under fmu alone.
func (p *portal) holdKeyForward(name names.Name, h key.Hash, cancel context.CancelCauseFunc) func() {
	k := &keyHold{name: name, hash: h, cancel: cancel}
	p.fmu.Lock()
	p.keyForwards[k] = struct{}{}
	p.fmu.Unlock()
	return func() {
		p.fmu.Lock()
		delete(p.keyForwards, k)
		p.fmu.Unlock()
	}
}

// keyUsable reports whether the key whose hash is h is usable on name by the
// grant in force at blue's time (usableKey).
func (p *portal) keyUsable(name names.Name, h key.Hash) bool {
	d, ok := p.currentView().lookup(name)
	if !ok {
		return false
	}
	_, ok = usableKey(d.keys, d.credsUntil, h, p.timeNow().Unix())
	return ok
}

// cutCredentials cancels every forwarded request in flight that came with a
// credential the grant in force no longer lets through at blue's time (SPEC
// §6, "Proposed for phase N", N-3, N-16, N-23): with no grant in force or
// at or after its credentials_until, every session's request, WebSocket and
// streamed answer; and every key's request whose key the grant does not
// list under its name, or that has expired (usableKey). The sessions are
// not ended: they are not usable while the window has lapsed, and a later
// grant serves them again. An open name's requests hold no credential and
// are never touched. The cancel functions are called with fmu let go; the
// caller holds no lock but judge.
func (p *portal) cutCredentials() {
	v := p.currentView()
	now := p.timeNow().Unix()
	lapsed := v.g == nil || now >= v.g.CredentialsUntil
	var cancels []context.CancelCauseFunc
	p.fmu.Lock()
	if lapsed {
		for id, m := range p.forwards {
			for h := range m {
				cancels = append(cancels, h.cancel)
			}
			delete(p.forwards, id)
		}
	}
	for k := range p.keyForwards {
		if d, ok := v.lookup(k.name); ok {
			if _, ok := usableKey(d.keys, d.credsUntil, k.hash, now); ok {
				continue
			}
		}
		cancels = append(cancels, k.cancel)
		delete(p.keyForwards, k)
	}
	p.fmu.Unlock()
	for _, c := range cancels {
		c(errCredentialsEnded)
	}
	if len(cancels) > 0 {
		p.log.Info("requests ended: their credential can no longer be used", "count", len(cancels))
	}
}

// credentialsDeadline is the next moment after now, blue's time in seconds,
// at which something g lets through by a credential stops: g's
// credentials_until, or the expiry of a key g lists if that comes first; 0
// if g's credentials_until has passed. It is a pure function.
func credentialsDeadline(g *grant.Grant, now int64) int64 {
	if now >= g.CredentialsUntil {
		return 0
	}
	at := g.CredentialsUntil
	for _, e := range g.Entries {
		for _, k := range e.Keys {
			if k.Expires > now && k.Expires < at {
				at = k.Expires
			}
		}
	}
	return at
}
