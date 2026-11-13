package blue

import (
	"context"
	"errors"

	"github.com/cmdruid/portalgun/internal/link"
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
