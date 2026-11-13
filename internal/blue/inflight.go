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
