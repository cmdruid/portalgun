package blue

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// The defaults of SPEC §5, "reconnection and displacement".
const (
	defaultReconnectMin   = time.Second
	defaultReconnectMax   = 60 * time.Second
	defaultReconnectReset = time.Minute
	defaultDisplacedRun   = 3
	defaultDisplacedCalm  = 10 * time.Minute
)

// dialLimit bounds the TCP connection to red, so that a dial that hangs
// cannot hold up the attempts after it. The tunnel's handshake has its own
// limit (tunnel.Config.HandshakeTimeout).
const dialLimit = 30 * time.Second

// reconnectTimes are the reconnection rule's settings, with the defaults
// filled in.
type reconnectTimes struct {
	min, max, reset time.Duration
	// run displacements with no tunnel lasting calm between them are "in a
	// row".
	run  int
	calm time.Duration
}

func (c Config) reconnectTimes() reconnectTimes {
	rt := reconnectTimes{
		min:   orDefault(c.ReconnectMin, defaultReconnectMin),
		max:   orDefault(c.ReconnectMax, defaultReconnectMax),
		reset: orDefault(c.ReconnectReset, defaultReconnectReset),
		run:   orDefault(c.DisplacedRun, defaultDisplacedRun),
		calm:  orDefault(c.DisplacedCalm, defaultDisplacedCalm),
	}
	rt.max = max(rt.max, rt.min)
	return rt
}

// retryState is what the reconnection rule keeps from one attempt to the
// next. The zero value is the state before the first attempt.
type retryState struct {
	// delay is the delay before the next ordinary attempt, before it is
	// randomised; zero means the least delay.
	delay time.Duration
	// displaced counts the displacements with no calm tunnel between them,
	// up to run.
	displaced int
}

// attemptEnd is how one attempt to connect ended.
type attemptEnd struct {
	// lasted is how long its tunnel stayed up, by measured time; zero if
	// no tunnel came up.
	lasted time.Duration
	// displaced is true if red said the tunnel was displaced.
	displaced bool
}

// next is the reconnection rule (SPEC §5): given the state and how the
// attempt just made ended, it returns the delay to wait before the next
// attempt (before it is randomised), the state after, and whether the
// displacement alarm's cause is present.
//
// The delay starts at min and doubles after each attempt up to max; a tunnel
// that lasted reset puts it back to min. A displacement makes the wait max,
// whatever the delay was. run displacements with no tunnel lasting calm
// between them are "in a row": the alarm's cause is present at each
// displacement from then on, and every wait is max until a tunnel lasts
// calm.
func (rt reconnectTimes) next(s retryState, end attemptEnd) (time.Duration, retryState, bool) {
	if end.lasted >= rt.calm {
		s.displaced = 0
	}
	if end.displaced && s.displaced < rt.run {
		s.displaced++
	}
	if s.delay <= 0 || end.lasted >= rt.reset {
		s.delay = rt.min
	}
	wait := s.delay
	s.delay = min(s.delay*2, rt.max)
	inRow := s.displaced >= rt.run
	if end.displaced || inRow {
		wait = rt.max
	}
	return wait, s, end.displaced && inRow
}

// jitter is the random wait for a delay d: a time between half of d and all
// of it, taking n(k) as a uniform random number from 0 to k-1.
func jitter(d time.Duration, n func(int64) int64) time.Duration {
	if d <= 0 {
		return 0
	}
	half := d / 2
	return d - half + time.Duration(n(int64(half)+1))
}

// reconnect makes attempts to connect, and serves each tunnel that comes up,
// until ctx ends. Each tunnel is offered to the reporting goroutine on
// tunnels. The first attempt is made at once; before each later one it waits
// as the reconnection rule says, randomised. It never gives up.
func (p *portal) reconnect(ctx context.Context, certs certSource, tunnels chan *tunnel.Blue) {
	rt := p.cfg.reconnectTimes()
	var s retryState
	for {
		end := p.attempt(ctx, certs, tunnels)
		if ctx.Err() != nil {
			return
		}
		if end.displaced {
			p.countDisplacement()
		}
		d, next, alarm := rt.next(s, end)
		s = next
		if alarm {
			p.alarmEvent(alarmDisplaced, "")
		}
		wait := jitter(d, rand.Int64N)
		if p.waited != nil {
			p.waited(wait)
		}
		p.log.Info("connecting again after a wait", "wait", wait.String())
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// attempt dials red, sets up the tunnel and serves it until it ends. It
// returns how long the tunnel stayed up, by measured time, and whether red
// said it was displaced.
func (p *portal) attempt(ctx context.Context, certs certSource, tunnels chan *tunnel.Blue) attemptEnd {
	dctx, cancel := context.WithTimeout(ctx, dialLimit)
	conn, err := p.dial(dctx)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			p.log.Warn("red not reached")
		}
		return attemptEnd{}
	}
	id, err := tunnel.NewIdentity(p.keys.portal)
	if err != nil {
		_ = conn.Close()
		return attemptEnd{}
	}
	tb, err := tunnel.Dial(ctx, conn, p.cfg.TunnelName.String(), id, []int{grant.Format}, p.verifyStatement, p.cfg.Tunnel)
	if err != nil {
		if ctx.Err() == nil {
			p.log.Warn("tunnel not set up")
		}
		return attemptEnd{}
	}
	up := p.clock.Elapsed()
	displaced := p.serveTunnel(ctx, tb, certs, tunnels)
	return attemptEnd{lasted: p.clock.Elapsed() - up, displaced: displaced}
}

// countDisplacement counts one displacement in the memory, written as the
// other counts are, and reports it.
func (p *portal) countDisplacement() {
	p.wmu.Lock()
	p.mu.Lock()
	p.mem.Displacements++
	next := p.mem
	p.mu.Unlock()
	if err := p.save(next); err != nil {
		p.log.Warn("displacement not recorded", "reason", "could not be recorded")
	}
	p.wmu.Unlock()
	p.nudgeReport()
}
