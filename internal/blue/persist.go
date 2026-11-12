package blue

import (
	"context"
	"time"
)

// The defaults of Config.FloorEvery and Config.RefusalWriteEvery.
const (
	defaultFloorEvery        = time.Minute
	defaultRefusalWriteEvery = 5 * time.Second
)

func (c Config) floorEvery() time.Duration {
	return orDefault(c.FloorEvery, defaultFloorEvery)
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
