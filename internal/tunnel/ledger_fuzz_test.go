package tunnel

import (
	"errors"
	"testing"
)

// checkLedger holds the ledger to what it says it counts: each stream's
// unread frames, bytes and buffers' rounding as its runs add up; each
// stream's charge its excess, unless it is being reset; the budget the sum
// of the charges; and, the bytes moved from windows to excess aside, the
// budget within its limit.
func checkLedger(t *testing.T, g *frameLedger, b *budget, step int) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	sum, ended := 0, 0
	for id, l := range g.streams {
		frames, bytes, waste := 0, -int(l.partial), 0
		for _, r := range l.runs[l.head:] {
			frames += int(r.count)
			bytes += int(r.count) * int(r.size)
			waste += int(r.count) * (frameAlloc(r.size) - int(r.size))
		}
		if frames == 0 {
			bytes = 0
		}
		if frames != l.frames || bytes != l.bytes || waste != l.waste || l.peak < l.frames {
			t.Fatalf("step %d, stream %d: runs say %d frames, %d bytes, %d waste; ledger %d, %d, %d (peak %d)",
				step, id, frames, bytes, waste, l.frames, l.bytes, l.waste, l.peak)
		}
		if !l.resetting && l.charged != l.excess() {
			t.Fatalf("step %d, stream %d: charged %d, holds %d beyond its window", step, id, l.charged, l.excess())
		}
		sum += l.charged
		if l.ended {
			ended += l.bytes
		}
	}
	if got := b.excessInUse(); got != sum {
		t.Fatalf("step %d: budget %d, streams %d", step, got, sum)
	}
	if sum-ended > b.excessLimit {
		t.Fatalf("step %d: %d charged (%d moved from windows), limit %d", step, sum, ended, b.excessLimit)
	}
}

// The ledger driven by any sequence of frames both ways and of the
// application's calls. After each step the ledger counts what the library
// keeps, frame by frame, and its budget no more than its limit; when the
// session ends the budget is back at zero and every stream the application
// had has let go of the library's.
//
// Proves SPEC §11 ("Proposed for phase P"): the excess charged never falls below what the streams hold beyond their windows, stays within its limit, and returns to zero when the session ends (P-C15b).
func FuzzFrameLedger(f *testing.F) {
	f.Add([]byte{0, 3, 1, 3, 3, 0, 0, 3, 2, 0, 3, 2, 5, 3, 9})
	f.Add([]byte{0, 3, 1, 3, 3, 0, 0, 3, 2, 0, 5, 1, 3, 5, 0, 0, 5, 2, 0, 5, 2, 0, 3, 2, 0, 3, 2})
	f.Add([]byte{0, 3, 1, 4, 3, 0, 0, 3, 0x42, 2, 3, 0x44, 5, 3, 200, 6, 3, 0})
	f.Add([]byte{0, 4, 1, 1, 4, 0x81, 3, 4, 0, 0, 4, 2})
	f.Add([]byte{0x80, 0, 0, 0, 3, 1, 3, 3, 0, 0, 3, 3, 0, 3, 3, 0, 3, 3})
	sizes := []uint32{1, 14, 129, 255, 256, 1000, 4096, 16406, 65535}
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 3*4096 {
			return
		}
		limit := 2 << 10
		odd := false
		if len(ops) > 0 && ops[0]&0x80 != 0 {
			// The first byte, when it says so, sets red's side and a
			// larger limit.
			odd, limit = true, int(ops[0]&0x7f+1)<<10
			ops = ops[1:]
		}
		b := &budget{excessLimit: limit}
		g := newFrameLedger(odd, b)
		conns := map[uint32]*fakeConn{}
		for i := 0; i+3 <= len(ops); i += 3 {
			op, id, arg := ops[i], uint32(ops[i+1]%10), ops[i+2]
			flags := uint16(arg>>4) & (flagSYN | flagACK | flagFIN | flagRST)
			switch op % 8 {
			case 0: // a data frame received
				got, err := g.received(frameHeader{typ: frameData, flags: flags, id: id, length: sizes[int(arg&0xf)%len(sizes)]})
				if err != nil {
					if !errors.Is(err, errFrameFlood) {
						t.Fatalf("step %d: %v", i/3, err)
					}
					g.end()
					checkLedger(t, g, b, i/3)
					return
				}
				// The session resets each before another byte passes.
				for _, c := range got {
					c.abort()
					g.aborted(c.(*fakeConn).id)
				}
			case 1: // a window update received
				if _, err := g.received(frameHeader{typ: frameWindowUpdate, flags: flags, id: id}); err != nil {
					t.Fatalf("step %d: %v", i/3, err)
				}
			case 2: // a frame sent
				g.sent(frameHeader{typ: frameWindowUpdate, flags: flags, id: id})
			case 3, 4: // the application has the stream
				if conns[id] == nil {
					conns[id] = &fakeConn{id: id}
					g.attach(id, conns[id], op%8 == 3)
				}
			case 5: // the application reads
				g.read(id, int(arg)*int(arg))
			case 6: // the application closes
				g.forget(id)
			case 7: // the application resets
				if conns[id] != nil {
					g.aborted(id)
				}
			}
			checkLedger(t, g, b, i/3)
		}
		g.end()
		checkLedger(t, g, b, len(ops)/3)
		if b.excessInUse() != 0 || len(g.streams) != 0 {
			t.Fatalf("after the end: %d counted, %d streams", b.excessInUse(), len(g.streams))
		}
		for id, c := range conns {
			if c.drops == 0 {
				t.Fatalf("stream %d never let go of the library's", id)
			}
		}
	})
}
