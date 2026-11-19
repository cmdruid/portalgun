package tunnel

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"runtime"
	"testing"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// What the budget says a session holds, and what the heap says, for frames
// of the sizes a hostile peer would choose: one byte; one byte past a power
// of two, the worst rounding; just below and at the tiny-frame rule's 256;
// and sizes from honest to the largest frame.
var hostileSizes = []int{1, 129, 255, 256, 1000, 4096, 65535}

// heapTolerance is how far the measured heap may pass what the budget
// counts: the allocator's own rounding and the garbage of the measure.
const heapTolerance = 1.10

// held is what the ledger counts a session's streams as holding on the
// heap: their unread bytes and their excess.
func held(g *frameLedger) (bytes, excess int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, l := range g.streams {
		if !l.ended {
			bytes += l.bytes
		}
		excess += l.charged
	}
	return bytes, excess
}

// settledHeap is the live heap with the buffer pool's spares gone: they
// survive one collection in its victim cache.
func settledHeap() uint64 {
	runtime.GC()
	return liveHeap()
}

// attached waits until the application has each of streams ids.
func attached(t *testing.T, g *frameLedger, ids []uint32) {
	t.Helper()
	testutil.Eventually(t, within, "the application has every stream", func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, id := range ids {
			if l := g.streams[id]; l == nil || l.conn == nil {
				return false
			}
		}
		return true
	})
}

// fillHostile writes, for each stream, data frames of size bytes up to its
// initial window, of which sent bytes are spent, as a hostile peer that
// ignores every rule but the window would.
func fillHostile(w *bufio.Writer, ids []uint32, size, sent int) {
	payload := make([]byte, size)
	for _, id := range ids {
		n := sent
		for n+size <= initialWindow {
			w.Write(dataFrame(id, 0, payload))
			n += size
		}
	}
	w.Flush()
}

// checkHeld measures the heap against what the budget counts, and what it
// counts against the stated budget: windows plus excess.
func checkHeld(t *testing.T, what string, before uint64, g *frameLedger, b *budget, windowLimit, excessLimit int) float64 {
	t.Helper()
	grew := int64(settledHeap()) - int64(before)
	bytes, excess := held(g)
	count := bytes + excess
	factor := float64(grew) / float64(max(count, 1))
	t.Logf("%s: heap %+d kB; counted %d kB (%d kB unread, %d kB excess): %.3f×; windows %d kB",
		what, grew>>10, count>>10, bytes>>10, excess>>10, factor, b.inUse()>>10)
	if float64(grew) > heapTolerance*float64(count)+float64(stallSlack) {
		t.Errorf("%s: heap grew %d kB, %.2f times the %d kB counted", what, grew>>10, factor, count>>10)
	}
	if got := b.excessInUse(); got > excessLimit || got != excess {
		t.Errorf("%s: excess %d, ledger %d, limit %d", what, got, excess, excessLimit)
	}
	if windowLimit > 0 && b.inUse() > windowLimit {
		t.Errorf("%s: windows %d, limit %d", what, b.inUse(), windowLimit)
	}
	return factor
}

// A hostile machine fills every stream red gives it with frames of one size,
// and red's application never reads them. Whatever the size, the heap red
// keeps is what its budget counts, within 10 per cent, and that is within
// the machine's windows and their excess.
//
// Proves SPEC §11 ("Proposed for phase P"): what red keeps of what a machine sends, frames of any size unread, is what the machine's budget counts, windows and excess, within 10 per cent, and never more than the budget (P-C15b).
func TestHostileFramesHeldWithinBudgetAtRed(t *testing.T) {
	for _, size := range hostileSizes {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			cfg := fastConfig()
			cfg.WindowMemory = 16 * win // the control stream and 15 browser streams
			cfg.ExcessMemory = 1 << 20  // some streams of every size fit
			r, raw := rawBlue(t, cfg)
			log := watchFrames(raw)
			ctx, cancel := context.WithTimeout(context.Background(), within)
			defer cancel()
			var conns []net.Conn // the application keeps them, and never reads
			var ids []uint32
			for i := range 15 {
				c, err := r.Open(ctx, mustAddrPort(t, "203.0.113.7:4005"))
				if err != nil {
					t.Fatal(err)
				}
				conns = append(conns, c)
				ids = append(ids, uint32(3+2*i))
			}
			mustRefuse(t, r)
			w := bufio.NewWriterSize(raw, 1<<20)
			w.Write(frameHdr(frWindow, flACK, 1, 0))
			for _, id := range ids {
				w.Write(frameHdr(frWindow, flACK, id, 0))
			}
			w.Flush()
			before := settledHeap()
			fillHostile(w, ids, size, 0)
			log.awaitPong(t, raw, 11)
			if isClosed(r.Done()) {
				t.Fatal("closed")
			}
			checkHeld(t, fmt.Sprintf("size %d, %d streams reset", size, log.resets.Load()), before, r.impl.ledger, r.impl.budget, cfg.WindowMemory, cfg.ExcessMemory)
			runtime.KeepAlive(w)
			runtime.KeepAlive(conns)
		})
	}
}

// The same toward blue: a hostile red opens streams and fills them, and
// blue's application takes none of them.
//
// Proves SPEC §11 ("Proposed for phase P"): what blue keeps of what red sends, frames of any size unread, is what its budget counts, windows and excess, within 10 per cent, and its excess never more than its limit (P-C15b).
func TestHostileFramesHeldWithinBudgetAtBlue(t *testing.T) {
	for _, size := range hostileSizes {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			cfg := fastConfig()
			cfg.MaxStreams = 15
			cfg.ExcessMemory = 1 << 20 // some streams of every size fit
			b, raw := rawRed(t, cfg)
			log := watchFrames(raw)
			ids := make([]uint32, 15)
			for i := range ids {
				ids[i] = uint32(3 + 2*i)
			}
			w := bufio.NewWriterSize(raw, 1<<20)
			// The streams are blue's application's before the data comes:
			// a stream past the limits before then ends the tunnel
			// (TestHostileFloodBeforeBlueHasTheStream).
			line := []byte("203.0.113.7:1\n")
			for _, id := range ids {
				w.Write(dataFrame(id, flSYN, line))
			}
			w.Flush()
			log.awaitPong(t, raw, 5)
			attached(t, b.impl.ledger, ids)
			before := settledHeap()
			fillHostile(w, ids, size, len(line))
			log.awaitPong(t, raw, 7)
			if isClosed(b.Done()) {
				t.Fatal("closed")
			}
			checkHeld(t, fmt.Sprintf("size %d, %d streams reset", size, log.resets.Load()), before, b.impl.ledger, b.impl.budget, 0, cfg.ExcessMemory)
			runtime.KeepAlive(w)
		})
	}
}

// A hostile machine fills its streams and then resets them, while red's
// application keeps every stream and neither reads nor closes it (red's
// copy to a browser that takes nothing). The library gives the windows back
// at the reset, but it frees its buffers only when nothing refers to its
// stream: before the application's stream let go of it, red kept every byte
// with nothing counting it, and could be made to do so again with each new
// stream.
//
// Proves SPEC §11 ("Proposed for phase P"): a stream reset by the other side lets go of what it held, even while red's application keeps the stream, and nothing of it stays counted (P-C15b).
func TestResetStreamsLetGoAtRed(t *testing.T) {
	cfg := fastConfig()
	cfg.WindowMemory = 16 * win
	cfg.ExcessMemory = 4 << 20
	r, raw := rawBlue(t, cfg)
	log := watchFrames(raw)
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var conns []net.Conn
	var ids []uint32
	for i := range 15 {
		c, err := r.Open(ctx, mustAddrPort(t, "203.0.113.7:4005"))
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		ids = append(ids, uint32(3+2*i))
	}
	w := bufio.NewWriterSize(raw, 1<<20)
	w.Write(frameHdr(frWindow, flACK, 1, 0))
	for _, id := range ids {
		w.Write(frameHdr(frWindow, flACK, id, 0))
	}
	w.Flush()
	base := r.impl.budget.inUse()
	before := settledHeap()
	fillHostile(w, ids, 129, 0)
	log.awaitPong(t, raw, 11)
	full := int64(settledHeap()) - int64(before)
	for _, id := range ids {
		w.Write(frameHdr(frWindow, flRST, id, 0))
	}
	w.Flush()
	log.awaitPong(t, raw, 13)
	after := int64(settledHeap()) - int64(before)
	_, excess := held(r.impl.ledger)
	t.Logf("15 full streams: heap %+d kB; reset, still kept by the application: %+d kB; excess %d, windows %d kB", full>>10, after>>10, excess, r.impl.budget.inUse()>>10)
	if after > 256<<10 || excess != 0 || r.impl.budget.inUse() >= base {
		t.Fatalf("after the resets: heap %+d kB, excess %d, windows %d (%d before)", after>>10, excess, r.impl.budget.inUse(), base)
	}
	for _, c := range conns {
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("a read on a reset stream succeeded")
		}
	}
	runtime.KeepAlive(w)
}
