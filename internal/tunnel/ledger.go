package tunnel

import (
	"cmp"
	"errors"
	"math/bits"
	"slices"
	"sync"
)

// Unread frames, and what they really cost (SPEC §8 and §11, "Proposed for
// phase P", P-C15a and P-C15b).
//
// The library keeps each data frame it receives in a buffer of its own until
// the application reads it: pool.Get(length), which is make([]byte, 2^k) for
// the next power of two (go-buffer-pool), and the allocator never gives less
// than 16 bytes (frameAlloc), plus one 24-byte slice entry in the stream's
// list of buffers. The receive window bounds the bytes, not the buffers: a
// frame of 2^k+1 bytes takes a buffer of 2^(k+1), and before any rule one-byte
// frames cost about 27 bytes of heap each (TestHostileTinyFrames). Honest
// frames pay it too: a TLS record of 16,406 bytes, the size crypto/tls writes
// in bulk, takes 32 KiB, so a stalled stream of TLS records held 1.7 times its
// window (measured, TestHonestFramesCost).
//
// The ledger reads every frame header as it passes, before the library sees
// the frame, and counts for each stream:
//
//   - its unread frames, oldest first, and the bytes they carry;
//   - its excess: what the stream holds beyond the bytes its window already
//     counts (streamExcess): for each unread frame its buffer's rounding,
//     frameAlloc(L) - L; frameOverhead bytes for each frame of the most it
//     ever held unread, for the library's list and the ledger's own, which
//     keep their size once grown; and, once the library has given the
//     stream's window back while its bytes are still there to read (a FIN
//     each way), those bytes too.
//
// The excess is charged to the session's budget (memory.go), and to the
// process's, as the frame header arrives, and given back as the
// application reads, or when the stream ends: the window and the excess
// together are what the stream holds, so the budget is the bound on the heap.
// Excess that does not fit is made room for by resetting the streams that
// hold the most, largest first, the arriving one among them (pickVictims);
// a stream is reset before another byte reaches the library, so the frame
// that did not fit is never kept. A stream not yet handed to the
// application when there is no other room ends the tunnel: no honest peer
// sends on one of them more than its first bytes.
//
// And a stream may hold unread at most
//
//	maxUnreadFrames + unreadBytes/frameAllowance
//
// frames: 1,024 frames of any size, and one more for each 256 bytes it holds
// (P-C15a). Frames of 256 bytes and more are never limited, so honest bulk
// traffic never meets the rule; small frames that the application reads as
// they come (interactive traffic) never pile up. A stream that passes the
// limit is reset, alone: the peer, or the visitor behind it, loses that
// stream, and the tunnel and its other streams go on. A stream not yet
// handed to the application when it passes, or one that goes on to twice the
// limit while its reset is on its way, ends the tunnel: no honest peer can do
// either. This rule keeps one stream from spending the session's excess on
// tiny frames; the budget is what bounds the heap.
//
// The library frees a stream's buffers only when nothing refers to the
// stream any more: an application that holds a stream it no longer reads
// (red's copy to a browser that does not read, say) would keep them after
// the library had given the window back. So the stream this package hands
// out lets go of the library's stream once its bytes can never be read
// (stream.drop): when this side resets it, when a RST passes either way,
// when the session ends, and when the application closes a stream ended
// both ways. Until then the ledger keeps counting it, after the
// application's Close as well: the library keeps receiving on a stream
// until the peer's FIN or RST (TestResetStreamsLetGoAtRed).
const (
	maxUnreadFrames = 1024
	frameAllowance  = 256
	// frameOverhead is the most bytes, beyond its buffer, that one unread
	// frame costs: the library's slice entry (24 bytes) and the ledger's run
	// (8 bytes), each in a list that may have twice the room it uses
	// (measured: 26 to 34 bytes, TestFrameCost).
	frameOverhead = 64
	// minAlloc is the smallest block the Go allocator keeps for a buffer.
	minAlloc = 16
)

// frameAlloc is the size of the buffer the library allocates for a data
// frame of size bytes: the next power of two, at least minAlloc.
func frameAlloc(size uint32) int {
	if size <= minAlloc {
		return minAlloc
	}
	return 1 << bits.Len32(size-1)
}

// streamExcess is what a stream holds beyond the bytes its window counts:
// waste, the rounding of its unread frames' buffers; frameOverhead for each
// of peak frames, the most it has held unread; and, when ended (the library
// has given its window back), its unread bytes.
func streamExcess(waste, peak, bytes int, ended bool) int {
	n := waste + frameOverhead*peak
	if ended {
		n += bytes
	}
	return n
}

// unreadFramesFit reports whether a stream may hold frames unread frames that
// carry bytes bytes between them.
func unreadFramesFit(frames, bytes int) bool {
	return frames <= maxUnreadFrames+bytes/frameAllowance
}

// unreadFramesFitTwice reports whether frames is within twice that limit.
func unreadFramesFitTwice(frames, bytes int) bool {
	return frames <= 2*(maxUnreadFrames+bytes/frameAllowance)
}

// candidate is a stream that may be reset to make room: what it is charged,
// and whether it is the one whose frame is arriving.
type candidate struct {
	id      uint32
	charged int
}

// pickVictims chooses streams to reset so that need bytes are given back:
// the ones charged the most first (ties: the newest stream first), as few as
// will do. It returns their indexes in cands and whether they give back
// enough. Streams charged nothing are never chosen.
func pickVictims(cands []candidate, need int) (chosen []int, enough bool) {
	if need <= 0 {
		return nil, true
	}
	order := make([]int, 0, len(cands))
	for i, c := range cands {
		if c.charged > 0 {
			order = append(order, i)
		}
	}
	slices.SortFunc(order, func(a, b int) int {
		if c := cmp.Compare(cands[b].charged, cands[a].charged); c != 0 {
			return c
		}
		return cmp.Compare(cands[b].id, cands[a].id)
	})
	freed := 0
	for _, i := range order {
		chosen = append(chosen, i)
		freed += cands[i].charged
		if freed >= need {
			return chosen, true
		}
	}
	return chosen, false
}

// errFrameFlood: the peer sent frames that piled up unread where the rules
// allow it no excuse (see ledger).
var errFrameFlood = errors.New("tunnel: too many unread frames")

// streamConn is the application's stream as the ledger acts on it: reset
// when it passes a limit, or let go of the library's stream when its bytes
// can never be read.
type streamConn interface {
	abort()
	drop()
}

// frameRun is count frames of size bytes each, received in a row.
type frameRun struct {
	size  uint32
	count uint32
}

// streamLedger is one stream's unread frames, oldest first, and what it is
// charged.
type streamLedger struct {
	runs    []frameRun
	head    int    // runs before head are read
	partial uint32 // bytes of the oldest unread frame already read
	frames  int
	bytes   int
	waste   int // frameAlloc(L) - L, summed over the unread frames
	peak    int // the most frames held unread at once

	finIn, finOut bool
	conn          streamConn // nil until the application has the stream
	browser       bool       // a browser stream, not the control stream
	forgotten     bool       // the application has closed or reset it
	ended         bool       // a FIN each way: the library gave its window back
	reset         bool       // a RST was received before the application had it
	resetting     bool       // this side is resetting it
	charged       int        // the excess charged for it now
}

func (l *streamLedger) excess() int { return streamExcess(l.waste, l.peak, l.bytes, l.ended) }

// counting reports whether the library may still keep what arrives for it.
// A stream being reset is counted until the reset has passed: the count is
// never less than what the library keeps.
func (l *streamLedger) counting() bool { return !l.ended && !l.reset }

func (l *streamLedger) push(size uint32) {
	if n := len(l.runs); n > l.head && l.runs[n-1].size == size && l.runs[n-1].count < 1<<31 {
		l.runs[n-1].count++
	} else {
		if l.head > 16 && l.head*2 >= len(l.runs) {
			l.runs = l.runs[:copy(l.runs, l.runs[l.head:])]
			l.head = 0
		}
		l.runs = append(l.runs, frameRun{size: size, count: 1})
	}
	l.frames++
	l.bytes += int(size)
	l.waste += frameAlloc(size) - int(size)
	l.peak = max(l.peak, l.frames)
}

// read takes n bytes off the front, frame by frame. A frame's buffer is
// given back when its last byte is read.
func (l *streamLedger) read(n int) {
	for n > 0 && l.head < len(l.runs) {
		r := &l.runs[l.head]
		rest := int(r.size - l.partial)
		if n < rest {
			l.partial += uint32(n)
			l.bytes -= n
			return
		}
		// The oldest frame is read through, and then whole frames of
		// the same run as n covers.
		n -= rest
		l.bytes -= rest
		l.partial = 0
		whole := 1 + min(int(r.count)-1, n/int(r.size))
		n -= (whole - 1) * int(r.size)
		l.bytes -= (whole - 1) * int(r.size)
		l.waste -= whole * (frameAlloc(r.size) - int(r.size))
		r.count -= uint32(whole)
		l.frames -= whole
		if r.count == 0 {
			l.head++
		}
	}
	if l.head == len(l.runs) {
		l.runs, l.head, l.partial, l.bytes, l.frames, l.waste = l.runs[:0], 0, 0, 0, 0, 0
	}
}

// frameLedger is one session's account of its streams' unread frames and
// their excess. It learns of frames and of the streams' lives from the bytes
// on the connection, in both directions, as the library does: a stream
// exists from its SYN (either way) until a RST (either way) or a FIN each
// way, and, for the application's streams, until the application's Close or
// Reset as well. Its methods are safe for use by several goroutines.
type frameLedger struct {
	// odd says which streams this side opens: red opens odd ones, blue
	// even ones (it opens none).
	odd    bool
	budget *budget

	mu      sync.Mutex
	streams map[uint32]*streamLedger
	maxOurs uint32 // the highest stream this side has opened
	frames  uint64 // data frames received, for tests
	closed  bool   // the session has ended
}

func newFrameLedger(odd bool, b *budget) *frameLedger {
	return &frameLedger{odd: odd, budget: b, streams: make(map[uint32]*streamLedger)}
}

func (g *frameLedger) ours(id uint32) bool { return (id%2 == 1) == g.odd }

// mayAttach reports whether the application may yet take stream id: this
// side's own streams, and on blue the peer's (red resets every stream blue
// opens).
func (g *frameLedger) mayAttach(id uint32) bool { return g.ours(id) || !g.odd }

func (g *frameLedger) entry(id uint32) *streamLedger {
	l := g.streams[id]
	if l == nil {
		l = &streamLedger{}
		g.streams[id] = l
	}
	return l
}

// finish drops stream id: the application's stream lets go of the
// library's, and its excess is given back. The caller holds mu.
func (g *frameLedger) finish(id uint32, l *streamLedger) {
	if l.conn != nil {
		l.conn.drop()
	}
	g.budget.giveExcess(l.charged)
	l.charged = 0
	delete(g.streams, id)
}

// settle brings what l is charged to what it holds, giving back what it no
// longer holds and forcing in what it does. The caller holds mu.
func (g *frameLedger) settle(l *streamLedger) {
	if d := l.excess() - l.charged; d > 0 {
		g.budget.forceExcess(d)
		l.charged += d
	} else if d < 0 {
		g.budget.giveExcess(-d)
		l.charged += d
	}
}

// admit charges the excess stream id's newest frame adds. When it does not
// fit, it chooses streams to reset, the arriving one among them, and returns
// them; errFrameFlood when there is no room without a stream the application
// does not have. The caller holds mu.
func (g *frameLedger) admit(id uint32, l *streamLedger, out []streamConn) ([]streamConn, error) {
	d := l.excess() - l.charged
	if d <= 0 {
		g.settle(l)
		return out, nil
	}
	need := g.budget.takeExcess(d)
	if need == 0 {
		l.charged += d
		return out, nil
	}
	// The streams that may be reset: the application's browser streams, not
	// being reset already, and the arriving one, which counts with its new
	// frame. The control stream is reset only for its own frames: its reset
	// ends the tunnel.
	var cands []candidate
	for cid, c := range g.streams {
		if c.conn == nil || c.resetting || !c.browser && cid != id {
			continue
		}
		charged := c.charged
		if cid == id {
			charged += d
		}
		cands = append(cands, candidate{id: cid, charged: charged})
	}
	chosen, enough := pickVictims(cands, need)
	if !enough {
		if l.conn == nil {
			return out, errFrameFlood
		}
		// No room without the arriving stream's frame: reset it alone.
		l.resetting = true
		return append(out, l.conn), nil
	}
	self := false
	for _, i := range chosen {
		c := g.streams[cands[i].id]
		c.resetting = true
		out = append(out, c.conn)
		self = self || cands[i].id == id
	}
	if !self {
		// The others' excess is given back as they are reset, before
		// this frame reaches the library.
		g.budget.forceExcess(d)
		l.charged += d
	}
	return out, nil
}

// received counts a frame header the peer sent. It returns the streams to
// reset, or errFrameFlood when the tunnel must end.
func (g *frameLedger) received(h frameHeader) ([]streamConn, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || (h.typ != frameData && h.typ != frameWindowUpdate) {
		return nil, nil
	}
	if h.flags&flagSYN != 0 && !g.ours(h.id) {
		g.entry(h.id)
	}
	l := g.streams[h.id]
	pushed := false
	if h.typ == frameData && h.length > 0 {
		g.frames++
		if l == nil {
			// A stream that is gone, whose frames the library drops;
			// or one of this side's that it has not opened yet, which
			// no honest peer can know of.
			if g.ours(h.id) && h.id > g.maxOurs {
				return nil, errFrameFlood
			}
		} else if l.counting() {
			l.push(h.length)
			pushed = true
		}
	}
	if l == nil {
		return nil, nil
	}
	if h.flags&flagRST != 0 {
		if l.conn == nil && g.mayAttach(h.id) && !l.forgotten {
			// The application may yet take it from the library: what
			// it holds, a frame with the RST as well, stays counted
			// until then.
			out, err := g.admit(h.id, l, nil)
			l.reset = true
			return out, err
		}
		g.finish(h.id, l)
		return nil, nil
	}
	var out []streamConn
	if pushed {
		var err error
		if out, err = g.charge(h.id, l); err != nil {
			return nil, err
		}
	}
	if h.flags&flagFIN != 0 {
		l.finIn = true
		if l.finOut && !l.resetting {
			g.ended(h.id, l)
		}
	}
	return out, nil
}

// charge applies the rules to stream id's newest frame: the limit of
// unread frames, then the budget. The caller holds mu.
func (g *frameLedger) charge(id uint32, l *streamLedger) ([]streamConn, error) {
	if !unreadFramesFit(l.frames, l.bytes) {
		if l.conn == nil || !unreadFramesFitTwice(l.frames, l.bytes) {
			return nil, errFrameFlood
		}
		g.settle(l)
		if l.resetting {
			return nil, nil
		}
		l.resetting = true
		return []streamConn{l.conn}, nil
	}
	if l.resetting {
		g.settle(l)
		return nil, nil
	}
	return g.admit(id, l, nil)
}

// ended notes a FIN each way: the library has given the stream's window
// back. Its unread bytes are counted as excess until the application reads
// them or lets the stream go: they move from the window to the excess, and
// the two together do not grow. The caller holds mu.
func (g *frameLedger) ended(id uint32, l *streamLedger) {
	if l.conn == nil || l.forgotten {
		g.finish(id, l)
		return
	}
	l.ended = true
	g.settle(l)
}

// sent notes a frame header this side wrote.
func (g *frameLedger) sent(h frameHeader) {
	if h.typ != frameData && h.typ != frameWindowUpdate {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	if h.flags&flagSYN != 0 && g.ours(h.id) {
		g.entry(h.id)
		g.maxOurs = max(g.maxOurs, h.id)
	}
	l := g.streams[h.id]
	if l == nil {
		return
	}
	if h.flags&flagRST != 0 {
		// The application's reset, or the library refusing a stream
		// the peer opened: the library keeps nothing of it.
		g.finish(h.id, l)
		return
	}
	if h.flags&flagFIN != 0 {
		l.finOut = true
		if l.finIn {
			g.ended(h.id, l)
		}
	}
}

// attach records that the application has stream id, as conn: a browser
// stream, or the control stream.
func (g *frameLedger) attach(id uint32, conn streamConn, browser bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		conn.drop()
		return
	}
	if g.ours(id) {
		g.maxOurs = max(g.maxOurs, id)
	}
	l := g.entry(id)
	l.conn, l.browser = conn, browser
	if l.reset {
		// Reset by the peer while it waited for the application.
		g.finish(id, l)
	}
}

// read takes n bytes the application read from stream id off its count.
func (g *frameLedger) read(id uint32, n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if l := g.streams[id]; l != nil {
		l.read(n)
		g.settle(l)
	}
}

// forget notes that the application has closed or reset stream id. A
// stream the library still receives on stays counted until it ends.
func (g *frameLedger) forget(id uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	l := g.streams[id]
	if l == nil {
		return
	}
	if l.ended || l.reset {
		g.finish(id, l)
		return
	}
	l.forgotten = true
}

// aborted notes that the application has reset stream id: the library has
// let go of it, and drops what arrives for it, so the application's stream
// lets go too and nothing of it is counted.
func (g *frameLedger) aborted(id uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if l := g.streams[id]; l != nil {
		g.finish(id, l)
	}
}

// end lets go of every stream once the session has ended: the library
// keeps none of them, and the application's streams let go of theirs.
func (g *frameLedger) end() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	for id, l := range g.streams {
		g.finish(id, l)
	}
}

// unread returns stream id's unread frames and bytes, and how many streams
// the ledger holds; for tests.
func (g *frameLedger) unread(id uint32) (frames, bytes, streams int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if l := g.streams[id]; l != nil {
		frames, bytes = l.frames, l.bytes
	}
	return frames, bytes, len(g.streams)
}

// dataFrames returns how many data frames have arrived; for tests.
func (g *frameLedger) dataFrames() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.frames
}

// charged returns the excess the ledger's streams are charged, summed; for
// tests.
func (g *frameLedger) charged() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, l := range g.streams {
		n += l.charged
	}
	return n
}
