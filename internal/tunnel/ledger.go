package tunnel

import (
	"errors"
	"sync"
)

// Unread frames (SPEC §8 and §11, "Proposed for phase P", P-C15a). The
// library keeps each data frame it receives in a buffer of its own, of the
// next power of two, and one slice entry for it in the stream's list, until
// the application reads it. The receive window bounds the bytes, not the
// frames: a peer that sends one byte a frame makes each byte of window cost
// about 27 bytes of heap (measured: TestHostileTinyFrames). The ledger counts,
// for each stream, the data frames received and not yet read, and a stream
// may hold unread at most
//
//	maxUnreadFrames + unreadBytes/frameAllowance
//
// frames: 1,024 frames of any size, and one more for each 256 bytes it holds.
// Frames of 256 bytes and more are never limited, so honest bulk traffic
// never meets the rule; small frames that the application reads as they come
// (interactive traffic) never pile up. A stream that passes the limit is
// reset, alone: the peer, or the visitor behind it, loses that stream, and
// the tunnel and its other streams go on. A stream not yet handed to the
// application when it passes, or one that goes on to twice the limit while
// its reset is on its way, ends the tunnel: no honest peer can do either.
//
// What that bounds (TestFrameCost measures it, at red, for frames of 1 to
// 1,000 bytes held up to the limit): a frame of L bytes costs its buffer,
// the next power of two (under 2L, or 16 bytes for the smallest), and 26 to
// 34 bytes measured for its list entry and the ledger's, frameOverhead 64
// with room for the lists' growth. So a stream holding U unread bytes costs
// at most
//
//	2U + frameOverhead × (maxUnreadFrames + U/frameAllowance)
//	  = 2.25 U + 64 KiB,
//
// which for a full initial window of 256 KiB is 640 KiB: at most 2.5 bytes
// of heap for each byte of window (2.2 measured, frames of 129 bytes, the
// worst), and less for a grown one. Before the rule a full window of
// one-byte frames cost 27 bytes for each. The factor of 2 is the library's
// rounding to powers of two: frames of 2^k+1 bytes pay it whatever their
// number, and an honest peer's frames of 32 or 64 KiB do not (about 1).
const (
	maxUnreadFrames = 1024
	frameAllowance  = 256
	frameOverhead   = 64
)

// unreadFramesFit reports whether a stream may hold frames unread frames that
// carry bytes bytes between them.
func unreadFramesFit(frames, bytes int) bool {
	return frames <= maxUnreadFrames+bytes/frameAllowance
}

// unreadFramesFitTwice reports whether frames is within twice that limit.
func unreadFramesFitTwice(frames, bytes int) bool {
	return frames <= 2*(maxUnreadFrames+bytes/frameAllowance)
}

// errFrameFlood: the peer sent small frames that piled up unread where the
// rule allows it no excuse (see ledger).
var errFrameFlood = errors.New("tunnel: too many unread frames")

// streamAborter is what the ledger resets: a stream that passed its limit.
type streamAborter interface{ abort() }

// frameRun is count frames of size bytes each, received in a row.
type frameRun struct {
	size  uint32
	count uint32
}

// streamLedger is one stream's unread frames, oldest first.
type streamLedger struct {
	runs    []frameRun
	head    int    // runs before head are read
	partial uint32 // bytes of the oldest unread frame already read
	frames  int
	bytes   int

	finIn, finOut bool
	conn          streamAborter // nil until the application has the stream
	resetting     bool
}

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
}

// read takes n bytes off the front, frame by frame.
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
		r.count -= uint32(whole)
		l.frames -= whole
		if r.count == 0 {
			l.head++
		}
	}
	if l.head == len(l.runs) {
		l.runs, l.head, l.partial, l.bytes, l.frames = l.runs[:0], 0, 0, 0, 0
	}
}

// frameLedger is one session's account of its streams' unread frames. It
// learns of frames and of the streams' lives from the bytes on the
// connection, in both directions, as the library does: a stream exists from
// its SYN (either way) until a RST (either way), a FIN each way, or the
// application's Close or Reset. Its methods are safe for use by several
// goroutines.
type frameLedger struct {
	// odd says which streams this side opens: red opens odd ones, blue
	// even ones (it opens none).
	odd bool

	mu      sync.Mutex
	streams map[uint32]*streamLedger
	maxOurs uint32 // the highest stream this side has opened
	frames  uint64 // data frames received, for tests
}

func newFrameLedger(odd bool) *frameLedger {
	return &frameLedger{odd: odd, streams: make(map[uint32]*streamLedger)}
}

func (g *frameLedger) ours(id uint32) bool { return (id%2 == 1) == g.odd }

func (g *frameLedger) entry(id uint32) *streamLedger {
	l := g.streams[id]
	if l == nil {
		l = &streamLedger{}
		g.streams[id] = l
	}
	return l
}

// received counts a frame header the peer sent. It returns a stream to reset,
// or errFrameFlood when the tunnel must end.
func (g *frameLedger) received(h frameHeader) (streamAborter, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if h.typ != frameData && h.typ != frameWindowUpdate {
		return nil, nil
	}
	if h.flags&flagSYN != 0 && !g.ours(h.id) {
		g.entry(h.id)
	}
	l := g.streams[h.id]
	if h.typ == frameData && h.length > 0 {
		g.frames++
		if l == nil {
			// A stream that is gone, whose frames the library drops;
			// or one of this side's that it has not opened yet, which
			// no honest peer can know of.
			if g.ours(h.id) && h.id > g.maxOurs {
				return nil, errFrameFlood
			}
		} else {
			l.push(h.length)
		}
	}
	if l == nil {
		return nil, nil
	}
	if h.flags&flagRST != 0 {
		delete(g.streams, h.id)
		return nil, nil
	}
	if h.flags&flagFIN != 0 {
		l.finIn = true
		if l.finOut {
			delete(g.streams, h.id)
			return nil, nil
		}
	}
	if unreadFramesFit(l.frames, l.bytes) {
		return nil, nil
	}
	if l.conn == nil || !unreadFramesFitTwice(l.frames, l.bytes) {
		return nil, errFrameFlood
	}
	if l.resetting {
		return nil, nil
	}
	l.resetting = true
	return l.conn, nil
}

// sent notes a frame header this side wrote.
func (g *frameLedger) sent(h frameHeader) {
	if h.typ != frameData && h.typ != frameWindowUpdate {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if h.flags&flagSYN != 0 && g.ours(h.id) {
		g.entry(h.id)
		g.maxOurs = max(g.maxOurs, h.id)
	}
	l := g.streams[h.id]
	if l == nil {
		return
	}
	if h.flags&flagRST != 0 {
		delete(g.streams, h.id)
		return
	}
	if h.flags&flagFIN != 0 {
		l.finOut = true
		if l.finIn {
			delete(g.streams, h.id)
		}
	}
}

// attach records that the application has stream id, as conn.
func (g *frameLedger) attach(id uint32, conn streamAborter) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ours(id) {
		g.maxOurs = max(g.maxOurs, id)
	}
	g.entry(id).conn = conn
}

// read takes n bytes the application read from stream id off its count.
func (g *frameLedger) read(id uint32, n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if l := g.streams[id]; l != nil {
		l.read(n)
	}
}

// forget drops stream id, which the application has closed or reset.
func (g *frameLedger) forget(id uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.streams, id)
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

// received returns how many data frames have arrived; for tests.
func (g *frameLedger) dataFrames() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.frames
}
