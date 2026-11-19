package tunnel

import (
	"errors"
	"testing"
)

func TestUnreadFramesFit(t *testing.T) {
	rows := []struct {
		name          string
		frames, bytes int
		fit           bool
	}{
		// Proves SPEC §11 ("Proposed for phase P"): a stream may hold 1,024 unread frames of any size (P-C15a).
		{name: "1,024 empty frames", frames: 1024, fit: true},
		{name: "1,028 one-byte frames", frames: 1028, bytes: 1028, fit: true},
		// Proves SPEC §11 ("Proposed for phase P"): a stream holding more small frames unread than its bytes allow passes the limit (P-C15a).
		{name: "1,029 one-byte frames", frames: 1029, bytes: 1029},
		// Proves SPEC §11 ("Proposed for phase P"): each 256 unread bytes allow one frame more (P-C15a).
		{name: "a window of 128-byte frames", frames: 2048, bytes: 2048 * 128, fit: true},
		{name: "a window and one of 128-byte frames", frames: 2049, bytes: 2049 * 128},
		// Proves SPEC §11 ("Proposed for phase P"): frames of 256 bytes and more are never limited (P-C15a).
		{name: "16 MiB of 256-byte frames", frames: 65536, bytes: 16 << 20, fit: true},
		{name: "nothing", fit: true},
	}
	for _, r := range rows {
		if got := unreadFramesFit(r.frames, r.bytes); got != r.fit {
			t.Errorf("%s: %v, want %v", r.name, got, r.fit)
		}
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a stream's unread frames are counted off exactly as the application reads their bytes, in pieces of any size (P-C15a).
func TestStreamLedgerReads(t *testing.T) {
	var l streamLedger
	for _, size := range []uint32{1, 1, 1, 5, 5, 300, 1, 1} {
		l.push(size)
	}
	steps := []struct{ read, frames, bytes int }{
		{read: 2, frames: 6, bytes: 313},
		{read: 3, frames: 5, bytes: 310},   // the third 1 and two of the first 5
		{read: 3, frames: 4, bytes: 307},   // the rest of it
		{read: 100, frames: 3, bytes: 207}, // the second 5, 95 of the 300
		{read: 206, frames: 1, bytes: 1},
		{read: 50, frames: 0, bytes: 0}, // more than it holds: nothing below none
	}
	for i, s := range steps {
		l.read(s.read)
		if l.frames != s.frames || l.bytes != s.bytes {
			t.Fatalf("step %d: %d frames, %d bytes; want %d, %d", i, l.frames, l.bytes, s.frames, s.bytes)
		}
	}
	// A long run of one size is one entry, read in one step.
	for range 100_000 {
		l.push(1)
	}
	if n := len(l.runs) - l.head; n != 1 {
		t.Fatalf("%d runs for one size", n)
	}
	l.read(99_999)
	if l.frames != 1 || l.bytes != 1 {
		t.Fatalf("%d frames, %d bytes after a long read", l.frames, l.bytes)
	}
}

// abortCount counts the resets and lets-go the ledger asks of a stream.
type abortCount struct{ n, drops int }

func (a *abortCount) abort() { a.n++ }
func (a *abortCount) drop()  { a.drops++ }

// noLimit is a budget whose excess is never short.
func noLimit() *budget { return &budget{excessLimit: 1 << 40} }

func TestFrameLedger(t *testing.T) {
	data := func(id uint32, flags uint16, n uint32) frameHeader {
		return frameHeader{typ: frameData, flags: flags, id: id, length: n}
	}
	win := func(id uint32, flags uint16) frameHeader {
		return frameHeader{typ: frameWindowUpdate, flags: flags, id: id}
	}
	// step: in (received), out (sent), attach, read, forget.
	type step struct {
		op    string
		h     frameHeader
		id    uint32
		n     int
		err   error
		reset bool
	}
	// limit is the most one-byte frames a stream may hold unread.
	limit := 0
	for unreadFramesFit(limit+1, limit+1) {
		limit++
	}
	twice := 0
	for unreadFramesFitTwice(twice+1, twice+1) {
		twice++
	}
	tiny := func(id uint32, k int) []step {
		s := make([]step, k)
		for i := range s {
			s[i] = step{op: "in", h: data(id, 0, 1)}
		}
		return s
	}
	cat := func(parts ...[]step) []step {
		var out []step
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	rows := []struct {
		name    string
		odd     bool // red's side
		steps   []step
		id      uint32
		frames  int
		streams int
		aborts  int
	}{
		// Proves SPEC §11 ("Proposed for phase P"): frames on a stream the peer opened are counted from its SYN until the application reads them (P-C15a).
		{name: "a peer's stream, counted and read", steps: []step{
			{op: "in", h: data(3, flagSYN, 10)}, {op: "attach", id: 3}, {op: "in", h: data(3, 0, 1)}, {op: "read", id: 3, n: 10}},
			id: 3, frames: 1, streams: 1},
		// Proves SPEC §11 ("Proposed for phase P"): frames on a stream this side opened are counted from its SYN (P-C15a).
		{name: "this side's stream", odd: true, steps: []step{
			{op: "out", h: win(3, flagSYN)}, {op: "in", h: data(3, flagACK, 4)}, {op: "in", h: data(3, 0, 4)}},
			id: 3, frames: 2, streams: 1},
		// Proves SPEC §11 ("Proposed for phase P"): a stream that passes its limit of unread frames is reset, alone, once (P-C15a).
		{name: "past the limit, reset once", steps: cat(
			[]step{{op: "in", h: data(3, flagSYN, 1)}, {op: "attach", id: 3}, {op: "in", h: data(5, flagSYN, 1)}, {op: "attach", id: 5}},
			tiny(3, limit-1),
			[]step{{op: "in", h: data(3, 0, 1), reset: true}, {op: "in", h: data(3, 0, 1)}}),
			id: 3, frames: limit + 2, streams: 2, aborts: 1},
		// Proves SPEC §11 ("Proposed for phase P"): a stream that goes on to twice its limit while its reset is on its way ends the tunnel (P-C15a).
		{name: "twice the limit ends the tunnel", steps: cat(
			[]step{{op: "in", h: data(3, flagSYN, 1)}, {op: "attach", id: 3}},
			tiny(3, limit-1),
			[]step{{op: "in", h: data(3, 0, 1), reset: true}},
			tiny(3, twice-limit-1),
			[]step{{op: "in", h: data(3, 0, 1), err: errFrameFlood}}),
			id: 3, frames: twice + 1, streams: 1, aborts: 1},
		// Proves SPEC §11 ("Proposed for phase P"): a stream past its limit before the application has it ends the tunnel (P-C15a).
		{name: "past the limit before the application has it", steps: cat(
			[]step{{op: "in", h: data(3, flagSYN, 1)}},
			tiny(3, limit-1),
			[]step{{op: "in", h: data(3, 0, 1), err: errFrameFlood}}),
			id: 3, frames: limit + 1, streams: 1},
		// Proves SPEC §11 ("Proposed for phase P"): small frames the application reads as they come never reach the limit (P-C15a).
		{name: "small frames read as they come", steps: func() []step {
			s := []step{{op: "in", h: data(3, flagSYN, 1)}, {op: "attach", id: 3}, {op: "read", id: 3, n: 1}}
			for range 10 * maxUnreadFrames {
				s = append(s, step{op: "in", h: data(3, 0, 7)}, step{op: "read", id: 3, n: 7})
			}
			return s
		}(), id: 3, streams: 1},
		// Proves SPEC §11 ("Proposed for phase P"): data on one of this side's streams that it has not opened ends the tunnel: no honest peer knows of it (P-C15a).
		{name: "data before this side's SYN", odd: true, steps: []step{
			{op: "out", h: win(3, flagSYN)}, {op: "in", h: data(5, 0, 1), err: errFrameFlood}}, id: 5, streams: 1},
		// Proves SPEC §11 ("Proposed for phase P"): data for a stream that is gone is not counted: the library drops it (P-C15a).
		{name: "data for a stream that is gone", odd: true, steps: []step{
			{op: "out", h: win(3, flagSYN)}, {op: "out", h: win(3, flagRST)}, {op: "in", h: data(3, 0, 1)},
			{op: "in", h: data(4, 0, 1)}}, id: 3},
		// Proves SPEC §11 ("Proposed for phase P"): a RST either way ends the stream's count (P-C15a).
		{name: "a RST received", steps: []step{
			{op: "in", h: data(3, flagSYN, 5)}, {op: "attach", id: 3}, {op: "in", h: win(3, flagRST)}, {op: "in", h: data(3, 0, 5)}}, id: 3},
		{name: "a RST sent", steps: []step{
			{op: "in", h: data(3, flagSYN, 5)}, {op: "out", h: win(3, flagRST)}, {op: "in", h: data(3, 0, 5)}}, id: 3},
		// Proves SPEC §11 ("Proposed for phase P"): a stream reset before the application takes it from the library stays counted until it does (P-C15b).
		{name: "a RST received before the application has it", steps: []step{
			{op: "in", h: data(3, flagSYN, 5)}, {op: "in", h: win(3, flagRST)}, {op: "in", h: data(3, 0, 5)}},
			id: 3, frames: 1, streams: 1},
		{name: "a RST received, then the application has it", steps: []step{
			{op: "in", h: data(3, flagSYN, 5)}, {op: "in", h: win(3, flagRST)}, {op: "attach", id: 3}}, id: 3},
		// Proves SPEC §11 ("Proposed for phase P"): red counts nothing of a stream blue opens: the library resets it (P-C15a).
		{name: "red: a stream blue opens", odd: true, steps: []step{
			{op: "in", h: data(2, flagSYN, 5)}, {op: "in", h: win(2, flagRST)}}, id: 2},
		// Proves SPEC §11 ("Proposed for phase P"): a FIN each way ends the stream's count, one alone does not (P-C15a).
		{name: "a FIN each way", steps: []step{
			{op: "in", h: data(3, flagSYN|flagFIN, 5)}, {op: "in", h: data(3, 0, 5)}, {op: "out", h: win(3, flagFIN)}}, id: 3},
		{name: "a FIN one way", steps: []step{
			{op: "in", h: data(3, flagSYN, 5)}, {op: "out", h: win(3, flagFIN)}, {op: "in", h: data(3, 0, 5)}}, id: 3, frames: 2, streams: 1},
		// Proves SPEC §11 ("Proposed for phase P"): a stream the application has closed is counted until the library stops receiving on it, a FIN each way or a RST (P-C15b).
		{name: "closed by the application, still received", steps: []step{
			{op: "in", h: data(3, flagSYN, 5)}, {op: "attach", id: 3}, {op: "out", h: win(3, flagFIN)}, {op: "forget", id: 3}, {op: "in", h: data(3, 0, 5)}},
			id: 3, frames: 2, streams: 1},
		{name: "closed by the application, then its FIN", steps: []step{
			{op: "in", h: data(3, flagSYN, 5)}, {op: "attach", id: 3}, {op: "out", h: win(3, flagFIN)}, {op: "forget", id: 3}, {op: "in", h: win(3, flagFIN)}}, id: 3},
		// Proves SPEC §11 ("Proposed for phase P"): the application's Reset ends the stream's count (P-C15a).
		{name: "reset by the application", steps: []step{
			{op: "in", h: data(3, flagSYN, 5)}, {op: "attach", id: 3}, {op: "out", h: win(3, flagRST)}, {op: "forget", id: 3}, {op: "in", h: data(3, 0, 5)}}, id: 3},
		// Proves SPEC §11 ("Proposed for phase P"): a stream ended both ways keeps its unread bytes counted until the application reads them or closes it (P-C15b).
		{name: "a FIN each way, bytes unread", steps: []step{
			{op: "in", h: data(3, flagSYN, 5)}, {op: "attach", id: 3}, {op: "in", h: data(3, flagFIN, 5)}, {op: "out", h: win(3, flagFIN)}},
			id: 3, frames: 2, streams: 1},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			g := newFrameLedger(r.odd, noLimit())
			a := &abortCount{}
			for i, s := range r.steps {
				switch s.op {
				case "in":
					conns, err := g.received(s.h)
					if !errors.Is(err, s.err) || (len(conns) > 0) != s.reset {
						t.Fatalf("step %d: reset %d, %v; want %v, %v", i, len(conns), err, s.reset, s.err)
					}
					for _, c := range conns {
						c.abort()
					}
				case "out":
					g.sent(s.h)
				case "attach":
					g.attach(s.id, a, true)
				case "read":
					g.read(s.id, s.n)
				case "forget":
					g.forget(s.id)
				}
			}
			frames, _, streams := g.unread(r.id)
			if frames != r.frames || streams != r.streams || a.n != r.aborts {
				t.Fatalf("%d frames, %d streams, %d resets; want %d, %d, %d", frames, streams, a.n, r.frames, r.streams, r.aborts)
			}
		})
	}
}
