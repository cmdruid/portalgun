package tunnel

import (
	"errors"
	"slices"
	"testing"
)

func TestFrameAlloc(t *testing.T) {
	rows := []struct {
		size uint32
		want int
	}{
		// Proves SPEC §11 ("Proposed for phase P"): a frame's buffer is counted as the allocator keeps it, never less than 16 bytes (P-C15b).
		{1, 16}, {16, 16}, {17, 32},
		// Proves SPEC §11 ("Proposed for phase P"): a frame's buffer is counted as the next power of two of its length, as the library allocates it (P-C15b).
		{129, 256}, {255, 256}, {256, 256}, {257, 512}, {1000, 1024}, {4096, 4096},
		{16406, 32 << 10}, {65524, 64 << 10}, {65535, 64 << 10}, {1 << 24, 1 << 24}, {1<<23 + 1, 1 << 24},
	}
	for _, r := range rows {
		if got := frameAlloc(r.size); got != r.want {
			t.Errorf("frameAlloc(%d) = %d, want %d", r.size, got, r.want)
		}
	}
}

func TestFramePiece(t *testing.T) {
	rows := []struct{ n, want int }{
		// Proves SPEC §11 ("Proposed for phase P"): a write of 256 bytes or less goes as one frame (P-C15b).
		{1, 1}, {255, 255}, {256, 256},
		// Proves SPEC §11 ("Proposed for phase P"): a write whose buffer would waste more than an eighth of its bytes goes out from its largest power of two (P-C15b).
		{16406, 16 << 10}, {22, 22}, {1448, 1024}, {424, 256}, {168, 168}, {257, 256},
		// Proves SPEC §11 ("Proposed for phase P"): a write whose buffer wastes an eighth of its bytes or less goes whole (P-C15b).
		{16372, 16372}, {1000, 1000}, {4096, 4096}, {7232, 4096}, {32767, 32767},
		// Proves SPEC §11 ("Proposed for phase P"): no frame is longer than the library's largest, 64 KiB less its header (P-C15b).
		{32 << 10, 32 << 10}, {40000, 32 << 10}, {65524, 65524}, {65536, 65524}, {1 << 20, 65524},
	}
	for _, r := range rows {
		got := framePiece(r.n)
		if got != r.want {
			t.Errorf("framePiece(%d) = %d, want %d", r.n, got, r.want)
		}
		if got > pieceMin && frameAlloc(uint32(got))-got > got/8 {
			t.Errorf("framePiece(%d) = %d wastes %d", r.n, got, frameAlloc(uint32(got))-got)
		}
	}
}

func TestStreamExcess(t *testing.T) {
	rows := []struct {
		name               string
		waste, peak, bytes int
		ended              bool
		want               int
	}{
		// Proves SPEC §11 ("Proposed for phase P"): a stream's excess is its buffers' rounding and 64 bytes for each frame of the most it held unread (P-C15b).
		{name: "rounding and bookkeeping", waste: 127 * 3, peak: 3, bytes: 129 * 3, want: 127*3 + 64*3},
		{name: "read through, the bookkeeping stays", peak: 3, want: 64 * 3},
		// Proves SPEC §11 ("Proposed for phase P"): a stream whose window the library has given back counts its unread bytes as excess (P-C15b).
		{name: "ended both ways", waste: 10, peak: 1, bytes: 22, ended: true, want: 10 + 64 + 22},
		{name: "nothing", want: 0},
	}
	for _, r := range rows {
		if got := streamExcess(r.waste, r.peak, r.bytes, r.ended); got != r.want {
			t.Errorf("%s: %d, want %d", r.name, got, r.want)
		}
	}
}

func TestPickVictims(t *testing.T) {
	c := func(id uint32, charged int) candidate { return candidate{id: id, charged: charged} }
	rows := []struct {
		name   string
		cands  []candidate
		need   int
		chosen []int
		enough bool
	}{
		// Proves SPEC §11 ("Proposed for phase P"): to make room, the stream charged the most is reset first, and no more than will do (P-C15b).
		{name: "the largest first", cands: []candidate{c(3, 100), c(5, 900), c(7, 500)}, need: 800, chosen: []int{1}, enough: true},
		{name: "then the next", cands: []candidate{c(3, 100), c(5, 900), c(7, 500)}, need: 1000, chosen: []int{1, 2}, enough: true},
		// Proves SPEC §11 ("Proposed for phase P"): among streams charged alike, the newest is reset first (P-C15b).
		{name: "ties: the newest", cands: []candidate{c(3, 500), c(9, 500), c(5, 500)}, need: 1, chosen: []int{1}, enough: true},
		// Proves SPEC §11 ("Proposed for phase P"): a stream charged nothing is never reset to make room (P-C15b).
		{name: "never one charged nothing", cands: []candidate{c(3, 0), c(5, 10)}, need: 20, chosen: []int{1}},
		{name: "nothing needed", cands: []candidate{c(3, 10)}, need: 0, enough: true},
		{name: "no one", need: 1},
	}
	for _, r := range rows {
		chosen, enough := pickVictims(r.cands, r.need)
		if !slices.Equal(chosen, r.chosen) || enough != r.enough {
			t.Errorf("%s: %v %v, want %v %v", r.name, chosen, enough, r.chosen, r.enough)
		}
	}
}

func TestExcessAccounting(t *testing.T) {
	rows := []struct {
		name          string
		limit, shared int
		steps         []struct{ take, need int } // take n: need 0 means it fits
		forced        int
		used, sused   int
	}{
		// Proves SPEC §11 ("Proposed for phase P"): excess is counted against the session's limit, and what does not fit is counted nowhere (P-C15b).
		{name: "within the session's limit", limit: 100, steps: []struct{ take, need int }{{60, 0}, {40, 0}, {1, 1}}, used: 100},
		{name: "the shortfall is what must be given back", limit: 100, steps: []struct{ take, need int }{{60, 0}, {70, 30}}, used: 60},
		// Proves SPEC §11 ("Proposed for phase P"): excess is counted against the process's limit, an eighth of its window budget, as well (P-C15b).
		{name: "within the shared limit", limit: 1000, shared: 8 * 100, steps: []struct{ take, need int }{{60, 0}, {50, 10}}, used: 60, sused: 60},
		{name: "forced counts both", limit: 10, shared: 8 * 10, forced: 25, used: 25, sused: 25},
	}
	for _, r := range rows {
		b := &budget{excessLimit: r.limit}
		if r.shared > 0 {
			b.shared = NewMemory(r.shared)
		}
		for i, s := range r.steps {
			if got := b.takeExcess(s.take); got != s.need {
				t.Fatalf("%s: step %d: need %d, want %d", r.name, i, got, s.need)
			}
		}
		b.forceExcess(r.forced)
		if b.excessInUse() != r.used || (b.shared != nil && b.shared.Excess() != r.sused) {
			t.Fatalf("%s: %d and %d counted, want %d and %d", r.name, b.excessInUse(), b.shared.Excess(), r.used, r.sused)
		}
		b.giveExcess(b.excessInUse())
		if b.excessInUse() != 0 || (b.shared != nil && b.shared.Excess() != 0) {
			t.Fatalf("%s: not back at zero", r.name)
		}
	}
}

// fakeConn is an application's stream as the ledger tests see it.
type fakeConn struct {
	id            uint32
	aborts, drops int
}

func (c *fakeConn) abort() { c.aborts++ }
func (c *fakeConn) drop()  { c.drops++ }

func TestFrameLedgerExcess(t *testing.T) {
	data := func(id uint32, flags uint16, n uint32) frameHeader {
		return frameHeader{typ: frameData, flags: flags, id: id, length: n}
	}
	win := func(id uint32, flags uint16) frameHeader {
		return frameHeader{typ: frameWindowUpdate, flags: flags, id: id}
	}
	// A frame of 129 bytes costs 127 for its buffer's rounding and 64 for
	// its bookkeeping: 191 of excess.
	const f129 = 127 + frameOverhead
	type step struct {
		op    string // in, out, attach, control, read, forget, abort, end
		h     frameHeader
		id    uint32
		n     int
		reset []uint32 // the streams in returns to reset, in order
		err   error
	}
	in := func(id uint32, flags uint16, n uint32, reset ...uint32) step {
		return step{op: "in", h: data(id, flags, n), reset: reset}
	}
	rows := []struct {
		name   string
		limit  int
		steps  []step
		excess int            // counted at the end
		drops  map[uint32]int // each stream's lets-go
	}{
		// Proves SPEC §11 ("Proposed for phase P"): a frame's excess is charged as it arrives and given back as the application reads it; the bookkeeping for the most frames held stays until the stream ends (P-C15b).
		{name: "charged on arrival, given back on reading", limit: 1 << 20, steps: []step{
			in(3, flagSYN, 129), {op: "attach", id: 3}, in(3, 0, 129), {op: "read", id: 3, n: 129}},
			excess: f129 + frameOverhead},
		// Proves SPEC §11 ("Proposed for phase P"): when a frame's excess does not fit, the stream charged the most is reset to make room, not the arriving one (P-C15b).
		{name: "no room: the largest is reset", limit: 4 * f129, steps: []step{
			in(3, flagSYN, 129), {op: "attach", id: 3}, in(3, 0, 129), in(3, 0, 129),
			in(5, flagSYN, 129), {op: "attach", id: 5},
			in(5, 0, 129, 3), {op: "abort", id: 3}},
			excess: 2 * f129, drops: map[uint32]int{3: 1}},
		// Proves SPEC §11 ("Proposed for phase P"): a frame whose excess cannot fit even with every other stream reset has its own stream reset, and is not charged (P-C15b).
		{name: "no room at all: the arriving stream alone", limit: f129, steps: []step{
			in(3, flagSYN, 129), {op: "attach", id: 3}, in(3, 0, 129, 3), {op: "abort", id: 3}},
			drops: map[uint32]int{3: 1}},
		// Proves SPEC §11 ("Proposed for phase P"): a stream the application does not have yet whose excess finds no room ends the tunnel (P-C15b).
		{name: "no room before the application has it", limit: f129, steps: []step{
			in(3, flagSYN, 129), {op: "in", h: data(3, 0, 129), err: errFrameFlood}},
			excess: f129},
		// Proves SPEC §11 ("Proposed for phase P"): the control stream is reset only for its own frames, never to make room for another stream's (P-C15b).
		{name: "the control stream is not reset for others", limit: 6 * f129, steps: []step{
			in(1, flagSYN, 129), {op: "control", id: 1}, in(1, 0, 129), in(1, 0, 129), in(1, 0, 129),
			in(3, flagSYN, 129), {op: "attach", id: 3}, in(3, 0, 129), in(3, 0, 129, 3), {op: "abort", id: 3}},
			excess: 4 * f129, drops: map[uint32]int{3: 1}},
		// Proves SPEC §11 ("Proposed for phase P"): a stream ended both ways counts its unread bytes as excess, given back as they are read (P-C15b).
		{name: "a FIN each way moves the unread bytes to the excess", limit: 1 << 20, steps: []step{
			in(3, flagSYN, 129), {op: "attach", id: 3}, in(3, flagFIN, 129), {op: "out", h: win(3, flagFIN)},
			{op: "read", id: 3, n: 129}},
			excess: f129 + frameOverhead + 129},
		{name: "then closed by the application", limit: 1 << 20, steps: []step{
			in(3, flagSYN, 129), {op: "attach", id: 3}, in(3, flagFIN, 129), {op: "out", h: win(3, flagFIN)}, {op: "forget", id: 3}},
			drops: map[uint32]int{3: 1}},
		// Proves SPEC §11 ("Proposed for phase P"): a RST either way gives the stream's excess back and the application's stream lets go of the library's (P-C15b).
		{name: "a RST received", limit: 1 << 20, steps: []step{
			in(3, flagSYN, 129), {op: "attach", id: 3}, in(3, 0, 129), {op: "in", h: win(3, flagRST)}},
			drops: map[uint32]int{3: 1}},
		// Proves SPEC §11 ("Proposed for phase P"): a stream the application has closed stays charged while the library still receives on it (P-C15b).
		{name: "closed, still received", limit: 1 << 20, steps: []step{
			in(3, flagSYN, 129), {op: "attach", id: 3}, {op: "out", h: win(3, flagFIN)}, {op: "forget", id: 3}, in(3, 0, 129)},
			excess: 2 * f129},
		// Proves SPEC §11 ("Proposed for phase P"): when the session ends every stream's excess is given back and every stream lets go of the library's (P-C15b).
		{name: "the session ends", limit: 1 << 20, steps: []step{
			in(3, flagSYN, 129), {op: "attach", id: 3}, in(5, flagSYN, 129), {op: "attach", id: 5}, in(7, flagSYN, 129), {op: "end"}, in(9, flagSYN, 129)},
			drops: map[uint32]int{3: 1, 5: 1}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			b := &budget{excessLimit: r.limit}
			g := newFrameLedger(false, b)
			conns := map[uint32]*fakeConn{}
			conn := func(id uint32) *fakeConn {
				if conns[id] == nil {
					conns[id] = &fakeConn{id: id}
				}
				return conns[id]
			}
			for i, s := range r.steps {
				switch s.op {
				case "in":
					got, err := g.received(s.h)
					var ids []uint32
					for _, c := range got {
						ids = append(ids, c.(*fakeConn).id)
					}
					if !errors.Is(err, s.err) || !slices.Equal(ids, s.reset) {
						t.Fatalf("step %d: reset %v, %v; want %v, %v", i, ids, err, s.reset, s.err)
					}
				case "out":
					g.sent(s.h)
				case "attach":
					g.attach(s.id, conn(s.id), true)
				case "control":
					g.attach(s.id, conn(s.id), false)
				case "read":
					g.read(s.id, s.n)
				case "forget":
					g.forget(s.id)
				case "abort":
					g.aborted(s.id)
				case "end":
					g.end()
				}
				if b.excessInUse() != g.charged() {
					t.Fatalf("step %d: budget %d, streams %d", i, b.excessInUse(), g.charged())
				}
			}
			if got := b.excessInUse(); got != r.excess {
				t.Errorf("excess %d, want %d", got, r.excess)
			}
			for id, c := range conns {
				if c.drops != r.drops[id] {
					t.Errorf("stream %d let go %d times, want %d", id, c.drops, r.drops[id])
				}
			}
		})
	}
}
