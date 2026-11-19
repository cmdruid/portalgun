package tunnel

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"

	"github.com/cmdruid/portalgun/internal/testutil"
)

const win = initialWindow

// budgetStep is one call on a budget or one of its spans, and what it must
// return.
type budgetStep struct {
	op   string // hold, unhold, initial, grow, release, done
	span int
	n    int
	ok   bool
}

func TestBudgetAccounting(t *testing.T) {
	type row struct {
		name   string
		limit  int // 0: no session limit (blue)
		shared int // 0: no shared budget
		steps  []budgetStep
		used   int // the session's count at the end
		sused  int // the shared count at the end
	}
	rows := []row{
		// Proves SPEC §11 ("Proposed for phase P"): a stream's initial window is counted against the session's budget (P-C15).
		{name: "holds fit within the session's limit", limit: 3 * win,
			steps: []budgetStep{{op: "hold", ok: true}, {op: "hold", ok: true}, {op: "hold", ok: true}},
			used:  3 * win},
		// Proves SPEC §11 ("Proposed for phase P"): a stream whose initial window does not fit the session's budget is refused (P-C15).
		{name: "a hold beyond the session's limit is refused", limit: 2 * win,
			steps: []budgetStep{{op: "hold", ok: true}, {op: "hold", ok: true}, {op: "hold"}},
			used:  2 * win},
		// Proves SPEC §11 ("Proposed for phase P"): a stream whose initial window does not fit the process's budget is refused, and the session counts nothing for it (P-C15).
		{name: "a hold beyond the shared limit is refused", limit: 10 * win, shared: win,
			steps: []budgetStep{{op: "hold", ok: true}, {op: "hold"}},
			used:  win, sused: win},
		// Proves SPEC §11 ("Proposed for phase P"): a hold given back leaves nothing counted (P-C15).
		{name: "unhold gives the hold back", limit: 2 * win, shared: 2 * win,
			steps: []budgetStep{{op: "hold", ok: true}, {op: "unhold"}, {op: "hold", ok: true}, {op: "unhold"}}},
		// Proves SPEC §11 ("Proposed for phase P"): the control stream's window is granted when browsers have spent the budget (P-C15).
		{name: "an initial window at priority 255 is never refused", limit: win, shared: win,
			steps: []budgetStep{{op: "hold", ok: true}, {op: "initial", span: 0, ok: true}, {op: "hold"}},
			used:  2 * win, sused: 2 * win},
		// Proves SPEC §11 ("Proposed for phase P"): window growth stays within 64 MiB a session (P-C15).
		{name: "growth beyond the growth limit is refused", limit: 128 << 20,
			steps: []budgetStep{{op: "grow", n: windowGrowthBudget, ok: true}, {op: "grow", span: 1, n: 1}},
			used:  windowGrowthBudget},
		// Proves SPEC §11 ("Proposed for phase P"): window growth counts against the session's budget with the initial windows (P-C15).
		{name: "growth beyond the session's limit is refused", limit: 3 * win,
			steps: []budgetStep{{op: "initial", ok: true}, {op: "grow", n: win, ok: true}, {op: "grow", n: win + 1}, {op: "hold", ok: true}, {op: "grow", n: 1}},
			used:  3 * win},
		// Proves SPEC §11 ("Proposed for phase P"): window growth counts against the process's budget (P-C15).
		{name: "growth beyond the shared limit is refused", limit: 10 * win, shared: 2 * win,
			steps: []budgetStep{{op: "initial", ok: true}, {op: "grow", n: win, ok: true}, {op: "grow", n: 1}},
			used:  2 * win, sused: 2 * win},
		// Proves SPEC §11 ("Proposed for phase P"): a stream's end gives back its initial window and its growth, once (P-C15).
		{name: "done gives everything back, once", limit: 10 * win, shared: 10 * win,
			steps: []budgetStep{{op: "initial", ok: true}, {op: "grow", n: 100, ok: true}, {op: "initial", span: 1, ok: true},
				{op: "done"}, {op: "done"}, {op: "grow", n: 1}, {op: "initial"}},
			used: win, sused: win},
		// Proves SPEC §11 ("Proposed for phase P"): a release gives back growth first, and never more than the stream holds (P-C15).
		{name: "release gives growth back first", limit: 128 << 20,
			steps: []budgetStep{{op: "initial", ok: true}, {op: "grow", n: 100, ok: true}, {op: "release", n: 50},
				{op: "grow", n: windowGrowthBudget - 50, ok: true}, {op: "release", n: 10 * win}, {op: "done"}}},
		// Proves SPEC §11 ("Proposed for phase P"): blue's initial windows are bounded by its stream limit, not refused; its growth stays within 64 MiB (P-C15).
		{name: "blue: initial windows are not limited", limit: 0,
			steps: []budgetStep{{op: "initial", ok: true}, {op: "initial", span: 1, ok: true}, {op: "grow", n: windowGrowthBudget, ok: true}, {op: "grow", n: 1}},
			used:  2*win + windowGrowthBudget},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			b := &budget{limit: r.limit}
			var m *Memory
			if r.shared > 0 {
				m = NewMemory(r.shared)
				b.shared = m
			}
			spans := map[int]yamux.MemoryManager{}
			spanOf := func(i int) yamux.MemoryManager {
				if spans[i] == nil {
					spans[i], _ = b.newSpan()
				}
				return spans[i]
			}
			for i, s := range r.steps {
				var ok bool
				switch s.op {
				case "hold":
					ok = b.hold()
				case "unhold":
					b.unhold()
					ok = s.ok
				case "initial":
					ok = spanOf(s.span).ReserveMemory(win, 255) == nil
				case "grow":
					ok = spanOf(s.span).ReserveMemory(s.n, 128) == nil
				case "release":
					spanOf(s.span).ReleaseMemory(s.n)
					ok = s.ok
				case "done":
					spanOf(s.span).Done()
					ok = s.ok
				}
				if ok != s.ok {
					t.Fatalf("step %d (%s %d): granted %v, want %v", i, s.op, s.n, ok, s.ok)
				}
			}
			if got := b.inUse(); got != r.used {
				t.Errorf("session counts %d, want %d", got, r.used)
			}
			if m != nil {
				if got := m.Used(); got != r.sused {
					t.Errorf("shared counts %d, want %d", got, r.sused)
				}
			}
		})
	}
}

// redCounts is what red's end of p counts now.
func redCounts(p *pair) int { return p.red.impl.budget.inUse() }

// openN opens n browser streams from red and accepts them at blue.
func openN(t *testing.T, p *pair, n int) (reds, blues []net.Conn) {
	t.Helper()
	for range n {
		rs, bs := p.open(t, "203.0.113.7:4000")
		reds, blues = append(reds, rs), append(blues, bs)
	}
	return reds, blues
}

func mustRefuse(t *testing.T, r *Red) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if _, err := r.Open(ctx, mustAddrPort(t, "203.0.113.7:4001")); !errors.Is(err, ErrMemory) {
		t.Fatalf("Open with the budget spent: %v, want ErrMemory", err)
	}
}

// controlWorks sends a report larger than a stream's initial window from
// blue, and a grant from red, and requires both to arrive.
func controlWorks(t *testing.T, p *pair) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	big := []byte(`{"payload":"` + strings.Repeat("A", 600_000) + `","signature":"c2ln"}`)
	errc := make(chan error, 1)
	go func() { errc <- p.blue.Send(ctx, Message{Type: TypeReport, Envelope: big}) }()
	m, err := p.red.Receive(ctx)
	if err != nil || m.Type != TypeReport || len(m.Envelope) != len(big) {
		t.Fatalf("red's Receive: %v %v", m.Type, err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("blue's Send: %v", err)
	}
	go func() { errc <- p.red.Send(ctx, Message{Type: TypeGrant, Envelope: []byte(`{"g":1}`)}) }()
	if m, err := p.blue.Receive(ctx); err != nil || m.Type != TypeGrant {
		t.Fatalf("blue's Receive: %v %v", m.Type, err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("red's Send: %v", err)
	}
}

// fillWindow writes one window of data on c without waiting for it to be read.
func fillWindow(wg *sync.WaitGroup, c net.Conn, data []byte) {
	wg.Go(func() { _, _ = c.Write(data) })
}

// Proves SPEC §11 ("Proposed for phase P"): when a machine's budget is spent, a new stream is refused at once with ErrMemory, the tunnel stays up, the control messages still pass both ways, and streams already open still carry data (P-C15).
func TestMemorySpentRefusesOnlyNewStreams(t *testing.T) {
	cfg := fastConfig()
	cfg.WindowMemory = 8 * win // the control stream and 7 browser streams
	p := newPair(t, pairOpts{cfg: cfg})
	reds, blues := openN(t, p, 7)
	if got := redCounts(p); got != 8*win {
		t.Fatalf("red counts %d, want %d", got, 8*win)
	}
	// Every window full and unread: visitors that never read.
	data := make([]byte, win)
	var wg sync.WaitGroup
	for _, b := range blues {
		fillWindow(&wg, b, data)
	}
	wg.Wait()
	mustRefuse(t, p.red)
	if isClosed(p.red.Done()) || isClosed(p.blue.Done()) {
		t.Fatal("the refusal closed the tunnel")
	}
	controlWorks(t, p)

	// A stream already open still carries data both ways: its window, read
	// now, makes room for more.
	got := make([]byte, 2*win)
	wg.Go(func() { _, _ = blues[0].Write(data) })
	if _, err := io.ReadFull(reds[0], got); err != nil {
		t.Fatalf("reading a full stream: %v", err)
	}
	wg.Wait()
	if _, err := reds[0].Write([]byte("back")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(blues[0], make([]byte, 4)); err != nil {
		t.Fatal(err)
	}

	// A stream that ends makes room for another.
	reds[1].Close()
	testutil.Eventually(t, within, "the closed stream's window given back", func() bool { return redCounts(p) == 7*win })
	p.open(t, "203.0.113.7:4002")
	mustRefuse(t, p.red)
}

// Proves SPEC §11 ("Proposed for phase P"): the process's budget is shared by its tunnels: when one machine's streams have spent it, another's new stream is refused, its control messages still pass, and the room comes back when the first machine's streams end (P-C15).
func TestMemorySharedByTunnels(t *testing.T) {
	m := NewMemory(6 * win)
	cfg := fastConfig()
	cfg.Memory = m
	a := newPair(t, pairOpts{cfg: cfg})
	b := newPair(t, pairOpts{cfg: cfg})
	// Two control windows, then four browser streams spend it.
	reds, _ := openN(t, a, 4)
	if got := m.Used(); got != 6*win {
		t.Fatalf("shared counts %d, want %d", got, 6*win)
	}
	mustRefuse(t, a.red)
	mustRefuse(t, b.red)
	controlWorks(t, b)
	for _, r := range reds {
		r.Close()
	}
	testutil.Eventually(t, within, "the windows given back", func() bool { return m.Used() == 2*win })
	b.open(t, "203.0.113.7:4003")
}

// Proves SPEC §11 ("Proposed for phase P"): a stream's window is given back on every way it ends (closed by red, reset by red, reset by blue, closed by both, an open cancelled, the tunnel closed, the connection broken), and the budget ends at zero (P-C15).
func TestMemoryGivenBackOnEveryEnd(t *testing.T) {
	type reset interface{ Reset() error }
	ends := []struct {
		name    string
		end     func(t *testing.T, p *pair, red, blue net.Conn)
		session bool // the end takes the tunnel with it
	}{
		{name: "red closes", end: func(t *testing.T, p *pair, red, blue net.Conn) { red.Close() }},
		{name: "red resets", end: func(t *testing.T, p *pair, red, blue net.Conn) { red.(reset).Reset() }},
		{name: "blue resets", end: func(t *testing.T, p *pair, red, blue net.Conn) { blue.(reset).Reset() }},
		{name: "blue closes, then red", end: func(t *testing.T, p *pair, red, blue net.Conn) {
			blue.Close()
			if _, err := io.ReadAll(red); err != nil {
				t.Fatalf("red's read to the end: %v", err)
			}
			red.Close()
		}},
		{name: "abandoned, the tunnel closed", session: true, end: func(t *testing.T, p *pair, red, blue net.Conn) { p.red.Close() }},
		{name: "abandoned, blue closes the tunnel", session: true, end: func(t *testing.T, p *pair, red, blue net.Conn) { p.blue.Close() }},
		{name: "abandoned, the connection breaks", session: true, end: func(t *testing.T, p *pair, red, blue net.Conn) { p.redRawClose() }},
	}
	for _, e := range ends {
		t.Run(e.name, func(t *testing.T) {
			m := NewMemory(0)
			cfg := fastConfig()
			cfg.Memory = m
			cfg.WindowMemory = 16 * win
			p := newPair(t, pairOpts{cfg: cfg})
			reds, blues := openN(t, p, 5)
			// Some windows full, as a visitor that does not read leaves them.
			var wg sync.WaitGroup
			for _, b := range blues[:3] {
				fillWindow(&wg, b, make([]byte, win/2))
			}
			wg.Wait()
			// An open whose context has already ended, and one refused.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if c, err := p.red.Open(ctx, mustAddrPort(t, "203.0.113.7:4004")); err == nil {
				reds = append(reds, c)
				if bs, _, err := p.blue.Accept(context.Background()); err == nil {
					blues = append(blues, bs)
				}
			}
			for i := range reds {
				if !e.session {
					e.end(t, p, reds[i], blues[i])
				}
			}
			if e.session {
				e.end(t, p, nil, nil)
				waitDone(t, "red's end closed", p.red.Done())
				testutil.Eventually(t, within, "the session's budget at zero", func() bool { return redCounts(p) == 0 })
			} else {
				testutil.Eventually(t, within, "only the control window counted", func() bool { return redCounts(p) == win })
				p.red.Close()
				waitDone(t, "red's end closed", p.red.Done())
				testutil.Eventually(t, within, "the session's budget at zero", func() bool { return redCounts(p) == 0 })
			}
			testutil.Eventually(t, within, "the shared budget at zero", func() bool { return m.Used() == 0 })
		})
	}
}

// stallSlack is part of the tolerance of
// TestStalledStreamsRetainTheirWindows: the heap held for N full windows is
// within [0.8, 1.25] × N windows, plus 2 MiB for everything else the test
// keeps alive. The low end leaves room for garbage of the set-up that the
// first measure still counted.
const stallSlack = 2 << 20

// Proves SPEC §11 ("Proposed for phase P"): what red keeps for streams whose visitors never read is the windows the budget counts: measured on the heap, N full windows cost about N × 256 KiB, and the stream beyond the budget is refused (P-C15).
func TestStalledStreamsRetainTheirWindows(t *testing.T) {
	const n = 64 // 16 MiB of windows
	cfg := fastConfig()
	cfg.WindowMemory = (n + 1) * win
	p := newPair(t, pairOpts{cfg: cfg})
	reds, blues := openN(t, p, n)
	mustRefuse(t, p.red)
	data := make([]byte, win)
	before := liveHeap()
	var wg sync.WaitGroup
	for _, b := range blues {
		fillWindow(&wg, b, data)
	}
	wg.Wait()
	// A control message sent after the data reaches red after it, on the
	// same connection: when red has it, red has read every data frame.
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := p.blue.Send(ctx, Message{Type: TypeReport, Envelope: []byte(`{"r":1}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.red.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	want := int64(n * win)
	grew := int64(liveHeap()) - int64(before)
	t.Logf("%d full windows: live heap %+d kB for %d kB of window (%.2f×)", n, grew>>10, want>>10, float64(grew)/float64(want))
	if low, high := want*8/10, want*5/4+stallSlack; grew < low || grew > high {
		t.Fatalf("live heap grew %d kB for %d kB of window, want %d to %d kB", grew>>10, want>>10, low>>10, high>>10)
	}
	if got := redCounts(p); got != (n+1)*win {
		t.Fatalf("red counts %d, want %d", got, (n+1)*win)
	}
	// More writing is held back by the windows, not kept by red: each
	// stream holds exactly its window. Small writes are kept to go out
	// together (Config.Coalesce), so the deadline is reported by a write
	// after the one that could not go out.
	var late sync.WaitGroup
	for _, b := range blues {
		late.Go(func() {
			b.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			var err error
			for err == nil { // at most coalesceSize writes
				_, err = b.Write(data[:1])
			}
			if !isTimeout(err) {
				t.Errorf("writes beyond the window: %v, want a timeout", err)
			}
		})
	}
	late.Wait()
	buf := make([]byte, win)
	for i, r := range reds {
		if _, err := io.ReadFull(r, buf); err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
		r.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		if n, err := r.Read(buf); n != 0 || !isTimeout(err) {
			t.Fatalf("stream %d held %d bytes beyond its window (%v)", i, n, err)
		}
	}
}

// frameBound is what a stream holding u unread bytes may cost on the heap
// (ledger.go): twice its bytes, for the library's buffers of powers of two,
// and frameOverhead for each of at most 1,024 + u/256 frames.
func frameBound(u int) uint64 { return uint64(2*u + frameOverhead*(maxUnreadFrames+u/frameAllowance)) }

// The review's case toward red: a hostile machine fills a stream one byte a
// frame. The stream is reset at its limit of unread frames and the tunnel
// carries on; before the limit the window cost 6,892 kB (27 times).
//
// Proves SPEC §11 ("Proposed for phase P"): a stream that a machine fills with frames red does not read is reset at its limit of unread frames, alone, and costs red at most 2.25 times its unread bytes and 64 KiB (P-C15a).
func TestHostileTinyFramesAtRed(t *testing.T) {
	b0 := measure()
	r, raw := rawBlue(t, fastConfig())
	log := watchFrames(raw)
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if _, err := r.Open(ctx, mustAddrPort(t, "203.0.113.7:4005")); err != nil {
		t.Fatal(err)
	}
	wr := bufio.NewWriterSize(raw, 1<<20)
	wr.Write(frameHdr(frWindow, flACK, 1, 0))
	wr.Write(frameHdr(frWindow, flACK, 3, 0))
	for range win {
		wr.Write(dataFrame(3, 0, []byte{'x'}))
	}
	wr.Flush()
	log.awaitPong(t, raw, 11)
	if isClosed(r.Done()) {
		t.Fatal("closed")
	}
	if got := log.resets.Load(); got != 1 {
		t.Fatalf("%d streams reset, want 1", got)
	}
	b0.check(t, "tiny frames at red", frameBound(win), 20)
}

// What unread frames cost, measured at red for frames of several sizes
// filling 32 streams up to their limit of unread frames (or their window),
// none of them reset: the bound of ledger.go holds for each size, and a
// window costs at most 2.5 times its bytes. Measured (Go 1.26, amd64): 26
// to 34 bytes for each frame beyond its buffer; 2.2 times the window for
// frames of 129 bytes (buffers of 256), the worst.
//
// Proves SPEC §11 ("Proposed for phase P"): a stream's unread frames cost at most twice their bytes and 64 bytes a frame, so a full window at most 2.5 times its bytes (P-C15a).
func TestFrameCost(t *testing.T) {
	for _, size := range []int{1, 16, 129, 257, 1000} {
		r, raw := rawBlue(t, fastConfig())
		log := watchFrames(raw)
		ctx, cancel := context.WithTimeout(context.Background(), within)
		const k = 32
		for range k {
			if _, err := r.Open(ctx, mustAddrPort(t, "203.0.113.7:4005")); err != nil {
				t.Fatal(err)
			}
		}
		cancel()
		// The most frames of this size a stream may hold unread.
		frames := 0
		for (frames+1)*size <= win && unreadFramesFit(frames+1, (frames+1)*size) {
			frames++
		}
		before := liveHeap()
		wr := bufio.NewWriterSize(raw, 1<<20)
		wr.Write(frameHdr(frWindow, flACK, 1, 0))
		payload := make([]byte, size)
		for i := range k {
			id := uint32(3 + 2*i)
			wr.Write(frameHdr(frWindow, flACK, id, 0))
			for range frames {
				wr.Write(dataFrame(id, 0, payload))
			}
		}
		wr.Flush()
		log.awaitPong(t, raw, 11)
		if n := log.resets.Load(); n != 0 || isClosed(r.Done()) {
			t.Fatalf("size %d: %d streams reset, closed %v", size, n, isClosed(r.Done()))
		}
		grew := int64(liveHeap()) - int64(before)
		per := grew / k
		t.Logf("size %d: %d frames a stream, %d bytes; heap %d a stream (%.1f a frame, %.2f the window)",
			size, frames, frames*size, per, float64(per)/float64(frames), float64(per)/win)
		if bound := frameBound(frames * size); per > int64(bound) || 2*per > 5*win {
			t.Fatalf("size %d: %d bytes of heap a stream, bound %d and 2.5 windows", size, per, bound)
		}
	}
}
