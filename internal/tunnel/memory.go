package tunnel

import (
	"errors"
	"math"
	"sync"

	yamux "github.com/libp2p/go-yamux/v5"
)

// What each end keeps for what the other sends (SPEC §11, "Proposed for
// phase P", P-C15, P-C15b; audit D2). What the library keeps for a stream is
// what the other side sent that this side has not read: the bytes, which the
// stream's receive window bounds, in buffers that round each frame up to a
// power of two, with a little bookkeeping for each (ledger.go). A peer, or
// visitors that never read, can keep every window full, of frames of any
// size. So each session's budget counts two things, and together they are
// what its streams hold on the heap (TestHostileFramesHeldWithinBudgetAtRed
// and AtBlue measure it, within 1.2 per cent, for frames of 1 to 65,535
// bytes):
//
//   - windows: every stream's receive window, initial ones included, from
//     the time the library grants it until it gives it back. On red they are
//     refused past Config.WindowMemory, and past the process's Memory, as
//     P-C15 decided: a stream whose window does not fit is not opened. On
//     blue they are bounded by its stream limit.
//   - excess: what the streams hold beyond the bytes their windows count
//     (streamExcess), charged as each frame header passes, before the
//     library keeps the frame, and given back as the application reads.
//     Past Config.ExcessMemory, or the process's Memory's eighth, the streams
//     that hold the most are reset (pickVictims), before the frame reaches
//     the library.
//
// The two have limits of their own because a window is granted before
// anything is sent on it: with one limit for both, a machine with every
// window granted and idle would have no room left for any frame's rounding,
// and every stream that received one would be reset.
//
// What that guarantees, with internal/red's limits (limits.go: 2,000
// connections, of which browsers stop 200 short, so 1,800 browsers; 1,000 a
// machine) and blue's (1,000 streams):
//
//   - One machine's tunnel at red: 128 MiB of windows (the control stream's
//     included; at most 64 MiB of it growth, windowGrowthBudget), plus at
//     most one 256 KiB window of a stream the machine opened, which red
//     resets at once, plus 16 MiB of excess: at most 144.25 MiB. With no
//     growth the windows are the control stream and 511 browser streams.
//   - A red process: 512 MiB of windows (ProcessWindowMemory) plus, never
//     refused, each connected tunnel's control window and one transient
//     window, plus 64 MiB of excess: 576 MiB + T × 512 KiB for T tunnels.
//     The excess of a stream ended both ways, whose window the library has
//     given back while its bytes wait for the application, moves from the
//     windows to the excess: the sum does not grow.
//   - Blue: 1,001 initial windows (1,000 browser streams and the control
//     stream), 250.25 MiB, plus 64 MiB of growth, plus 16 MiB of excess:
//     330.25 MiB.
//   - Not counted: about 1.5 KiB of the library's and this package's for each
//     open stream (1.5 MiB for 1,000), red's own buffers for each browser
//     connection (its copies in each direction), goroutine stacks, and the
//     kernel's socket buffers.
//
// Before P-C15b the budget counted windows only, and a window of frames of
// hostile sizes cost up to 2.5 times its bytes: 321 MiB for one machine's
// tunnel and 1.25 GiB for red's 512 MiB, over its unit's MemoryMax=1G; a
// stream reset while red's application still held it kept its buffers with
// nothing counting them (TestResetStreamsLetGoAtRed). Honest TLS records of
// 16,406 bytes cost 1.7 times their bytes; this package's streams now write
// them in pieces that cost about their bytes (framePiece,
// TestHonestFramesCost).

// ProcessWindowMemory is the budget P-C15 gives the receive windows of all
// of one red process's tunnels together: 512 MiB, internal/red's 2,000
// connections at 256 KiB each, so that every browser red takes has room for
// its stream's window. The process's excess may add an eighth of it.
const ProcessWindowMemory = 512 << 20

// excessShare: a budget of W bytes of windows allows W/excessShare bytes of
// excess (ledger.go) on top of them. Honest traffic needs little: TLS records
// written in pieces (framePiece) hold 2.5 per cent beyond their bytes when
// nothing reads them (TestHonestFramesCost), so an eighth lets every window
// stall at once with room to spare. A peer that writes records whole, as
// stage-2 builds did, holds 73 per cent beyond: an eighth then lets a sixth
// of the windows stall before the streams holding most are reset.
const excessShare = 8

// Memory is a budget shared by the tunnels of one process: of receive-window
// bytes, and of excess, what the streams hold beyond their windows' bytes.
// Its methods are safe for use by several goroutines.
type Memory struct {
	limit       int
	excessLimit int

	mu     sync.Mutex
	used   int
	excess int
}

// NewMemory returns a budget of limit bytes of windows, and limit/8 of
// excess; a limit that is not positive is ProcessWindowMemory.
func NewMemory(limit int) *Memory {
	if limit <= 0 {
		limit = ProcessWindowMemory
	}
	return &Memory{limit: limit, excessLimit: limit / excessShare}
}

// Used returns the window bytes the budget counts now.
func (m *Memory) Used() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.used
}

// Excess returns the excess the budget counts now.
func (m *Memory) Excess() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.excess
}

// take counts n bytes if they fit.
func (m *Memory) take(n int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.used+n > m.limit {
		return false
	}
	m.used += n
	return true
}

// force counts n bytes whether or not they fit.
func (m *Memory) force(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.used += n
}

func (m *Memory) give(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.used -= n
}

// excessNeed returns how many bytes of excess must be given back before n
// more fit; 0 when they fit. The caller holds m.mu.
func (m *Memory) excessNeed(n int) int { return max(m.excess+n-m.excessLimit, 0) }

// budget is one session's account of its receive windows. The library asks
// it through its MemoryManager interface, one span for each stream: for the
// stream's initial window at priority 255, and for each growth of the window
// at a lower one.
//
// The library refuses a stream whose initial window is refused, but in
// OpenStream it does so after taking one of its places for streams not yet
// acknowledged, and never gives that place back: refused there, enough
// streams would wedge the session for good. So an initial window is never
// refused at priority 255. Red instead takes a hold for a stream's initial
// window before OpenStream (hold), refuses the stream if the hold does not
// fit, and gives the hold back once OpenStream has returned, by when the
// stream's own span carries the window or there is no stream. While both
// are counted, a window is counted twice: a hold is refused early, never
// late, so what the spans carry stays within the limits.
//
// The windows granted at priority 255 without a hold are those of the
// control stream (one each session, opened first), of the streams blue opens
// and red resets at once (one at a time: given back before the next frame is
// read), and every window on blue's side. They are counted but never
// refused, so browsers that have spent the budget cannot take the control
// stream's window: the control path keeps working.
type budget struct {
	// limit is the session's limit on all its windows; 0 means none (blue,
	// whose initial windows MaxStreams bounds).
	limit int
	// shared is the limit of all the process's sessions; nil means none.
	shared *Memory

	// excessLimit is the session's limit on its streams' excess
	// (ledger.go), what they hold beyond their windows' bytes.
	excessLimit int

	mu     sync.Mutex
	used   int // every window and hold of the session
	growth int // the part of used that is growth beyond initial windows
	excess int
}

// takeExcess counts n bytes of excess if they fit within the session's
// limit and the shared one, and returns 0; otherwise it counts nothing and
// returns how many bytes must be given back first, the larger of the two
// shortfalls.
func (b *budget) takeExcess(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	need := max(b.excess+n-b.excessLimit, 0)
	if b.shared != nil {
		b.shared.mu.Lock()
		defer b.shared.mu.Unlock()
		need = max(need, b.shared.excessNeed(n))
	}
	if need > 0 {
		return need
	}
	b.excess += n
	if b.shared != nil {
		b.shared.excess += n
	}
	return 0
}

// forceExcess counts n bytes of excess whether or not they fit.
func (b *budget) forceExcess(n int) { b.addExcess(n) }

// giveExcess gives back n bytes of excess.
func (b *budget) giveExcess(n int) { b.addExcess(-n) }

func (b *budget) addExcess(n int) {
	if n == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.excess += n
	if b.shared != nil {
		b.shared.mu.Lock()
		b.shared.excess += n
		b.shared.mu.Unlock()
	}
}

// excessInUse returns the excess the session counts now.
func (b *budget) excessInUse() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.excess
}

// hold counts an initial window for a stream about to be opened, if it fits
// within the session's limit and the shared one.
func (b *budget) hold() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit > 0 && b.used+initialWindow > b.limit {
		return false
	}
	if b.shared != nil && !b.shared.take(initialWindow) {
		return false
	}
	b.used += initialWindow
	return true
}

// unhold gives back what hold counted.
func (b *budget) unhold() { b.give(initialWindow, 0) }

// initial counts an initial window granted at priority 255; it is never
// refused.
func (b *budget) initial(size int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used += size
	if b.shared != nil {
		b.shared.force(size)
	}
}

// grow counts size bytes of window growth, if they fit within the growth
// limit, the session's limit and the shared one.
func (b *budget) grow(size int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.growth+size > windowGrowthBudget {
		return false
	}
	if b.limit > 0 && b.used+size > b.limit {
		return false
	}
	if b.shared != nil && !b.shared.take(size) {
		return false
	}
	b.used += size
	b.growth += size
	return true
}

// give returns size bytes, growth of them growth.
func (b *budget) give(size, growth int) {
	if size <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= size
	b.growth -= growth
	if b.shared != nil {
		b.shared.give(size)
	}
}

// inUse returns the bytes the session counts now.
func (b *budget) inUse() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

func (b *budget) newSpan() (yamux.MemoryManager, error) { return &span{b: b}, nil }

// span is one stream's part of a budget.
type span struct {
	b       *budget
	mu      sync.Mutex
	initial int // granted at priority 255
	grown   int // granted at lower priorities
	done    bool
}

var errBudget = errors.New("tunnel: window budget spent")

// ReserveMemory grants a stream's initial window, asked for at priority 255,
// always (see budget), and growth only within the budget.
func (s *span) ReserveMemory(size int, prio uint8) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done || size < 0 {
		return errBudget
	}
	if prio == math.MaxUint8 {
		s.b.initial(size)
		s.initial += size
		return nil
	}
	if !s.b.grow(size) {
		return errBudget
	}
	s.grown += size
	return nil
}

// ReleaseMemory gives back size bytes, growth first. The library does not
// call it today; it is kept exact in case it does.
func (s *span) ReleaseMemory(size int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done || size <= 0 {
		return
	}
	size = min(size, s.initial+s.grown)
	growth := min(size, s.grown)
	s.grown -= growth
	s.initial -= size - growth
	s.b.give(size, growth)
}

// Done gives back all of the stream's windows. The library calls it when
// the stream is closed or reset, by either side, when opening it failed, and
// for each stream when the session ends; it may call it more than once, and
// only the first counts.
func (s *span) Done() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return
	}
	s.done = true
	s.b.give(s.initial+s.grown, s.grown)
	s.initial, s.grown = 0, 0
}
