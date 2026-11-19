package tunnel

import (
	"errors"
	"math"
	"sync"

	yamux "github.com/libp2p/go-yamux/v5"
)

// Red's memory for what machines send (SPEC §11, "Proposed for phase P",
// P-C15; audit D2). What the library keeps in memory for a stream is what
// the other side sent that this side has not read, and the stream's receive
// window bounds it. A machine, or visitors that never read, can keep every
// window full, so red budgets the windows: each tunnel's within
// Config.WindowMemory, all of a process's tunnels within one Memory.
//
// The honest worst case, with internal/red's limits (limits.go: 2,000
// connections, of which browsers stop 200 short, so 1,800 browsers; 1,000
// a machine):
//
//   - One tunnel: 128 MiB of windows, the control stream's 256 KiB
//     included, plus at most one 256 KiB window of a stream the machine
//     opened, which red resets at once. With no growth that is
//     128 MiB / 256 KiB = 512 windows: the control stream and 511 browser
//     streams, below the 1,000 connections a machine may have. Growth is at
//     most 64 MiB of it (windowGrowthBudget), so at least 256 windows stay
//     for initial ones.
//   - A process: 512 MiB (ProcessWindowMemory) of browser windows and
//     growth, plus, never refused, each connected tunnel's control window
//     and one transient window: 512 MiB + T × 512 KiB for T tunnels. The
//     1,800 browsers alone could ask for 1,800 × 256 KiB = 450 MiB, so the
//     shared budget binds only once windows have grown.
//   - Bytes on the heap for each byte of window: about 1 for the frames an
//     honest machine sends (TestStalledStreamsRetainTheirWindows measures
//     it), and at most 2.5 for frames of any size a hostile one chooses
//     (P-C15a, ledger.go): a stream holding U unread bytes costs at most
//     2.25 U + 64 KiB, as its unread frames are limited to 1,024 and one
//     for each 256 bytes, and a stream past that is reset. Before that rule
//     one-byte frames cost about 27 bytes for each (TestFrameCost,
//     TestHostileTinyFramesAtRed). So one tunnel's 128 MiB of windows, with
//     at most 513 streams, cost at most 2.25 × 128.5 MiB + 513 × 64 KiB,
//     about 321 MiB; the process's 512 MiB, with at most one stream for each
//     256 KiB of it, at most 2.5 × 512 MiB = 1.25 GiB, plus 2.5 × 512 KiB
//     for each connected tunnel's control and transient windows. That is
//     more than red's unit allows (MemoryMax=1G) only when machines that
//     are hostile together fill the whole shared budget with frames of
//     hostile sizes that red does not read: one machine alone stays within
//     its 321 MiB, and three within 963 MiB.
//   - Not counted here: red's own buffers for each browser connection (its
//     copies in each direction), goroutine stacks, and the kernel's socket
//     buffers.

// ProcessWindowMemory is the budget P-C15 gives the receive windows of all
// of one red process's tunnels together: 512 MiB, internal/red's 2,000
// connections at 256 KiB each.
const ProcessWindowMemory = 512 << 20

// Memory is a budget of receive-window bytes shared by the tunnels of one
// process. Its methods are safe for use by several goroutines.
type Memory struct {
	limit int

	mu   sync.Mutex
	used int
}

// NewMemory returns a budget of limit bytes; a limit that is not positive
// is ProcessWindowMemory.
func NewMemory(limit int) *Memory {
	if limit <= 0 {
		limit = ProcessWindowMemory
	}
	return &Memory{limit: limit}
}

// Used returns the bytes the budget counts now.
func (m *Memory) Used() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.used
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

	mu     sync.Mutex
	used   int // every window and hold of the session
	growth int // the part of used that is growth beyond initial windows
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
