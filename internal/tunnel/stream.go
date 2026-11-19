package tunnel

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
)

// coalesceSize is the most a browser stream gathers before it writes, and
// coalesceBurst how many small writes go out at once in each gather.
const (
	coalesceSize  = 16 << 10
	coalesceBurst = 4
)

// stream is a multiplexed stream as this package's ends use it. Its reads
// are counted off the session's frameLedger, and a browser stream gathers
// small writes into fewer frames (P-C15a): a browser, or a service, that
// writes one byte at a time would otherwise send one frame for each, and
// make the other side hold one buffer for each.
//
// The rule, for a browser stream, in rounds of gather that start with the
// first write after the last round: a write goes out at once, as one frame
// or more, when it is of coalesceSize bytes or more, or when nothing is kept
// and fewer than coalesceBurst small writes went out at once in this round
// (an interactive exchange, a write now and then, is not delayed).
// Otherwise it is kept, and what is kept goes out together at the end of the
// round, or as soon as it reaches coalesceSize. So a stream sends at most
// coalesceBurst + 1 frames of less than coalesceSize bytes in each gather,
// whatever its writer does.
//
// It holds the library's stream until the ledger lets go of it (drop),
// once its bytes can never be read: from then on its calls fail with
// net.ErrClosed, and the library's buffers are freed even while the
// application keeps the stream.
type stream struct {
	mux    atomic.Pointer[yamux.Stream]
	id     uint32
	ledger *frameLedger

	// gather is how long a small write waits for others; 0 writes each at
	// once (the control stream, or Config.Coalesce negative). closeLimit
	// bounds the last write after Close.
	gather     time.Duration
	closeLimit time.Duration

	mu      sync.Mutex
	buf     []byte
	timer   *time.Timer
	round   time.Time // when this round of gather started
	quick   int       // small writes sent at once in this round
	err     error     // a write that failed other than by its deadline: for good
	late    error     // a write of kept bytes that missed its deadline: once
	closed  bool
	endOnce sync.Once
}

// wrap returns st as an application's stream, known to the ledger.
func (c *core) wrap(st *yamux.Stream, browser bool) *stream {
	s := &stream{id: st.StreamID(), ledger: c.ledger, closeLimit: c.cfg.DeadAfter}
	s.mux.Store(st)
	if browser {
		s.gather = c.cfg.Coalesce
	}
	c.ledger.attach(s.id, s, browser)
	return s
}

// drop lets go of the library's stream (see ledger).
func (s *stream) drop() { s.mux.Store(nil) }

// StreamID returns the library's identifier of the stream.
func (s *stream) StreamID() uint32 { return s.id }

func (s *stream) Read(p []byte) (int, error) {
	st := s.mux.Load()
	if st == nil {
		return 0, net.ErrClosed
	}
	n, err := st.Read(p)
	if n > 0 {
		s.ledger.read(s.id, n)
	}
	return n, err
}

// write writes p on the library's stream.
func (s *stream) write(p []byte) (int, error) {
	st := s.mux.Load()
	if st == nil {
		return 0, net.ErrClosed
	}
	return st.Write(p)
}

// LocalAddr and RemoteAddr are the session's addresses.
func (s *stream) LocalAddr() net.Addr {
	if st := s.mux.Load(); st != nil {
		return st.LocalAddr()
	}
	return nil
}

func (s *stream) RemoteAddr() net.Addr {
	if st := s.mux.Load(); st != nil {
		return st.RemoteAddr()
	}
	return nil
}

func (s *stream) SetDeadline(t time.Time) error {
	if st := s.mux.Load(); st != nil {
		return st.SetDeadline(t)
	}
	return net.ErrClosed
}

func (s *stream) SetReadDeadline(t time.Time) error {
	if st := s.mux.Load(); st != nil {
		return st.SetReadDeadline(t)
	}
	return net.ErrClosed
}

func (s *stream) SetWriteDeadline(t time.Time) error {
	if st := s.mux.Load(); st != nil {
		return st.SetWriteDeadline(t)
	}
	return net.ErrClosed
}

// Write sends p, or, on a browser stream, keeps a small p to send with what
// follows within gather. An error writing what was kept is returned by the
// next Write or CloseWrite: a missed deadline once, as the library reports
// it (the bytes not sent stay kept), any other error for good.
func (s *stream) Write(p []byte) (int, error) {
	if s.gather <= 0 {
		return s.write(p)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.takeErr(); err != nil {
		return 0, err
	}
	if s.closed {
		return 0, net.ErrClosed
	}
	if len(s.buf)+len(p) > coalesceSize {
		if s.flushLocked() != nil {
			return 0, s.takeErr()
		}
	}
	now := time.Now()
	if s.timer == nil && now.Sub(s.round) >= s.gather {
		s.round, s.quick = now, 0
	}
	if len(p) >= coalesceSize || len(s.buf) == 0 && s.timer == nil && s.quick < coalesceBurst {
		n, err := s.write(p)
		if len(p) < coalesceSize {
			s.quick++
		}
		if err != nil && !timedOut(err) {
			s.err = err
		}
		return n, err
	}
	s.buf = append(s.buf, p...)
	if len(s.buf) >= coalesceSize {
		// p is taken; an error is the next call's.
		_ = s.flushLocked()
		return len(p), nil
	}
	if s.timer == nil {
		s.timer = time.AfterFunc(max(s.round.Add(s.gather).Sub(now), 0), s.flushLater)
	}
	return len(p), nil
}

func (s *stream) flushLater() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.timer = nil
	if !s.closed {
		_ = s.flushLocked()
	}
}

// takeErr returns the error a write of kept bytes left, if any.
func (s *stream) takeErr() error {
	if s.err != nil {
		return s.err
	}
	err := s.late
	s.late = nil
	return err
}

// flushLocked writes what is kept. The caller holds mu.
func (s *stream) flushLocked() error {
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	if s.err != nil {
		return s.err
	}
	if len(s.buf) == 0 {
		return nil
	}
	n, err := s.write(s.buf)
	s.buf = s.buf[:copy(s.buf, s.buf[n:])]
	if len(s.buf) == 0 && cap(s.buf) > 4<<10 {
		s.buf = nil
	}
	if err != nil {
		if timedOut(err) {
			s.late = err
		} else {
			s.err = err
		}
	}
	return err
}

func timedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// CloseWrite sends what is kept and then the end of this direction.
func (s *stream) CloseWrite() error {
	s.mu.Lock()
	err := s.flushLocked()
	if err != nil {
		err = s.takeErr()
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	st := s.mux.Load()
	if st == nil {
		return net.ErrClosed
	}
	return st.CloseWrite()
}

// Close ends the stream without waiting on the other side: reads end at
// once, and what is kept is sent, within closeLimit, before the stream's
// end; a write still waiting for window is given the same time.
func (s *stream) Close() error {
	s.endOnce.Do(func() {
		st := s.mux.Load()
		if st == nil {
			s.ledger.forget(s.id)
			return
		}
		if s.gather <= 0 {
			_ = st.Close()
			s.ledger.forget(s.id)
			return
		}
		_ = st.CloseRead()
		if s.mu.TryLock() {
			if len(s.buf) == 0 {
				s.endLocked()
				s.mu.Unlock()
				return
			}
			s.mu.Unlock()
		}
		_ = st.SetWriteDeadline(time.Now().Add(s.closeLimit))
		go func() {
			s.mu.Lock()
			_ = s.flushLocked()
			s.endLocked()
			s.mu.Unlock()
		}()
	})
	return nil
}

// endLocked closes the stream. The caller holds mu.
func (s *stream) endLocked() {
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.closed = true
	s.buf = nil
	if st := s.mux.Load(); st != nil {
		_ = st.Close()
	}
	s.ledger.forget(s.id)
}

// Reset ends the stream at once, dropping what is kept.
func (s *stream) Reset() error {
	s.abort()
	return nil
}

// abort is Reset; it may be called more than once, also after Close. The
// stream is reset, and the ledger has let go of it (aborted), before abort
// returns; what it kept is dropped as soon as no write holds it.
func (s *stream) abort() {
	s.endOnce.Do(func() {})
	if st := s.mux.Load(); st != nil {
		_ = st.Reset()
	}
	s.ledger.aborted(s.id)
	go func() {
		s.mu.Lock()
		if s.timer != nil {
			s.timer.Stop()
			s.timer = nil
		}
		s.closed = true
		s.buf = nil
		s.mu.Unlock()
	}()
}
