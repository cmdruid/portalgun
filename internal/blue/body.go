package blue

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// The slowest request body (SPEC §11). Only time blue spends waiting for the
// client counts: a read of the body that returns at once, from what has
// already arrived, adds nothing, and while the service is slow to read, blue
// is not reading and nothing is counted. The time spent waiting is cut into
// windows of BodyWindow; each must bring at least BodyWindow × BodyRate bytes,
// or the request is ended. A body that ends sooner is never refused.

// bodyStep accounts one read of the body that waited d and brought n bytes,
// in the window so far waited and got. It returns the window's new state and
// whether the body broke the rule. Bytes that arrive when the read returns
// count toward the window in which they arrived.
func bodyStep(waited time.Duration, got int64, d time.Duration, n int64, window time.Duration, need int64) (time.Duration, int64, bool) {
	if d < 0 {
		d = 0
	}
	total := waited + d
	if total < window {
		return total, got + n, false
	}
	// The window closed during this read, with what it had before it.
	if got < need {
		return total, got, true
	}
	// The next window began during the read; if it too is over, it brought
	// nothing.
	rest := total - window
	if rest >= window {
		return rest, 0, true
	}
	return rest, n, false
}

// bodyAllowance is how long the next read may wait before the rule is
// broken, given the window's state: the rest of this window if it has not
// yet brought enough, and the next window too if it has.
func bodyAllowance(waited time.Duration, got int64, window time.Duration, need int64) time.Duration {
	rest := window - waited
	if got >= need {
		rest += window
	}
	return rest
}

// afterFunc calls f in its own goroutine once d has passed, unless the stop
// it returns is called first; stop reports whether it was in time. In
// production it is time.AfterFunc.
type afterFunc func(d time.Duration, f func()) (stop func() bool)

// bodyMeter is a request body that keeps the rule. A read that has waited as
// long as the rule allows is cut: blue sets the read deadline of the
// connection (HTTP/1) or the stream (HTTP/2) to a moment long past, which
// ends the read at once, and with it the request.
//
// Blue never leaves a read deadline pending. The HTTP/2 server's read
// deadline for a stream is a timer which, when it fires, ends the stream's
// body for good, whether or not anything is reading it then. A deadline left
// set after a read returned fired while the proxy was busy passing the body
// on to a slow service, and a client that had sent everything in time was
// refused. So each read has a timer of blue's own, which does nothing unless
// that same read is still waiting when it fires.
type bodyMeter struct {
	body   io.ReadCloser
	length int64 // the body's length if known, else -1
	rc     *http.ResponseController
	now    func() time.Time
	after  afterFunc
	window time.Duration
	need   int64

	mu       sync.Mutex
	finished bool // the handler is done; rc may no longer be used
	broken   bool
	cut      bool // a read was cut: blue set a deadline in the past
	read     int64
	waited   time.Duration
	got      int64
	// While a read is under way: its number, when it began, how long it may
	// wait, and how to stop its timer (nil if it has none).
	reads    uint64
	reading  bool
	began    time.Time
	allowing time.Duration
	stop     func() bool
}

func newBodyMeter(body io.ReadCloser, length int64, rc *http.ResponseController, lim limits, now func() time.Time, after afterFunc) *bodyMeter {
	need := lim.bodyRate * int64(lim.bodyWindow) / int64(time.Second)
	if need < 1 {
		need = 1
	}
	return &bodyMeter{body: body, length: length, rc: rc, now: now, after: after, window: lim.bodyWindow, need: need}
}

func (m *bodyMeter) Read(p []byte) (int, error) {
	m.mu.Lock()
	if m.finished || m.broken {
		m.mu.Unlock()
		return 0, errBodyEnded
	}
	began := m.now()
	allow := bodyAllowance(m.waited, m.got, m.window, m.need)
	m.reads++
	m.reading, m.began, m.allowing, m.stop = true, began, allow, nil
	// Once all of a body of known length has arrived, what remains is the
	// end, which needs nothing from the network and is not timed.
	if m.length < 0 || m.read < m.length {
		read := m.reads
		m.stop = m.after(allow, func() { m.expire(read) })
	}
	m.mu.Unlock()

	n, err := m.body.Read(p)
	d := m.now().Sub(began)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stop != nil {
		// A timer that fires from here on finds this read over.
		m.stop()
		m.stop = nil
	}
	m.reading = false
	m.read += int64(n)
	var slow bool
	m.waited, m.got, slow = bodyStep(m.waited, m.got, d, int64(n), m.window, m.need)
	if slow || m.cut || (err != nil && isTimeout(err)) {
		m.broken = true
		if !m.cut {
			// Found slow by the count, with no read cut short. Nothing
			// may wait on this client again: not the proxy, and not the
			// server's own reading of what is left of the body before it
			// closes the connection. The deadline stays; the request is
			// over and the connection, or the stream, ends with it.
			m.cut = true
			_ = m.rc.SetReadDeadline(time.Unix(1, 0))
		}
		return 0, errSlowBody
	}
	return n, err
}

// expire is the timer of the read numbered read. If that read is still
// waiting, it has waited as long as the rule allows, and is cut; otherwise
// nothing is done.
func (m *bodyMeter) expire(read uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.finished || !m.reading || m.reads != read {
		return
	}
	m.cut = true
	_ = m.rc.SetReadDeadline(time.Unix(1, 0))
}

// Close does nothing: the server closes the request's body.
func (m *bodyMeter) Close() error { return nil }

// broke reports whether the body broke the rule: a read found it so, or a
// read under way has waited as long as it may.
func (m *bodyMeter) broke() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.broken || m.cut || (m.reading && m.now().Sub(m.began) >= m.allowing)
}

// finish is called when the handler returns: after it, no timer of blue's
// touches the connection. It reports whether the body broke the rule. The
// only deadline of blue's a connection can hold then is a cut's, and a cut
// ends the stream (HTTP/2) or the connection (HTTP/1).
func (m *bodyMeter) finish() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	broken := m.broken || m.cut || (m.reading && m.now().Sub(m.began) >= m.allowing)
	if m.stop != nil {
		m.stop()
		m.stop = nil
	}
	m.finished = true
	return broken
}

// unreadBody is the body of an HTTP/1.1 request that declares one, followed
// so that blue's own answer can end it (stallWriter). Go's server reads what
// is left of a body nothing read to its end, up to 256 KiB, as the answer
// is written or after the handler, with no limit of time (blue sets no
// ReadTimeout): a client that declares a body and never sends it would hold
// the connection, with no credential, after any answer blue gives itself.
// An HTTP/2 stream needs none of this: the server resets a stream whose
// body is left unread once its answer is written.
type unreadBody struct {
	io.ReadCloser
	rc *http.ResponseController
	// ended is set once a read has reached the body's end.
	ended atomic.Bool
}

func (b *unreadBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.ended.Store(true)
	}
	return n, err
}

// end ends a body nothing read to its end: the connection's read deadline
// is set long past, so that the server's own reading of the rest fails at
// once and the connection is closed after the answer. A body read to its
// end is left alone: the server is then waiting for the next request, by
// deadlines of its own.
func (b *unreadBody) end() {
	if !b.ended.Load() {
		_ = b.rc.SetReadDeadline(time.Unix(1, 0))
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
