package blue

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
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

// bodyMeter is a request body that keeps the rule. Before each read it sets
// the connection's (HTTP/1) or the stream's (HTTP/2) read deadline to the
// moment the rule would be broken, so that a client that sends nothing cannot
// hold a read for ever; a read that reaches it ends the request.
type bodyMeter struct {
	body   io.ReadCloser
	length int64 // the body's length if known, else -1
	rc     *http.ResponseController
	now    func() time.Time
	window time.Duration
	need   int64

	mu       sync.Mutex
	finished bool // the handler is done; rc may no longer be used
	broken   bool
	read     int64 // bytes read in all
	waited   time.Duration
	got      int64
	// While a read is under way: when it began and how long it may wait.
	reading  bool
	began    time.Time
	allowing time.Duration
}

func newBodyMeter(body io.ReadCloser, length int64, rc *http.ResponseController, lim limits, now func() time.Time) *bodyMeter {
	need := lim.bodyRate * int64(lim.bodyWindow) / int64(time.Second)
	if need < 1 {
		need = 1
	}
	return &bodyMeter{body: body, length: length, rc: rc, now: now, window: lim.bodyWindow, need: need}
}

func (m *bodyMeter) Read(p []byte) (int, error) {
	m.mu.Lock()
	if m.finished || m.broken {
		m.mu.Unlock()
		return 0, errBodyEnded
	}
	began := m.now()
	allow := bodyAllowance(m.waited, m.got, m.window, m.need)
	if m.length >= 0 && m.read >= m.length {
		// All of a body of known length has arrived; what remains is the
		// end, which needs nothing from the network. No deadline is left
		// for the server's own read that follows the end of a body.
		_ = m.rc.SetReadDeadline(time.Time{})
	} else {
		_ = m.rc.SetReadDeadline(began.Add(allow))
	}
	m.reading, m.began, m.allowing = true, began, allow
	m.mu.Unlock()

	n, err := m.body.Read(p)
	d := m.now().Sub(began)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.reading = false
	m.read += int64(n)
	var slow bool
	m.waited, m.got, slow = bodyStep(m.waited, m.got, d, int64(n), m.window, m.need)
	if slow || (err != nil && isTimeout(err)) {
		m.broken = true
		return 0, errSlowBody
	}
	if err == io.EOF && !m.finished {
		_ = m.rc.SetReadDeadline(time.Time{})
	}
	return n, err
}

// Close does nothing: the server closes the request's body.
func (m *bodyMeter) Close() error { return nil }

// broke reports whether the body broke the rule: a read found it so, or a
// read under way has waited as long as it may.
func (m *bodyMeter) broke() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.broken || (m.reading && m.now().Sub(m.began) >= m.allowing)
}

// finish is called when the handler returns: no read after it touches the
// connection. It clears blue's read deadline, unless the body broke the rule,
// and reports whether it did.
func (m *bodyMeter) finish() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	broken := m.broken || (m.reading && m.now().Sub(m.began) >= m.allowing)
	if !m.finished && !broken {
		_ = m.rc.SetReadDeadline(time.Time{})
	}
	m.finished = true
	return broken
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
