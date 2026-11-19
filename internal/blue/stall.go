package blue

import (
	"bufio"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// What one browser can make blue hold, and the limits that bound it.
//
// Every browser is hostile. Before these limits a browser could open HTTP/2
// connections with a flow-control window of zero and hundreds of streams on
// each: blue forwarded every request, the service answered, and each handler
// blocked for ever writing into a stream that would take nothing, holding
// its goroutine, its buffers and its connection to the service. No idle or
// header limit fires on such a connection. Twenty of them from one address
// held 230 MB; a few addresses would pass the service manager's memory limit
// for blue (1 GB, SPEC §9, "accounts and confinement") and take every name
// down with it.
//
//   - MaxStreams (100) bounds the streams of one HTTP/2 connection, and
//     MaxRequests (1000) the requests being forwarded in the whole machine,
//     WebSocket connections included while they are open. An answer blue
//     writes itself holds no place, and has ownStall in place of WriteStall.
//   - WriteStall (30 s) ends a response that cannot make progress: each
//     piece of it, at most writePiece bytes, must be taken by the browser's
//     stream (HTTP/2) or connection (HTTP/1.1) within WriteStall of being
//     offered, or the stream is reset (the connection closed). The HTTP/2
//     connection as a whole is held to the same limit while it has bytes to
//     write (WriteByteTimeout).
//   - An HTTP/2 connection with nothing received for IdleLimit is pinged, and
//     closed when the ping is not answered within PingTimeout (15 s).
//
// The worst case, as it now stands, at the defaults. Measured (Go 1.26,
// amd64; 10 connections × 100 streams with a window of zero, the service
// answering 64 kB, in one process with the service, so an upper bound for
// blue's share): one blocked stream holds 71 kB of heap (the proxy's 32 kB
// copy buffer, the HTTP/2 write buffer, the round trip's buffers and the
// service's side of the loopback connection) and 28 kB of goroutine stacks
// (about five goroutines), some 100 kB in all. So:
//
//	requests in flight          MaxRequests              1000
//	  × what one blocked stream holds (measured)       × 100 kB  =  100 MB
//	  × request body not yet passed on, at most
//	    h2StreamWindow (HTTP/2) or the tunnel's
//	    stream window (HTTP/1.1, 256 kB)               × 256 kB  =  256 MB
//	  × the service's answer in the kernel's receive
//	    buffer of the loopback connection, charged to
//	    blue's memory (tcp_rmem's default, 128 kB)     × 128 kB  =  128 MB
//	browser connections         tunnel streams, at most  1000
//	  × TLS and HTTP state (measured)                  ×  65 kB  =   65 MB
//	  × the tunnel's receive window, which fills only
//	    while blue does not read the stream (a stalled
//	    handshake, for HandshakeLimit)                 × 256 kB  =  256 MB
//	the tunnel's window growth budget                            =   64 MB
//	what the tunnel's streams hold beyond their windows'
//	  bytes, whatever the frames' sizes (internal/tunnel,
//	  Config.ExcessMemory, P-C15b)                               =   16 MB
//	                                                     total  ≈  885 MB
//
// under the 1 GB limit (MemoryMax=1G, 1,024 MiB: about 140 MiB to spare),
// with every buffer full at once, which needs the service's help as well as
// the browsers'. The tunnel's lines are a bound, not an estimate: the
// tunnel counts every frame's buffer as the library rounds it, and resets
// the streams that hold the most when what they hold beyond their windows
// passes 16 MiB. Before that (P-C15b) frames of sizes chosen to waste the
// library's buffers, which a visitor can make red send by timing its
// segments, cost up to 2.25 times their bytes and 64 kB a stream: about
// 1.33 GB in all, should every stream be full of such frames at once.
// Before these limits the first line alone had no bound. The sum is of live
// heap: the Go runtime lets garbage grow to as much again before it collects
// unless a soft limit (GOMEMLIMIT) is set below MemoryMax, which the unit
// does not set yet. WriteStall ends what cannot move within 30 s;
// lowering MaxRequests, or h2StreamWindow, is what moves the total.
const (
	// writePiece is the most of a response offered to the browser at once:
	// progress is counted in pieces of this size, each given WriteStall.
	// The slowest download WriteStall's default lets through is therefore
	// 4 kB in 30 seconds, some 140 bytes a second.
	writePiece = 4 << 10
	// h2StreamWindow and h2ConnWindow are how much of request bodies one
	// HTTP/2 stream, and one connection, may have sent ahead of what blue
	// has passed on. A stream's window matches the tunnel's own initial
	// window for a stream.
	h2StreamWindow = 256 << 10
	h2ConnWindow   = 1 << 20
	// ownStall is WriteStall for the answers blue writes itself, which hold
	// no place in MaxRequests (handler.forward): a browser that does not
	// take one of them, a few hundred bytes at most, has its stream reset
	// (its connection closed) after ownStall, not after WriteStall, so that
	// it cannot keep a goroutine of blue's for each of its streams for long.
	// A WriteStall set lower still is kept (ownStallOf).
	ownStall = 2 * time.Second
)

// ownStallOf is the stall limit of blue's own answers when WriteStall is
// writeStall: ownStall, or writeStall if that is shorter.
func ownStallOf(writeStall time.Duration) time.Duration {
	return min(ownStall, writeStall)
}

// http2Config is the HTTP/2 configuration of the server for browsers.
func http2Config(lim limits) *http.HTTP2Config {
	return &http.HTTP2Config{
		MaxConcurrentStreams:          lim.maxStreams,
		MaxReceiveBufferPerStream:     h2StreamWindow,
		MaxReceiveBufferPerConnection: h2ConnWindow,
		SendPingTimeout:               lim.idle,
		PingTimeout:                   lim.pingTimeout,
		WriteByteTimeout:              lim.writeStall,
	}
}

// stallWriter is a response's writer that keeps the write stall rule: each
// piece written, and each flush, must be done within stall of its start, or
// it is cut: blue sets the write deadline (http.ResponseController
// .SetWriteDeadline) to a moment long past, which resets the stream (HTTP/2)
// or ends the write and so the connection (HTTP/1.1). Each piece is flushed
// as it is written, so that its write is the one that is timed.
//
// Time the service takes to answer does not count, so no deadline of blue's
// is left pending while blue is not writing. The HTTP/2 server's write
// deadline for a stream is a timer which, when it fires, resets the stream
// whether or not anything is being written then: a deadline left set after a
// write, or set when the request came in, would cut a healthy browser's
// answer from a service slower than stall to begin it or to go on with it.
// So each write has a timer of blue's own, which does nothing unless that
// same write is still under way when it fires. Only once the handler is done
// (end), when nothing more waits on the service, is a deadline set ahead,
// for what the server itself still has to write.
type stallWriter struct {
	http.ResponseWriter
	rc    *http.ResponseController
	stall time.Duration
	now   func() time.Time
	after afterFunc

	mu       sync.Mutex
	writes   uint64 // the number of the latest write
	writing  bool   // that write is under way
	cut      bool   // a write was cut
	done     bool   // the handler is done; timers may no longer use rc
	hijacked bool

	// informational, if set, is given the header lines of each
	// informational answer (1xx but 101) before it is written. Set before
	// the request is forwarded.
	informational func(http.Header)

	// unread, if not nil, is an HTTP/1.1 request's body that blue's own
	// answer ends before it is written (unreadBody.end). It is set before
	// anything is written and cleared, by the handler's goroutine, once the
	// request is forwarded: from then on the body is the slow-body rule's.
	unread *unreadBody
}

// own ends, before the first write of blue's own answer, the request's body
// if it is still to be ended.
func (w *stallWriter) own() {
	if w.unread != nil {
		w.unread.end()
		w.unread = nil
	}
}

// newStallWriter wraps w. A write deadline that an earlier request on the
// same HTTP/1.1 connection left for the server's own writes is cleared.
func newStallWriter(w http.ResponseWriter, stall time.Duration, now func() time.Time, after afterFunc) *stallWriter {
	sw := &stallWriter{ResponseWriter: w, rc: http.NewResponseController(w), stall: stall, now: now, after: after}
	_ = sw.rc.SetWriteDeadline(time.Time{})
	return sw
}

// timed runs op, one write of the answer, and cuts it if it is still under
// way after stall.
func (w *stallWriter) timed(op func() error) error {
	w.mu.Lock()
	if w.cut {
		w.mu.Unlock()
		return os.ErrDeadlineExceeded
	}
	w.writes++
	write := w.writes
	w.writing = true
	stall := w.stall
	w.mu.Unlock()

	stop := w.after(stall, func() { w.expire(write) })
	err := op()
	stop()

	w.mu.Lock()
	defer w.mu.Unlock()
	w.writing = false
	if w.cut && err == nil {
		err = os.ErrDeadlineExceeded
	}
	return err
}

// expire is the timer of the write numbered write: if that write is still
// under way, it is cut; otherwise nothing is done.
func (w *stallWriter) expire(write uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.done || w.hijacked || !w.writing || w.writes != write {
		return
	}
	w.cut = true
	_ = w.rc.SetWriteDeadline(time.Unix(1, 0))
}

func (w *stallWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols && w.informational != nil {
		w.informational(w.ResponseWriter.Header())
	}
	w.own()
	// An informational answer (1xx) is written at once.
	_ = w.timed(func() error {
		w.ResponseWriter.WriteHeader(code)
		return nil
	})
}

func (w *stallWriter) Write(p []byte) (int, error) {
	w.own()
	n := 0
	for len(p) > 0 {
		k := min(len(p), writePiece)
		err := w.timed(func() error {
			m, err := w.ResponseWriter.Write(p[:k])
			n += m
			if err != nil {
				return err
			}
			return w.rc.Flush()
		})
		if err != nil {
			return n, err
		}
		p = p[k:]
	}
	return n, nil
}

// FlushError is what http.ResponseController.Flush calls.
func (w *stallWriter) FlushError() error {
	return w.timed(w.rc.Flush)
}

// Hijack gives the connection up to a WebSocket with no write deadline of
// blue's left on it: after an upgrade the stall rule does not apply.
func (w *stallWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.mu.Lock()
	w.hijacked = true
	w.mu.Unlock()
	_ = w.rc.SetWriteDeadline(time.Time{})
	return w.rc.Hijack()
}

// end is called when the handler returns. What the server writes after it,
// the end of the answer and anything it held back, must be taken within
// stall: nothing waits on the service any more, so a deadline set now runs
// only while the browser is being written to.
func (w *stallWriter) end() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.done = true
	if !w.hijacked && !w.cut {
		_ = w.rc.SetWriteDeadline(w.now().Add(w.stall))
	}
}

// setStall makes stall the limit of the writes from now on, and of what the
// server writes after the handler (end): WriteStall while a service's answer
// is forwarded, ownStall for blue's own (handler.forward).
func (w *stallWriter) setStall(stall time.Duration) {
	w.mu.Lock()
	w.stall = stall
	w.mu.Unlock()
}

func (w *stallWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// admission counts the requests being forwarded in a machine, across its
// names, connections and tunnels, and keeps them to a limit (MaxRequests). A
// request holds its place from the moment blue decides to contact the
// service until the forwarding ends (handler.forward).
type admission struct {
	inflight atomic.Int64

	// What busy keeps to log at most once every busyLogEvery: when it last
	// logged, whether it ever has, and how many refusals since.
	mu       sync.Mutex
	logged   time.Time
	everLog  bool
	unlogged uint64
}

// busyLogEvery is the least time between two log lines for requests refused
// over MaxRequests.
const busyLogEvery = time.Second

// enter counts one request in, if fewer than max are in flight, and reports
// whether it did; the caller then calls leave when the request is over.
func (a *admission) enter(max int) bool {
	if a.inflight.Add(1) > int64(max) {
		a.inflight.Add(-1)
		return false
	}
	return true
}

func (a *admission) leave() {
	a.inflight.Add(-1)
}

// refused logs a request refused over the limit, at most once every
// busyLogEvery by now's clock, with the count of those not logged before it.
func (a *admission) refused(log *slog.Logger, now time.Time) {
	a.mu.Lock()
	due := !a.everLog || now.Sub(a.logged) >= busyLogEvery
	unlogged := a.unlogged
	if due {
		a.logged, a.everLog, a.unlogged = now, true, 0
	} else {
		a.unlogged++
	}
	a.mu.Unlock()
	if due {
		log.Info("request answered by blue", "status", http.StatusServiceUnavailable, "rule", ruleBusy, "not_logged", unlogged)
	}
}
