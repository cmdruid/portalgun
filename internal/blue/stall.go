package blue

import (
	"bufio"
	"log/slog"
	"net"
	"net/http"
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
//     MaxRequests (1000) the requests in flight in the whole portal, WebSocket
//     connections included while they are open.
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
//	                                                     total  ≈  870 MB
//
// under the 1 GB limit, with every buffer full at once, which needs the
// service's help as well as the browsers'. Before these limits the first
// line alone had no bound. WriteStall ends what cannot move within 30 s;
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
)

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
// the server resets the stream (HTTP/2) or closes the connection (HTTP/1.1),
// by the write deadline (http.ResponseController.SetWriteDeadline). Each
// piece is flushed as it is written, so that its write is the one the
// deadline bounds. Time the service takes to answer does not count: the
// deadline is set when a piece is offered, not when the last one went.
type stallWriter struct {
	http.ResponseWriter
	rc    *http.ResponseController
	stall time.Duration
	now   func() time.Time
}

func newStallWriter(w http.ResponseWriter, stall time.Duration, now func() time.Time) *stallWriter {
	return &stallWriter{ResponseWriter: w, rc: http.NewResponseController(w), stall: stall, now: now}
}

// arm gives what is written next stall to be taken.
func (w *stallWriter) arm() {
	_ = w.rc.SetWriteDeadline(w.now().Add(w.stall))
}

func (w *stallWriter) WriteHeader(code int) {
	w.arm()
	w.ResponseWriter.WriteHeader(code)
}

func (w *stallWriter) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		k := min(len(p), writePiece)
		w.arm()
		m, err := w.ResponseWriter.Write(p[:k])
		n += m
		if err != nil {
			return n, err
		}
		if err := w.rc.Flush(); err != nil {
			return n, err
		}
		p = p[k:]
	}
	return n, nil
}

// FlushError is what http.ResponseController.Flush calls.
func (w *stallWriter) FlushError() error {
	w.arm()
	return w.rc.Flush()
}

// Hijack gives the connection up to a WebSocket with no write deadline of
// blue's left on it: after an upgrade the stall rule does not apply.
func (w *stallWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	_ = w.rc.SetWriteDeadline(time.Time{})
	return w.rc.Hijack()
}

func (w *stallWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// admission counts the requests in flight in a portal, across its names,
// connections and tunnels, and keeps them to a limit (MaxRequests).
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
