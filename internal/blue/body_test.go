package blue

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// meterTimers is an afterFunc whose timers fire only when a test fires them.
type meterTimers struct {
	mu     sync.Mutex
	timers []func()
}

func (mt *meterTimers) after(_ time.Duration, f func()) func() bool {
	mt.mu.Lock()
	defer mt.mu.Unlock()
	mt.timers = append(mt.timers, f)
	// Stopping never succeeds: each timer is taken to have fired already,
	// so that firing it late is a case the meter must meet.
	return func() bool { return false }
}

// fire runs every timer made so far, the newest last, and reports how many.
func (mt *meterTimers) fire() int {
	mt.mu.Lock()
	fs := append([]func(){}, mt.timers...)
	mt.mu.Unlock()
	for _, f := range fs {
		f()
	}
	return len(fs)
}

// deadlineRecorder passes read deadlines on to the server, and keeps them.
type deadlineRecorder struct {
	http.ResponseWriter
	mu  sync.Mutex
	set []time.Time
}

func (w *deadlineRecorder) SetReadDeadline(t time.Time) error {
	w.mu.Lock()
	w.set = append(w.set, t)
	w.mu.Unlock()
	return http.NewResponseController(w.ResponseWriter).SetReadDeadline(t)
}

func (w *deadlineRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// pending returns the deadlines w was given that are later than now: those
// that would still fire.
func (w *deadlineRecorder) pending(now time.Time) []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	var p []time.Time
	for _, t := range w.set {
		if t.After(now) {
			p = append(p, t)
		}
	}
	return p
}

// meterServer starts a server for TLS, HTTP/2 with blue's settings for it or
// HTTP/1.1, whose handler meters the request body as blue's proxy does, with
// the clock frozen and its timers mt, which the test fires, and hands each request
// to h.
func meterServer(t *testing.T, h2 bool, mt *meterTimers, h func(m *bodyMeter, rec *deadlineRecorder, w http.ResponseWriter, r *http.Request)) *httptest.Server {
	lim := limits{bodyWindow: 100 * time.Millisecond, bodyRate: 1000, maxStreams: 10, idle: time.Minute, pingTimeout: 15 * time.Second, writeStall: 30 * time.Second}
	clk := testutil.NewClock(time.Now())
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &deadlineRecorder{ResponseWriter: w}
		m := newBodyMeter(r.Body, -1, http.NewResponseController(rec), lim, clk.Now, mt.after)
		defer m.finish()
		h(m, rec, w, r)
	}))
	srv.EnableHTTP2 = h2
	srv.Config.HTTP2 = http2Config(lim)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// Proves SPEC §11: only time blue spends waiting for the client counts; a read deadline of blue's is never left set while blue is not reading, and a timer of blue's that fires then (the service holding blue up) does not end a body the client goes on sending.
func TestBodyNoDeadlineWhileNotReading(t *testing.T) {
	const first, rest = 1000, 1 << 20 // the rest is more than a stream's window
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			paused := make(chan struct{})
			mt := &meterTimers{}
			srv := meterServer(t, p.h2, mt, func(m *bodyMeter, rec *deadlineRecorder, w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 && p.h2 {
					t.Errorf("protocol %s", r.Proto)
				}
				buf := make([]byte, first)
				if _, err := io.ReadFull(m, buf); err != nil {
					t.Errorf("first part: %v", err)
					close(paused)
					return
				}
				// Blue is not reading now, as while it waits on a slow
				// service: no deadline of its own may be waiting to fire.
				if d := rec.pending(time.Now()); len(d) > 0 {
					t.Errorf("deadlines left set while blue is not reading: %v", d)
				}
				// Its timers fire, as late as they like.
				if mt.fire() == 0 {
					t.Error("no read was timed")
				}
				close(paused)
				n, err := io.Copy(io.Discard, m)
				if err != nil {
					t.Errorf("rest: %v", err)
				}
				io.WriteString(w, strconv.FormatInt(int64(first)+n, 10))
			})
			pr, pw := io.Pipe()
			go func() {
				if _, err := pw.Write(make([]byte, first)); err != nil {
					return
				}
				<-paused
				pw.Write(make([]byte, rest))
				pw.Close()
			}()
			req, _ := http.NewRequest("POST", srv.URL, pr)
			resp, got := do(t, srv.Client(), req)
			if resp.StatusCode != 200 || got != strconv.Itoa(first+rest) {
				t.Fatalf("status %d body %q", resp.StatusCode, got)
			}
		})
	}
}

// Proves SPEC §11: a read of the body that waits as long as the rule allows is cut, and the request ends: a client that sends nothing more is not waited for.
func TestBodyStalledReadCut(t *testing.T) {
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			type result struct {
				err error
				cut []time.Time
			}
			done := make(chan result, 1)
			var meter *bodyMeter
			var mu sync.Mutex
			mt := &meterTimers{}
			srv := meterServer(t, p.h2, mt, func(m *bodyMeter, rec *deadlineRecorder, w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				meter = m
				mu.Unlock()
				buf := make([]byte, 100)
				if _, err := io.ReadFull(m, buf); err != nil {
					done <- result{err: err}
					return
				}
				_, err := m.Read(buf) // the client sends nothing more
				rec.mu.Lock()
				res := result{err: err, cut: append([]time.Time{}, rec.set...)}
				rec.mu.Unlock()
				done <- res
			})
			pr, pw := io.Pipe()
			t.Cleanup(func() { pw.Close() })
			go pw.Write(make([]byte, 100))
			req, _ := http.NewRequest("POST", srv.URL, pr)
			go func() {
				resp, err := srv.Client().Do(req)
				if err == nil {
					resp.Body.Close()
				}
			}()
			// Wait until the second read is under way, then let its time run
			// out.
			testutil.Eventually(t, 5*time.Second, "the second read", func() bool {
				mu.Lock()
				m := meter
				mu.Unlock()
				if m == nil {
					return false
				}
				m.mu.Lock()
				defer m.mu.Unlock()
				return m.reading && m.read == 100
			})
			mt.fire()
			res := <-done
			if !errors.Is(res.err, errSlowBody) {
				t.Fatalf("stalled read ended with %v", res.err)
			}
			if len(res.cut) != 1 || !res.cut[0].Before(time.Now()) {
				t.Fatalf("deadlines set: %v; want one, in the past", res.cut)
			}
			if !meter.finish() {
				t.Fatal("the body is not reported broken")
			}
		})
	}
}

// plainRecorder is a response writer that only records read deadlines.
type plainRecorder struct {
	http.ResponseWriter
	set []time.Time
}

func (w *plainRecorder) SetReadDeadline(t time.Time) error {
	w.set = append(w.set, t)
	return nil
}

// steppedBody returns one byte for each read, and moves the clock on by step
// during it: a client that trickles.
type steppedBody struct {
	now  *time.Time
	step time.Duration
}

func (b steppedBody) Read(p []byte) (int, error) {
	*b.now = b.now.Add(b.step)
	p[0] = 't'
	return 1, nil
}

func (steppedBody) Close() error { return nil }

// Proves SPEC §11: a body found too slow by its count, with no read cut
// short, still leaves the connection with a read deadline in the past, so
// that nothing after it — the server's own reading of what is left of the
// body before it closes — can wait on the client again.
func TestBodySlowByCountCutsLaterReads(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rec := &plainRecorder{}
	lim := limits{bodyWindow: 100 * time.Millisecond, bodyRate: 1000} // 100 bytes each window
	never := func(time.Duration, func()) func() bool { return func() bool { return true } }
	m := newBodyMeter(steppedBody{now: &now, step: 30 * time.Millisecond}, 100_000, http.NewResponseController(rec),
		lim, func() time.Time { return now }, never)
	buf := make([]byte, 16)
	var err error
	for i := 0; i < 10 && err == nil; i++ {
		_, err = m.Read(buf)
	}
	if !errors.Is(err, errSlowBody) {
		t.Fatalf("a body of one byte each 30 ms was not found slow: %v", err)
	}
	if len(rec.set) != 1 || !rec.set[0].Before(now) {
		t.Fatalf("read deadlines set: %v; want exactly one, in the past", rec.set)
	}
	if !m.finish() {
		t.Fatal("finish does not report the body as broken")
	}
	if len(rec.set) != 1 {
		t.Fatalf("finish changed the deadline of a broken body: %v", rec.set)
	}
}
