package tunnel

import (
	"bufio"
	"context"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// The hostile-peer cases of the bake-off (SPEC §4), run against this
// package's ends: one end is driven by hand-written frames.

// pingAnswered sends a ping and waits for its reply among the frames seen,
// which shows the victim has processed everything sent before it.
type frameLog struct {
	pongs  chan uint32
	resets atomic.Int64
	bytes  atomic.Int64
}

func watchFrames(c net.Conn) *frameLog {
	l := &frameLog{pongs: make(chan uint32, 1024)}
	go readFrames(c, func(typ byte, flags uint16, id, length uint32) {
		l.bytes.Add(12)
		if typ == frPing && flags&flACK != 0 {
			select {
			case l.pongs <- length:
			default:
			}
		}
		if flags&flRST != 0 {
			l.resets.Add(1)
		}
	})
	return l
}

func (l *frameLog) awaitPong(t *testing.T, c net.Conn, id uint32) {
	t.Helper()
	if _, err := c.Write(frameHdr(frPing, flSYN, 0, id)); err != nil {
		t.Fatalf("ping: %v", err)
	}
	timeout := time.After(within)
	for {
		select {
		case got := <-l.pongs:
			if got == id {
				return
			}
		case <-timeout:
			t.Fatal("victim did not answer the ping")
		}
	}
}

type bounds struct {
	heap       uint64
	goroutines int
}

func measure() bounds { return bounds{liveHeap(), runtime.NumGoroutine()} }

func (b bounds) check(t *testing.T, what string, heap uint64, goroutines int) {
	t.Helper()
	now := measure()
	grew := int64(now.heap) - int64(b.heap)
	if grew > int64(heap) {
		t.Fatalf("%s: live heap grew %d kB, bound %d kB", what, grew>>10, heap>>10)
	}
	if g := now.goroutines - b.goroutines; g > goroutines {
		t.Fatalf("%s: %d more goroutines, bound %d", what, g, goroutines)
	}
	t.Logf("%s: live heap %+d kB, goroutines %+d", what, grew>>10, now.goroutines-b.goroutines)
}

// Proves SPEC §10: a frame declaring a huge length closes the tunnel at once,
// without allocating for it (blue the victim).
func TestHostileHugeLengthAtBlue(t *testing.T) {
	b0 := measure()
	b, raw := rawRed(t, fastConfig())
	raw.Write(dataFrame(3, flSYN, []byte("203.0.113.7:1\n")))
	raw.Write(frameHdr(frData, 0, 3, 0xFFFFFFF0))
	waitDone(t, "blue closes the tunnel", b.Done())
	b0.check(t, "huge length at blue", 4<<20, 20)
}

// Proves SPEC §10: a frame declaring a huge length closes the tunnel at once,
// without allocating for it (red the victim).
func TestHostileHugeLengthAtRed(t *testing.T) {
	b0 := measure()
	r, raw := rawBlue(t, fastConfig())
	raw.Write(frameHdr(frData, flACK, 1, 0xFFFFFFF0))
	waitDone(t, "red closes the tunnel", r.Done())
	b0.check(t, "huge length at red", 4<<20, 20)
}

// Proves SPEC §10: a peer that ignores flow control is cut off: the tunnel
// closes rather than buffer past the window.
func TestHostileIgnoresWindow(t *testing.T) {
	b0 := measure()
	b, raw := rawRed(t, fastConfig())
	watchFrames(raw)
	w := bufio.NewWriterSize(raw, 1<<20)
	w.Write(dataFrame(3, flSYN, []byte("203.0.113.7:1\n")))
	chunk := make([]byte, 60<<10)
	for range 64 { // 3.75 MB on a 256 kB window
		if _, err := w.Write(dataFrame(3, 0, chunk)); err != nil {
			break
		}
	}
	w.Flush()
	waitDone(t, "blue closes the tunnel", b.Done())
	b0.check(t, "window ignored", 8<<20, 20)
}

// Proves SPEC §11: streams opened as fast as possible, never accepted, are
// bounded by MaxStreams; the rest are refused and the tunnel survives.
func TestHostileStreamFlood(t *testing.T) {
	cfg := fastConfig()
	cfg.MaxStreams = 100
	for _, withLines := range []bool{false, true} {
		name := "no lines"
		if withLines {
			name = "with lines, accepted and held"
		}
		t.Run(name, func(t *testing.T) {
			b0 := measure()
			b, raw := rawRed(t, cfg)
			log := watchFrames(raw)
			var accepted atomic.Int64
			if withLines {
				go func() {
					for {
						if _, _, err := b.Accept(context.Background()); err != nil {
							return
						}
						accepted.Add(1)
					}
				}()
			}
			w := bufio.NewWriterSize(raw, 256<<10)
			const flood = 20_000
			for i := range uint32(flood) {
				id := 3 + 2*i
				if withLines {
					w.Write(dataFrame(id, flSYN, []byte("203.0.113.7:1\n")))
				} else {
					w.Write(frameHdr(frWindow, flSYN, id, 0))
				}
			}
			w.Flush()
			log.awaitPong(t, raw, 4242)
			if isClosed(b.Done()) {
				t.Fatal("the flood closed the tunnel")
			}
			if n := b.impl.mux.NumStreams(); n > cfg.MaxStreams+1 {
				t.Fatalf("blue holds %d streams", n)
			}
			if withLines {
				testutil.Eventually(t, within, "MaxStreams streams accepted", func() bool { return accepted.Load() == int64(cfg.MaxStreams) })
			}
			// Replies to pings go ahead of other frames, so the refusals
			// may still be on their way.
			testutil.Eventually(t, within, "the streams beyond the limit refused", func() bool {
				return log.resets.Load() >= flood-int64(cfg.MaxStreams)
			})
			if a := accepted.Load(); a > int64(cfg.MaxStreams) {
				t.Fatalf("%d accepted", a)
			}
			b0.check(t, "stream flood", 16<<20, cfg.MaxStreams+20)
		})
	}
}

// Proves SPEC §10: streams blue opens in a flood never reach red's
// application and cost red nothing it keeps.
func TestHostileBlueOpensStreams(t *testing.T) {
	b0 := measure()
	r, raw := rawBlue(t, fastConfig())
	log := watchFrames(raw)
	before := r.impl.mux.NumStreams()
	w := bufio.NewWriterSize(raw, 256<<10)
	for i := range uint32(20_000) {
		w.Write(dataFrame(2+2*i, flSYN, []byte("data")))
	}
	w.Flush()
	log.awaitPong(t, raw, 99)
	if isClosed(r.Done()) {
		t.Fatal("the flood closed the tunnel")
	}
	if n := r.impl.mux.NumStreams(); n != before {
		t.Fatalf("red holds %d streams, had %d", n, before)
	}
	testutil.Eventually(t, within, "every stream blue opened refused", func() bool {
		return log.resets.Load() == 20_000
	})
	b0.check(t, "streams from blue", 4<<20, 20)
}

// Proves SPEC §10: a flood of pings whose replies are never read costs
// bounded memory and goroutines.
func TestHostilePingFlood(t *testing.T) {
	b0 := measure()
	b, raw := rawRed(t, fastConfig())
	w := bufio.NewWriterSize(raw, 256<<10)
	raw.SetWriteDeadline(time.Now().Add(within))
	peakG := 0
	for i := range uint32(200_000) {
		if _, err := w.Write(frameHdr(frPing, flSYN, 0, i)); err != nil {
			break
		}
		if i%10_000 == 0 {
			peakG = max(peakG, runtime.NumGoroutine())
		}
	}
	w.Flush()
	if peakG-b0.goroutines > 30 {
		t.Fatalf("goroutines peaked at %+d", peakG-b0.goroutines)
	}
	// Blue either carries on or, when its replies back up, gives up after
	// DeadAfter; either way the flood cost it little.
	b0.check(t, "ping flood", 8<<20, 30)
	b.Close()
	waitDone(t, "blue closed", b.Done())
}

// Proves SPEC §11: a peer that reads but never answers keep-alives and sends
// nothing is declared dead after DeadAfter.
func TestHostileUnansweredKeepAlives(t *testing.T) {
	cfg := Config{KeepAlive: 20 * time.Millisecond, DeadAfter: 300 * time.Millisecond, HandshakeTimeout: 2 * time.Second}
	b, raw := rawRed(t, cfg)
	var pings atomic.Int64
	go readFrames(raw, func(typ byte, flags uint16, id, length uint32) {
		if typ == frPing && flags&flSYN != 0 {
			pings.Add(1)
		}
	})
	start := time.Now()
	waitDone(t, "blue declares the tunnel dead", b.Done())
	took := time.Since(start)
	if took < cfg.DeadAfter/2 || took > 4*cfg.DeadAfter {
		t.Fatalf("declared dead after %v", took)
	}
	if pings.Load() == 0 {
		t.Fatal("blue sent no keep-alive")
	}
}

// Proves SPEC §10: window updates that overflow the send window neither
// crash nor hang blue.
func TestHostileWindowOverflow(t *testing.T) {
	b, raw := rawRed(t, fastConfig())
	watchFrames(raw)
	raw.Write(dataFrame(3, flSYN, []byte("203.0.113.7:1\n")))
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	c, _, err := b.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw.Write(frameHdr(frWindow, 0, 3, 0xFFFFFFFF))
	raw.Write(frameHdr(frWindow, 0, 3, 0xFFFFFFFF))
	c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	c.Write(make([]byte, 2<<20)) // must return, by success or deadline
	c.Close()
}

// Tiny data frames cost the receiver far more memory than the bytes they
// carry: the library keeps each in a buffer of its own until it is read.
// The review's case toward blue: two streams, each sent a window of one-byte
// frames that blue never reads. Each is reset at its limit of unread frames,
// the tunnel and its control stream carry on, and the heap stays within the
// bound for two streams (before the limit: 6,960 kB, 27 times the window).
//
// Proves SPEC §11 ("Proposed for phase P"): a stream that red fills with frames blue does not read is reset at its limit of unread frames, alone, and costs blue at most 2.25 times its unread bytes and 64 KiB (P-C15a).
func TestHostileTinyFrames(t *testing.T) {
	b0 := measure()
	b, raw := rawRed(t, fastConfig())
	log := watchFrames(raw)
	w := bufio.NewWriterSize(raw, 1<<20)
	for _, id := range []uint32{3, 5} {
		w.Write(dataFrame(id, flSYN, []byte("203.0.113.7:1\n")))
		for range initialWindow - 14 {
			w.Write(dataFrame(id, 0, []byte{'x'}))
		}
	}
	w.Flush()
	log.awaitPong(t, raw, 7)
	if isClosed(b.Done()) {
		t.Fatal("closed")
	}
	if got := log.resets.Load(); got != 2 {
		t.Fatalf("%d streams reset, want 2", got)
	}
	b0.check(t, "tiny frames", 2*frameBound(initialWindow), 20)
	// The control stream still works.
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := b.Send(ctx, Message{Type: TypeReport, Envelope: []byte(`{"r":1}`)}); err != nil {
		t.Fatal(err)
	}
}
