package tunnel

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §11: a tunnel on which nothing at all arrives is declared dead
// after DeadAfter, at each end, and every stream on it ends.
func TestSilentPeerDeclaredDead(t *testing.T) {
	cfg := Config{KeepAlive: 20 * time.Millisecond, DeadAfter: 300 * time.Millisecond, HandshakeTimeout: 2 * time.Second}
	var rc, bc *muteConn
	p := newPair(t, pairOpts{
		cfg:      cfg,
		wrapRed:  func(c net.Conn) net.Conn { rc = newMuteConn(c); return rc },
		wrapBlue: func(c net.Conn) net.Conn { bc = newMuteConn(c); return bc },
	})
	rs, bs := p.open(t, "203.0.113.7:1")
	errs := make(chan error, 2)
	go func() { _, err := rs.Read(make([]byte, 1)); errs <- err }()
	go func() { _, err := bs.Read(make([]byte, 1)); errs <- err }()
	start := time.Now()
	rc.mute()
	bc.mute()
	waitDone(t, "red declares the tunnel dead", p.red.Done())
	waitDone(t, "blue declares the tunnel dead", p.blue.Done())
	took := time.Since(start)
	if took < cfg.DeadAfter {
		t.Fatalf("declared dead after %v, before DeadAfter", took)
	}
	if took > 4*cfg.DeadAfter {
		t.Fatalf("declared dead only after %v", took)
	}
	for range 2 {
		if err := <-errs; err == nil {
			t.Fatal("a stream outlived its dead tunnel")
		}
	}
}

// Proves SPEC §10: anything received is proof of life: a tunnel busy on a
// slow path is not declared dead, though its keep-alive replies wait behind
// the data.
func TestBusyTunnelNotDeclaredDead(t *testing.T) {
	cfg := Config{KeepAlive: 20 * time.Millisecond, DeadAfter: 200 * time.Millisecond, HandshakeTimeout: 2 * time.Second}
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	var slow atomic.Pointer[slowConn]
	p := newPair(t, pairOpts{
		cfg: cfg,
		wrapBlue: func(c net.Conn) net.Conn {
			s := &slowConn{Conn: c, tick: tick, closed: make(chan struct{})}
			s.chunk.Store(1 << 20)
			slow.Store(s)
			return s
		},
	})
	// From now on blue's side delivers at most 1 kB every 2 ms: 500 kB/s.
	slow.Load().chunk.Store(1024)
	const streams, each = 8, 128 << 10
	var got atomic.Int64
	var wg sync.WaitGroup
	for i := range streams {
		rs, bs := p.open(t, netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), uint16(i+1)).String())
		wg.Go(func() { rs.Write(make([]byte, each)) })
		wg.Go(func() {
			n, _ := io.Copy(io.Discard, io.LimitReader(bs, each))
			got.Add(n)
		})
	}
	// About 2 s of transfer: ten times DeadAfter.
	testutil.Eventually(t, 30*time.Second, "all data delivered", func() bool {
		return got.Load() == streams*each || isClosed(p.red.Done()) || isClosed(p.blue.Done())
	})
	if isClosed(p.red.Done()) || isClosed(p.blue.Done()) {
		t.Fatalf("busy tunnel declared dead after %d bytes", got.Load())
	}
	wg.Wait()
}

// fill writes to c until a write times out: the other end's window is full
// and it is not reading.
func fill(c net.Conn) int {
	total := 0
	buf := make([]byte, 32<<10)
	for {
		c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
		n, err := c.Write(buf)
		total += n
		if err != nil {
			c.SetWriteDeadline(time.Time{})
			return total
		}
	}
}

// transfer sends n bytes from a to b and checks they arrive.
func transfer(t *testing.T, a, b net.Conn, n int) {
	t.Helper()
	data := bytes.Repeat([]byte{0x5a}, n)
	errc := make(chan error, 1)
	go func() { _, err := a.Write(data); errc <- err }()
	got := make([]byte, n)
	b.SetReadDeadline(time.Now().Add(within))
	if _, err := io.ReadFull(b, got); err != nil {
		t.Fatalf("transfer beside stalled streams: %v", err)
	}
	b.SetReadDeadline(time.Time{})
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §10: flow control is per stream: a stream whose reader stalls
// does not slow another, in either direction.
func TestStalledStreamDoesNotSlowOthers(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	ra, ba := p.open(t, "203.0.113.7:1")
	rb, bb := p.open(t, "203.0.113.7:2")
	if n := fill(ra); n < initialWindow/2 {
		t.Fatalf("stalled after only %d bytes", n)
	}
	transfer(t, rb, bb, 8<<20)
	if n := fill(ba); n < initialWindow/2 {
		t.Fatalf("stalled after only %d bytes", n)
	}
	transfer(t, bb, rb, 8<<20)
}

// Proves SPEC §10: many stalled streams do not stall the tunnel, and what
// they hold is bounded by their windows.
func TestManyStalledStreams(t *testing.T) {
	const n = 300
	p := newPair(t, pairOpts{cfg: fastConfig()})
	h0 := liveHeap()
	var wg sync.WaitGroup
	var filled atomic.Int64
	for i := range n {
		rs, _ := p.open(t, netip.AddrPortFrom(netip.MustParseAddr("2001:db8::7"), uint16(i+1)).String())
		wg.Go(func() { filled.Add(int64(fill(rs))) })
	}
	wg.Wait()
	rb, bb := p.open(t, "203.0.113.7:9")
	transfer(t, rb, bb, 8<<20)
	transfer(t, bb, rb, 8<<20)
	grew := int64(liveHeap()) - int64(h0)
	limit := int64(n) * initialWindow * 2
	if grew > limit {
		t.Fatalf("live heap grew %d MB holding %d MB in %d stalled streams; bound %d MB", grew>>20, filled.Load()>>20, n, limit>>20)
	}
	t.Logf("%d stalled streams hold %d MB; live heap +%d MB", n, filled.Load()>>20, grew>>20)
}
