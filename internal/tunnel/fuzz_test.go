package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// fuzzConn delivers the fuzz input as if the multiplexer peer sent it, and
// then nothing until released, when it reports the end of the connection.
// What the end under test writes is discarded.
type fuzzConn struct {
	mu       sync.Mutex
	r        *bytes.Reader
	release  chan struct{}
	closed   chan struct{}
	once     sync.Once
	relOnce  sync.Once
	consumed chan struct{}
	conOnce  sync.Once
}

func newFuzzConn(data []byte) *fuzzConn {
	return &fuzzConn{r: bytes.NewReader(data), release: make(chan struct{}), closed: make(chan struct{}), consumed: make(chan struct{})}
}

func (c *fuzzConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	n, _ := c.r.Read(p)
	left := c.r.Len()
	c.mu.Unlock()
	if n > 0 {
		return n, nil
	}
	if left == 0 {
		c.conOnce.Do(func() { close(c.consumed) })
	}
	select {
	case <-c.release:
		return 0, io.EOF
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *fuzzConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
		return len(p), nil
	}
}

func (c *fuzzConn) Close() error                     { c.once.Do(func() { close(c.closed) }); return nil }
func (c *fuzzConn) end()                             { c.relOnce.Do(func() { close(c.release) }) }
func (c *fuzzConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *fuzzConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

// fuzzConfig has an excess limit small enough that frames of wasteful sizes
// reach it.
func fuzzConfig() Config {
	return Config{KeepAlive: time.Hour, DeadAfter: time.Hour, HandshakeTimeout: 200 * time.Millisecond, MaxStreams: 50, ExcessMemory: 8 << 10}
}

const fuzzAllocLimit = 64 << 20

// fuzzEnd runs one end on input, with an application that echoes every
// stream and receives every message, then ends the input and requires
// everything to stop promptly and memory to stay bounded.
func fuzzEnd(t *testing.T, start func(ctx context.Context, c *liveConn) (*core, func(*sync.WaitGroup), error), input []byte) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	before := ms.TotalAlloc

	fc := newFuzzConn(input)
	live := &liveConn{Conn: fc}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, app, err := start(ctx, live)
	if err != nil {
		fc.end()
		fc.Close()
		return
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			if _, err := c.receive(context.Background()); err != nil {
				return
			}
		}
	})
	app(&wg)
	select {
	case <-fc.consumed:
	case <-c.done():
	case <-time.After(5 * time.Second):
		t.Fatal("the input was not read within 5 s")
	}
	fc.end()
	select {
	case <-c.done():
	case <-time.After(5 * time.Second):
		t.Fatal("HANG: the session is still open 5 s after its connection ended")
	}
	all := make(chan struct{})
	go func() { wg.Wait(); close(all) }()
	select {
	case <-all:
	case <-time.After(5 * time.Second):
		t.Fatal("HANG: calls still blocked 5 s after the session ended")
	}
	// Every window, and all the excess beyond them, is given back once the
	// session has ended (P-C15, P-C15b).
	testutil.Eventually(t, 5*time.Second, "the session's budget back at zero", func() bool {
		return c.budget.inUse() == 0 && c.budget.excessInUse() == 0 &&
			(c.budget.shared == nil || c.budget.shared.Used() == 0 && c.budget.shared.Excess() == 0)
	})
	runtime.ReadMemStats(&ms)
	if d := ms.TotalAlloc - before; d > fuzzAllocLimit {
		t.Fatalf("allocated %d MB for a %d-byte input", d>>20, len(input))
	}
}

func echo(wg *sync.WaitGroup, c net.Conn) {
	wg.Go(func() {
		defer c.Close()
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			if _, err := c.Write(buf[:n]); err != nil {
				return
			}
		}
	})
}

// blueSeedPrefix is what red sends before anything else: the control stream
// and its statement. FuzzBlueReader puts it before every input, so that the
// fuzzer explores blue's end after verify.
func blueSeedPrefix() []byte {
	body, _ := EncodeMessage(Message{Type: TypeStatement, Envelope: testStatement})
	return dataFrame(1, flSYN, frame(body))
}

// hostileSeeds are the bake-off's hostile inputs, written as frames from a
// peer opening streams with the given parity.
func hostileSeeds(first uint32) [][]byte {
	grant, _ := EncodeMessage(Message{Type: TypeGrant, Envelope: []byte(`{"g":1}`)})
	report, _ := EncodeMessage(Message{Type: TypeReport, Envelope: []byte(`{"r":1}`)})
	displaced, _ := EncodeMessage(Message{Type: TypeDisplaced})
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	var flood, pings []byte
	for i := range uint32(200) {
		flood = append(flood, frameHdr(frWindow, flSYN, first+2*i, 0)...)
		pings = append(pings, frameHdr(frPing, flSYN, 0, i)...)
	}
	return [][]byte{
		{},
		// An ordinary exchange: messages, a stream with data, its end.
		cat(dataFrame(1, 0, frame(grant)), dataFrame(1, 0, frame(report)),
			dataFrame(first, flSYN, []byte("203.0.113.7:51234\nGET / HTTP/1.1\r\n\r\n")),
			frameHdr(frWindow, 0, first, 1000), dataFrame(first, flFIN, []byte("x")),
			frameHdr(frPing, flSYN, 0, 1), frameHdr(frPing, flACK, 0, 0)),
		// A displaced message, and one after a grant.
		dataFrame(1, 0, frame(displaced)),
		cat(dataFrame(1, 0, frame(grant)), dataFrame(1, 0, frame(displaced)), dataFrame(1, 0, frame(displaced))),
		// A huge declared length.
		frameHdr(frData, flSYN, first, 0xFFFFFFF0),
		frameHdr(frData, 0, 1, 0xFFFFFFF0),
		// A window update that overflows.
		cat(dataFrame(first, flSYN, []byte("[2001:db8::1]:1\n")), frameHdr(frWindow, 0, first, 0xFFFFFFFF), frameHdr(frWindow, 0, first, 0xFFFFFFFF)),
		// A stream flood and a ping flood.
		flood,
		pings,
		// A reset, a go-away, a duplicate stream, a bad version, a bad type.
		cat(dataFrame(first, flSYN, []byte("203.0.113.7:1\n")), frameHdr(frWindow, flRST, first, 0), frameHdr(3, 0, 0, 0)),
		cat(frameHdr(frWindow, flSYN, first, 0), frameHdr(frWindow, flSYN, first, 0)),
		{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		// Inputs that hung another library's reader in the bake-off.
		[]byte("\x00\x00110000\x00\x00\x00d0000000000000\x1300000000000000000000000000000000000000000000000000000000000000000000000000000000000$000000\x00\x0001000\x0f41\x00\x00\xff\xe500"),
		[]byte("\x00\x01\x00\x02\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00)\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00dxxxxxxxxxxXxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxbxxxxxxxxZxxxxxxxx.xxxxxxxxxxxxxxxxxxxxxxxx\xbc\xbc\xbc\xbcxxxxxxxC\x00\x01\x00Y\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00dxxxx\x84xxxxxxxxxxxx\x03\x00\x00xxxxxxxxxx\x00\x01\x00\x00\x00\xff"),
		[]byte("\x00\x00070B00\x00\x0000"),
		[]byte("\x00\x00BC2\x06\x06\x06\x06\x06 \x00\xf54\xc3\x00\x00\xff\xff\xff\xfa\x00\x01\x019\x180\x00\x00\x0110\x00%"),
		[]byte("\x00\x00BC2\x06\x06\x06\x06\x06 \x00"),
		[]byte("'x97302192aZ2Z22aZ277ZaZ2"),
		[]byte("\x00\x0101\x00\x00\x00\x0111\x00\x00\x00\x01100001"),
	}
}

// Proves SPEC §10: whatever red sends, blue does not panic, hang, or use
// unbounded memory.
//
// Proves SPEC §11 ("Proposed for phase P"): whatever red sends, every byte of excess blue counted is given back when the tunnel ends (P-C15b).
func FuzzBlueReader(f *testing.F) {
	for _, s := range hostileSeeds(3) {
		f.Add(s)
	}
	prefix := blueSeedPrefix()
	redKey := newID(f).Public()
	f.Fuzz(func(t *testing.T, data []byte) {
		input := append(append([]byte(nil), prefix...), data...)
		fuzzEnd(t, func(ctx context.Context, live *liveConn) (*core, func(*sync.WaitGroup), error) {
			b, err := startBlue(ctx, live, live, redKey, func([]byte, signed.PublicKey) error { return nil }, fuzzConfig())
			if err != nil {
				return nil, nil, err
			}
			return b.core, func(wg *sync.WaitGroup) {
				wg.Go(func() {
					for {
						c, _, err := b.accept(context.Background())
						if err != nil {
							return
						}
						echo(wg, c)
					}
				})
			}, nil
		}, input)
	})
}

// Proves SPEC §10: whatever blue sends, red does not panic, hang, or use
// unbounded memory.
//
// Proves SPEC §11 ("Proposed for phase P"): whatever blue sends, every window red counted is given back when the tunnel ends, with a stream refused for its window among them (P-C15).
//
// Proves SPEC §11 ("Proposed for phase P"): whatever blue sends, every byte of excess red counted, in its own budget and the process's, is given back when the tunnel ends (P-C15b).
func FuzzRedReader(f *testing.F) {
	for _, s := range hostileSeeds(2) {
		f.Add(s)
	}
	hello, _ := EncodeMessage(Message{Type: TypeHello})
	f.Add(append(frameHdr(frWindow, flACK, 1, 0), dataFrame(1, 0, frame(hello))...))
	body, _ := EncodeMessage(Message{Type: TypeStatement, Envelope: testStatement})
	stmt := frame(body)
	portal := newID(f).Public()
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzEnd(t, func(ctx context.Context, live *liveConn) (*core, func(*sync.WaitGroup), error) {
			cfg := fuzzConfig()
			cfg.WindowMemory = 2 * initialWindow // the control stream and one of the two
			cfg.Memory = NewMemory(0)
			r, err := startRed(ctx, live, live, portal, stmt, cfg)
			if err != nil {
				return nil, nil, err
			}
			return r.core, func(wg *sync.WaitGroup) {
				for i := range 2 {
					wg.Go(func() {
						c, err := r.open(context.Background(), netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), uint16(i+1)))
						if err != nil {
							return
						}
						c.Write([]byte("hello"))
						echo(wg, c)
					})
				}
			}, nil
		}, data)
	})
}
