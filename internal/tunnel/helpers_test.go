package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const tunnelName = "tunnel.example.test"

// within is how long a test waits for something that should happen at once.
const within = 10 * time.Second

var testStatement = []byte(`{"payload":"c3RhdGVtZW50","signature":"c2ln"}`)

func newID(t testing.TB) *Identity {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewIdentity(key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// fastConfig keeps the timers short enough for tests.
func fastConfig() Config {
	return Config{KeepAlive: 50 * time.Millisecond, DeadAfter: 2 * time.Second, HandshakeTimeout: 2 * time.Second}
}

// tcpPair returns the two ends of a loopback TCP connection.
func tcpPair(t testing.TB) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := ln.Accept()
		ch <- res{c, err}
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { client.Close(); r.c.Close() })
	return client, r.c
}

type pairOpts struct {
	cfg       Config
	blueCfg   *Config
	wrapRed   func(net.Conn) net.Conn // red's connection, below TLS
	wrapBlue  func(net.Conn) net.Conn // blue's connection, below TLS
	verify    func([]byte, signed.PublicKey) error
	statement []byte
}

type pair struct {
	red          *Red
	blue         *Blue
	redID        *Identity
	blueID       *Identity
	redRawClose  func() error
	blueRawClose func() error
}

// newPair sets up a tunnel over loopback TCP and checks the hello arrives.
func newPair(t testing.TB, o pairOpts) *pair {
	t.Helper()
	c, s := tcpPair(t)
	p := &pair{redID: newID(t), blueID: newID(t), redRawClose: s.Close, blueRawClose: c.Close}
	if o.wrapRed != nil {
		s = o.wrapRed(s)
	}
	if o.wrapBlue != nil {
		c = o.wrapBlue(c)
	}
	stmt := o.statement
	if stmt == nil {
		stmt = testStatement
	}
	verify := o.verify
	if verify == nil {
		verify = func([]byte, signed.PublicKey) error { return nil }
	}
	bcfg := o.cfg
	if o.blueCfg != nil {
		bcfg = *o.blueCfg
	}
	type res struct {
		r   *Red
		err error
	}
	ch := make(chan res, 1)
	blueKey := p.blueID.Public()
	go func() {
		r, err := Accept(context.Background(), s, p.redID, stmt, func(k signed.PublicKey) bool { return k == blueKey }, o.cfg)
		ch <- res{r, err}
	}()
	b, err := Dial(context.Background(), c, tunnelName, p.blueID, verify, bcfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatalf("Accept: %v", r.err)
	}
	p.red, p.blue = r.r, b
	t.Cleanup(func() { p.red.Close(); p.blue.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	m, err := p.red.Receive(ctx)
	if err != nil || m.Type != TypeHello {
		t.Fatalf("hello: %v %v", m.Type, err)
	}
	return p
}

// openPair opens a browser stream from red and accepts it at blue.
func (p *pair) open(t testing.TB, browser string) (redSide, blueSide net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	ap := mustAddrPort(t, browser)
	rs, err := p.red.Open(ctx, ap)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	bs, got, err := p.blue.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if got != ap {
		t.Fatalf("address %v, want %v", got, ap)
	}
	return rs, bs
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func waitDone(t testing.TB, what string, ch <-chan struct{}) {
	t.Helper()
	testutil.Eventually(t, within, what, func() bool { return isClosed(ch) })
}

// goroutinesBack waits until the goroutine count is back to base.
func goroutinesBack(t testing.TB, base int) {
	t.Helper()
	testutil.Eventually(t, within, "goroutines back to the count before the test", func() bool {
		return runtime.NumGoroutine() <= base
	})
}

// liveHeap is the heap still in use, without the spare buffers of the
// library's pool: they survive one collection in sync.Pool's victim cache,
// and are dropped by the second.
func liveHeap() uint64 {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// muteConn delivers until mute is called, and then nothing: Read blocks
// until the connection is closed. Writes still go through.
type muteConn struct {
	net.Conn
	muted  atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func newMuteConn(c net.Conn) *muteConn { return &muteConn{Conn: c, closed: make(chan struct{})} }

func (c *muteConn) mute() { c.muted.Store(true) }

func (c *muteConn) Read(p []byte) (int, error) {
	if c.muted.Load() {
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Read(p)
}

func (c *muteConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// slowConn delivers at most chunk bytes for each tick of its ticker: a slow
// path.
type slowConn struct {
	net.Conn
	tick   *time.Ticker
	chunk  atomic.Int64
	closed chan struct{}
	once   sync.Once
}

func (c *slowConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *slowConn) Read(p []byte) (int, error) {
	select {
	case <-c.tick.C:
	case <-c.closed:
		return 0, net.ErrClosed
	}
	if n := int(c.chunk.Load()); len(p) > n {
		p = p[:n]
	}
	return c.Conn.Read(p)
}

// frameHdr is a raw multiplexer frame header, as a hostile peer writes it.
func frameHdr(typ byte, flags uint16, id, length uint32) []byte {
	b := make([]byte, 12)
	b[1] = typ
	binary.BigEndian.PutUint16(b[2:], flags)
	binary.BigEndian.PutUint32(b[4:], id)
	binary.BigEndian.PutUint32(b[8:], length)
	return b
}

const (
	frData   = 0
	frWindow = 1
	frPing   = 2
	flSYN    = 1
	flACK    = 2
	flFIN    = 4
	flRST    = 8
)

func dataFrame(id uint32, flags uint16, p []byte) []byte {
	return append(frameHdr(frData, flags, id, uint32(len(p))), p...)
}

// rawRed acts as red by hand: it completes the TLS handshake as red would,
// opens the control stream and sends the statement in raw frames, and
// returns blue (from Dial) and the TLS connection to write frames on.
func rawRed(t testing.TB, cfg Config) (*Blue, net.Conn) {
	t.Helper()
	c, s := tcpPair(t)
	redID, blueID := newID(t), newID(t)
	tc := tlsServer(s, redID)
	errc := make(chan error, 1)
	go func() {
		errc <- tc.HandshakeContext(context.Background())
	}()
	type res struct {
		b   *Blue
		err error
	}
	bc := make(chan res, 1)
	go func() {
		b, err := Dial(context.Background(), c, tunnelName, blueID, func([]byte, signed.PublicKey) error { return nil }, cfg)
		bc <- res{b, err}
	}()
	if err := <-errc; err != nil {
		t.Fatalf("handshake: %v", err)
	}
	body, err := EncodeMessage(Message{Type: TypeStatement, Envelope: testStatement})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Write(dataFrame(1, flSYN, frame(body))); err != nil {
		t.Fatal(err)
	}
	r := <-bc
	if r.err != nil {
		t.Fatalf("Dial: %v", r.err)
	}
	t.Cleanup(func() { r.b.Close(); tc.Close() })
	return r.b, tc
}

// rawBlue acts as blue by hand against red's Accept, and returns red and the
// TLS connection. The test reads red's frames itself.
func rawBlue(t testing.TB, cfg Config) (*Red, net.Conn) {
	t.Helper()
	c, s := tcpPair(t)
	redID, blueID := newID(t), newID(t)
	type res struct {
		r   *Red
		err error
	}
	rc := make(chan res, 1)
	bk := blueID.Public()
	go func() {
		r, err := Accept(context.Background(), s, redID, testStatement, func(k signed.PublicKey) bool { return k == bk }, cfg)
		rc <- res{r, err}
	}()
	tc := tlsClient(c, blueID, nil)
	if err := tc.HandshakeContext(context.Background()); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	r := <-rc
	if r.err != nil {
		t.Fatalf("Accept: %v", r.err)
	}
	t.Cleanup(func() { r.r.Close(); tc.Close() })
	return r.r, tc
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// readFrames parses the frames a peer sends, calling fn for each, until the
// connection fails.
func readFrames(r io.Reader, fn func(typ byte, flags uint16, id, length uint32)) {
	var h [12]byte
	for {
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return
		}
		typ, flags := h[1], binary.BigEndian.Uint16(h[2:])
		id, length := binary.BigEndian.Uint32(h[4:]), binary.BigEndian.Uint32(h[8:])
		fn(typ, flags, id, length)
		if typ == frData && length > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(length)); err != nil {
				return
			}
		}
	}
}

// newPairErr sets up a tunnel whose verify returns refusal, and returns
// Dial's error once both ends have given up.
func newPairErr(t testing.TB, cfg Config, refusal error) error {
	t.Helper()
	c, s := tcpPair(t)
	redID, blueID := newID(t), newID(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r, err := Accept(context.Background(), s, redID, testStatement, func(signed.PublicKey) bool { return true }, cfg)
		if err == nil {
			<-r.Done()
		}
	}()
	_, err := Dial(context.Background(), c, tunnelName, blueID, func([]byte, signed.PublicKey) error { return refusal }, cfg)
	<-done
	return err
}

// EncodeMessage returns m as it travels: JSON in one spelling, with the
// fields in the order of the struct and no spare bytes. It refuses, with
// ErrMessage, a message whose fields do not fit its type, an Envelope that is
// not a single JSON object written without spare space, and a result longer
// than MaxMessage. On the wire each message is preceded by its length as
// four bytes, most significant first.
func EncodeMessage(m Message) ([]byte, error) {
	return encodeMessage(m)
}

// DecodeMessage reads what EncodeMessage writes. It refuses, with ErrMessage,
// anything that EncodeMessage would not have written byte for byte: unknown
// or repeated fields, other spellings, spare space, a wrong combination of
// fields for the type, or more than MaxMessage bytes. It does not open the
// envelope. It never panics.
func DecodeMessage(b []byte) (Message, error) {
	return decodeMessage(b)
}
