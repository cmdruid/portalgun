package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"

	"github.com/cmdruid/portalgun/internal/signed"
)

// Defaults for Config's zero fields.
const (
	defaultKeepAlive        = 30 * time.Second
	defaultDeadAfter        = 90 * time.Second
	defaultHandshakeTimeout = 15 * time.Second
	defaultMaxStreams       = 1000
	defaultCoalesce         = 2 * time.Millisecond
)

// Memory: each stream starts with the library's 256 kB receive window. It
// cannot start smaller: it is the protocol's, which a sender may fill
// before it hears anything of the receiver's, and the library refuses a
// smaller InitialStreamWindowSize. Windows grow beyond that, as the library tunes them to the round trip,
// only while the session's whole growth stays under windowGrowthBudget, and,
// on red, while all its windows stay under Config.WindowMemory and the
// shared Memory (memory.go). maxStreamWindow is the largest one stream's
// window may become.
const (
	initialWindow       = 256 << 10
	maxStreamWindow     = 16 << 20
	windowGrowthBudget  = 64 << 20
	defaultWindowMemory = 128 << 20
	pingBacklog         = 32
	maxFrame            = 64 << 10
)

// withDefaults returns cfg with each zero (or negative) field set to its
// default; a negative Coalesce stays, and means none.
func (cfg Config) withDefaults() Config {
	if cfg.KeepAlive <= 0 {
		cfg.KeepAlive = defaultKeepAlive
	}
	if cfg.DeadAfter <= 0 {
		cfg.DeadAfter = defaultDeadAfter
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = defaultMaxStreams
	}
	if cfg.WindowMemory <= 0 {
		cfg.WindowMemory = defaultWindowMemory
	}
	if cfg.ExcessMemory <= 0 {
		cfg.ExcessMemory = cfg.WindowMemory / excessShare
	}
	if cfg.Coalesce == 0 {
		cfg.Coalesce = defaultCoalesce
	}
	if cfg.KeepAlive >= cfg.DeadAfter {
		cfg.KeepAlive = max(cfg.DeadAfter/3, time.Millisecond)
	}
	return cfg
}

// muxConfig maps Config onto the library's settings. It is built afresh for
// each session; nothing of the library's defaults is shared.
//
//   - KeepAlive: the session's own keepAlive loop writes a ping frame when
//     nothing was written for KeepAlive. The library also measures the round
//     trip by a ping every KeepAlive (MeasureRTTInterval). The library's own
//     keep-alive is off (EnableKeepAlive false): it closes the session when
//     one ping's reply is late, even while other frames arrive, so a busy
//     tunnel on a slow path, whose reply waits behind data, was declared dead.
//   - DeadAfter: the session's own watchdog closes the session after DeadAfter
//     with no byte read from the connection: anything received is proof of
//     life. The library also ends the session when one write to the
//     connection is blocked for DeadAfter (ConnectionWriteTimeout): a peer
//     that reads nothing for that long is gone or hostile. A ping waits at
//     most that long for its reply, and a late reply is not fatal.
//   - MaxStreams: blue takes at most MaxStreams+1 streams from red at once
//     (the control stream and the browser streams; MaxIncomingStreams), and
//     the library resets the rest. The backlog of streams not yet taken by
//     blue's accept loop is as large (AcceptBacklog), so a burst is refused
//     only by the stream limit. Red takes none (MaxIncomingStreams 0): the
//     library resets every stream blue opens before anything sees it.
func muxConfig(cfg Config, blue bool) *yamux.Config {
	incoming := uint32(0)
	if blue {
		incoming = uint32(cfg.MaxStreams) + 1
	}
	return &yamux.Config{
		AcceptBacklog:           cfg.MaxStreams + 1,
		PingBacklog:             pingBacklog,
		EnableKeepAlive:         false,
		KeepAliveInterval:       cfg.KeepAlive,
		MeasureRTTInterval:      cfg.KeepAlive,
		ConnectionWriteTimeout:  cfg.DeadAfter,
		MaxIncomingStreams:      incoming,
		InitialStreamWindowSize: initialWindow,
		MaxStreamWindowSize:     maxStreamWindow,
		LogOutput:               io.Discard,
		ReadBufSize:             4096,
		MaxMessageSize:          maxFrame,
	}
}

// liveConn counts the reads that returned bytes, for the watchdog. It wraps
// the connection below TLS, so every byte that arrives is proof of life.
type liveConn struct {
	net.Conn
	reads atomic.Uint64
}

func (c *liveConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.reads.Add(1)
	}
	return n, err
}

// muxConn is what the multiplexer runs on: the TLS connection, closed by
// closing the connection below it. Closing a TLS connection would first try
// to send a closing alert, which waits up to five seconds on a peer that
// does not read; ending a tunnel must not wait on the other side.
//
// It also carries the keep-alive. The library writes each frame whole, in
// one Write; muxConn serialises those writes with its own keep-alive pings,
// so a ping never lands inside a frame.
//
// And it reads the frame headers that pass, both ways, into the session's
// frameLedger (P-C15a): what arrives is counted as unread until the
// application reads it, and the streams' openings and ends are learnt as
// the library learns them. A stream that holds too many unread frames is
// reset; a peer that no honest peer could be ends the tunnel.
type muxConn struct {
	net.Conn
	raw    net.Conn
	wmu    sync.Mutex
	writes atomic.Uint64
	pingID uint32
	// writeTimeout is the library's ConnectionWriteTimeout. The library
	// sets the connection's write deadline only before its own writes, so a
	// ping sets one of the same length before it is written.
	writeTimeout time.Duration

	ledger *frameLedger
	in     frameScanner // only the library's receiving loop reads
	inHdrs []frameHeader
	out    frameScanner // under wmu
	outHdr []frameHeader
	// core is the session, once it is set up: a peer that no honest peer
	// could be ends it with a reason. Before then (or with no core) the
	// failed Read ends the library's session all the same.
	core atomic.Pointer[core]

	closed    chan struct{}
	closeOnce sync.Once
}

func (c *muxConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		var serr error
		c.inHdrs, serr = c.in.scan(p[:n], c.inHdrs[:0])
		for _, h := range c.inHdrs {
			conns, ferr := c.ledger.received(h)
			for _, conn := range conns {
				c.reset(conn)
			}
			if ferr != nil && serr == nil {
				serr = ferr
			}
		}
		if serr != nil {
			if core := c.core.Load(); core != nil {
				go core.closeFor(serr)
			}
			return 0, serr
		}
	}
	return n, err
}

func (c *muxConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.writes.Add(1)
	c.noteSent(p)
	return c.Conn.Write(p)
}

// noteSent tells the ledger of the frames in p. The caller holds wmu.
func (c *muxConn) noteSent(p []byte) {
	c.outHdr, _ = c.out.scan(p, c.outHdr[:0])
	for _, h := range c.outHdr {
		c.ledger.sent(h)
	}
}

// ping writes one ping frame (version 0, type 2, flag SYN, stream 0) and does
// not wait for its reply: the peer needs only to receive something. The
// identifiers have the top bit set, apart from the library's own pings
// (which count up from 0); the library ignores replies it did not ask for.
func (c *muxConn) ping() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.pingID++
	id := c.pingID | 1<<31
	hdr := []byte{0, 2, 0, 1, 0, 0, 0, 0, byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id)}
	c.writes.Add(1)
	c.noteSent(hdr)
	if err := c.Conn.SetWriteDeadline(time.Now().Add(c.writeTimeout)); err != nil {
		return err
	}
	_, err := c.Conn.Write(hdr)
	return err
}

// reset resets a stream past its limit of unread frames before another byte
// is handed to the library, so that the library drops what follows for it.
// The reset runs apart, and is waited for: the library's reset waits for its
// sending loop, which, when it fails, waits for the receiving loop, which is
// the caller; the connection's Close, which that failure makes, ends the
// wait.
func (c *muxConn) reset(conn streamConn) {
	done := make(chan struct{})
	go func() {
		conn.abort()
		close(done)
	}()
	select {
	case <-done:
	case <-c.closed:
	}
}

func (c *muxConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.raw.Close()
}

// core is what both ends share: the multiplexer, its watchdog and the
// control stream.
type core struct {
	cfg    Config
	mux    *yamux.Session
	live   *liveConn
	budget *budget
	ledger *frameLedger

	ctl    *stream
	sendMu sync.Mutex
	inbox  chan Message
	// takes says which message types this end receives.
	takes func(MessageType) bool

	mu     sync.Mutex
	reason error // why the tunnel was closed by this end, if for a refusal
}

// startCore starts the multiplexer on transport, which reads from live (the
// connection below TLS, or the same connection where there is no TLS) and is
// closed by closing live.
func startCore(transport net.Conn, live *liveConn, blue bool, cfg Config) (*core, error) {
	b := &budget{excessLimit: cfg.ExcessMemory}
	if !blue {
		b.limit, b.shared = cfg.WindowMemory, cfg.Memory
	}
	ledger := newFrameLedger(!blue, b)
	mc := &muxConn{Conn: transport, raw: live, writeTimeout: cfg.DeadAfter, ledger: ledger, closed: make(chan struct{})}
	var (
		mux *yamux.Session
		err error
	)
	if blue {
		mux, err = yamux.Server(mc, muxConfig(cfg, true), b.newSpan)
	} else {
		mux, err = yamux.Client(mc, muxConfig(cfg, false), b.newSpan)
	}
	if err != nil {
		return nil, err
	}
	c := &core{cfg: cfg, mux: mux, live: live, budget: b, ledger: ledger, inbox: make(chan Message)}
	mc.core.Store(c)
	go func() {
		// The library keeps nothing of a session that has ended.
		<-mux.CloseChan()
		ledger.end()
	}()
	go c.watchdog()
	go c.keepAlive(mc)
	return c, nil
}

// keepAlive sends a ping whenever nothing was written for KeepAlive. It does
// not wait for replies: the library's Ping does, and sends no other ping
// while one is unanswered, so a reply stuck behind data on a slow path would
// leave the other side hearing nothing. Only the watchdog declares the
// tunnel dead.
func (c *core) keepAlive(mc *muxConn) {
	t := time.NewTicker(c.cfg.KeepAlive)
	defer t.Stop()
	last := mc.writes.Load()
	for {
		select {
		case <-c.mux.CloseChan():
			return
		case <-t.C:
		}
		if now := mc.writes.Load(); now != last {
			last = now
			continue
		}
		if mc.ping() != nil {
			c.closeFor(ErrClosed)
			return
		}
		last = mc.writes.Load()
	}
}

// watchdog closes the session when nothing at all has been read from the
// connection for DeadAfter. It looks every DeadAfter/8, so it acts between
// DeadAfter and 9/8 DeadAfter after the last byte.
func (c *core) watchdog() {
	tick := max(c.cfg.DeadAfter/8, time.Millisecond)
	t := time.NewTicker(tick)
	defer t.Stop()
	last := c.live.reads.Load()
	var quiet time.Duration
	for {
		select {
		case <-c.mux.CloseChan():
			return
		case <-t.C:
		}
		if now := c.live.reads.Load(); now != last {
			last, quiet = now, 0
			continue
		}
		quiet += tick
		if quiet >= c.cfg.DeadAfter {
			c.closeFor(errDead)
			return
		}
	}
}

var errDead = errors.New("tunnel: nothing received in time")

func (c *core) done() <-chan struct{} { return c.mux.CloseChan() }

func (c *core) close() error {
	_ = c.mux.Close()
	return nil
}

// closeFor ends the tunnel and records why, unless it had already ended.
func (c *core) closeFor(reason error) {
	c.mu.Lock()
	if c.reason == nil && !c.mux.IsClosed() {
		c.reason = reason
	}
	c.mu.Unlock()
	_ = c.mux.Close()
}

// closedErr is the error for a call on an ended tunnel: ErrClosed, and the
// refusal that ended it if this end refused something.
func (c *core) closedErr() error {
	c.mu.Lock()
	reason := c.reason
	c.mu.Unlock()
	if reason != nil && reason != ErrClosed {
		return fmt.Errorf("%w: %w", ErrClosed, reason)
	}
	return ErrClosed
}

// readControl delivers the other side's control messages to Receive. A
// message that does not decode, or that this end does not take, ends the
// tunnel; so does the end of the control stream.
func (c *core) readControl() {
	for {
		body, err := readFrame(c.ctl)
		if err != nil {
			if errors.Is(err, ErrMessage) {
				c.closeFor(ErrMessage)
			} else {
				c.closeFor(ErrClosed)
			}
			return
		}
		m, err := decodeMessage(body)
		if err != nil || !c.takes(m.Type) {
			c.closeFor(ErrMessage)
			return
		}
		select {
		case c.inbox <- m:
		case <-c.done():
			return
		}
	}
}

func (c *core) receive(ctx context.Context) (Message, error) {
	if c.mux.IsClosed() {
		return Message{}, c.closedErr()
	}
	select {
	case m := <-c.inbox:
		return m, nil
	case <-ctx.Done():
		return Message{}, ctx.Err()
	case <-c.done():
		return Message{}, c.closedErr()
	}
}

// send writes one message on the control stream. A write cut off part way
// would leave the stream out of step, so it ends the tunnel.
func (c *core) send(ctx context.Context, m Message, allowed func(MessageType) bool) error {
	if !allowed(m.Type) {
		return ErrMessage
	}
	body, err := encodeMessage(m)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.mux.IsClosed() {
		return c.closedErr()
	}
	n, err := writeWithContext(ctx, c.ctl, frame(body))
	if err == nil {
		return nil
	}
	if n > 0 {
		c.closeFor(ErrClosed)
	}
	ended := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
	if c.mux.IsClosed() {
		if ended {
			// The context ended the write part way, and that closed the
			// tunnel: say both.
			return fmt.Errorf("%w: %w", c.closedErr(), err)
		}
		return c.closedErr()
	}
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	return err
}

// writeWithContext writes b to st, giving up when ctx ends. A write cut off
// because ctx ended returns ctx's error; one cut off by ctx's deadline
// returns context.DeadlineExceeded even if ctx has not yet noticed that its
// deadline passed: the stream's timer and the context's are two timers for
// the same instant, and either may run first.
func writeWithContext(ctx context.Context, st net.Conn, b []byte) (int, error) {
	d, hasDeadline := ctx.Deadline()
	if hasDeadline {
		_ = st.SetWriteDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { _ = st.SetWriteDeadline(time.Unix(1, 0)) })
	n, err := st.Write(b)
	stop()
	_ = st.SetWriteDeadline(time.Time{})
	if err != nil && errors.Is(err, yamux.ErrTimeout) {
		// Only ctx sets this stream's write deadline, so a timeout means
		// ctx ended: cancelled (its AfterFunc ran, so Err is set) or past
		// its deadline (Err may not be set yet).
		if cerr := ctx.Err(); cerr != nil {
			return n, cerr
		}
		if hasDeadline {
			return n, context.DeadlineExceeded
		}
	}
	return n, err
}

// redSession is red's end once the handshake is done.
type redSession struct {
	*core
	portal signed.PublicKey
}

// redTakes: blue sends hellos and reports.
func redTakes(t MessageType) bool {
	return t == TypeHello || t == TypeReport || t == TypeChallenge || t == TypeChallengeWithdraw
}

// redSends: red sends statements, grants and displaced messages.
func redSends(t MessageType) bool {
	return t == TypeStatement || t == TypeGrant || t == TypeDisplaced || t == TypeChallengeServed
}

// startRed runs red's end on transport after the handshake: it starts the
// multiplexer, opens the control stream and sends statementFrame, a framed
// statement message.
func startRed(ctx context.Context, transport net.Conn, live *liveConn, portal signed.PublicKey, statementFrame []byte, cfg Config) (*redSession, error) {
	c, err := startCore(transport, live, false, cfg)
	if err != nil {
		_ = live.Close()
		return nil, err
	}
	c.takes = redTakes
	stop := context.AfterFunc(ctx, func() { _ = c.close() })
	defer stop()
	ctl, err := c.mux.OpenStream(ctx)
	if err != nil {
		_ = c.close()
		return nil, startErr(ctx, err)
	}
	c.ctl = c.wrap(ctl, false)
	if _, err := writeWithContext(ctx, c.ctl, statementFrame); err != nil {
		_ = c.close()
		return nil, startErr(ctx, err)
	}
	if !stop() {
		_ = c.close()
		return nil, startErr(ctx, ctx.Err())
	}
	go c.readControl()
	return &redSession{core: c, portal: portal}, nil
}

// startErr is the error for a setup step that failed: the context's error if
// it ended, ErrClosed otherwise.
func startErr(ctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return ErrClosed
}

func (r *redSession) open(ctx context.Context, browser netip.AddrPort) (net.Conn, error) {
	line, ok := addressLine(browser)
	if !ok {
		return nil, ErrAddress
	}
	if r.mux.IsClosed() {
		return nil, r.closedErr()
	}
	// The stream's initial window is held before the library is asked, and
	// refused here when it does not fit: refused inside the library, it
	// would cost the session one of its places for streams not yet
	// acknowledged (see budget). By the time OpenStream returns, the
	// stream's own span carries the window, or the stream was not made.
	if !r.budget.hold() {
		return nil, ErrMemory
	}
	raw, err := r.mux.OpenStream(ctx)
	r.budget.unhold()
	if err != nil {
		if r.mux.IsClosed() {
			return nil, r.closedErr()
		}
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}
	st := r.wrap(raw, true)
	if _, err := writeWithContext(ctx, raw, line); err != nil {
		st.abort()
		if r.mux.IsClosed() {
			return nil, r.closedErr()
		}
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}
	return st, nil
}

// blueSession is blue's end once the statement is accepted.
type blueSession struct {
	*core
	red       signed.PublicKey
	statement []byte

	// slots bounds the browser streams blue holds that the application has
	// not yet taken: those whose opening line is being read and those
	// waiting for Accept. A stream that finds no slot is reset.
	slots chan struct{}
	ready chan pendingStream
}

type pendingStream struct {
	conn *browserConn
	addr netip.AddrPort
}

// browserConn is a browser stream as blue's application sees it.
type browserConn struct {
	*stream
	remote *net.TCPAddr
}

// RemoteAddr returns the browser's address from the opening line.
func (c *browserConn) RemoteAddr() net.Addr { return c.remote }

// blueTakes: red sends grants, statements and displaced messages.
func blueTakes(t MessageType) bool {
	return t == TypeGrant || t == TypeStatement || t == TypeDisplaced || t == TypeChallengeServed
}

// blueSends: blue sends reports.
func blueSends(t MessageType) bool {
	return t == TypeReport || t == TypeChallenge || t == TypeChallengeWithdraw
}

// startBlue runs blue's end on transport after the handshake, as Dial
// describes: the control stream, the statement, verify, the hello.
func startBlue(ctx context.Context, transport net.Conn, live *liveConn, redKey signed.PublicKey, verify func([]byte, signed.PublicKey) error, cfg Config) (*blueSession, error) {
	hello, err := encodeMessage(Message{Type: TypeHello})
	if err != nil {
		_ = live.Close()
		return nil, err
	}
	c, err := startCore(transport, live, true, cfg)
	if err != nil {
		_ = live.Close()
		return nil, err
	}
	c.takes = blueTakes
	stop := context.AfterFunc(ctx, func() { _ = c.close() })
	defer stop()
	fail := func(err error) (*blueSession, error) {
		_ = c.close()
		return nil, err
	}

	raw, err := c.mux.AcceptStream()
	if err != nil {
		return fail(fmt.Errorf("%w: %w", ErrStatement, startErr(ctx, err)))
	}
	ctl := c.wrap(raw, false)
	c.ctl = ctl
	if d, ok := ctx.Deadline(); ok {
		_ = ctl.SetReadDeadline(d)
	}
	body, err := readFrame(ctl)
	if err != nil {
		if errors.Is(err, ErrMessage) {
			return fail(ErrStatement)
		}
		return fail(fmt.Errorf("%w: %w", ErrStatement, startErr(ctx, err)))
	}
	_ = ctl.SetReadDeadline(time.Time{})
	m, err := decodeMessage(body)
	if err != nil || m.Type != TypeStatement {
		return fail(ErrStatement)
	}
	if err := verify(append([]byte(nil), m.Envelope...), redKey); err != nil {
		return fail(fmt.Errorf("%w: %w", ErrStatement, err))
	}
	if cerr := ctx.Err(); cerr != nil {
		return fail(fmt.Errorf("%w: %w", ErrStatement, cerr))
	}
	if _, err := writeWithContext(ctx, ctl, frame(hello)); err != nil {
		return fail(startErr(ctx, err))
	}
	if !stop() {
		return fail(startErr(ctx, ctx.Err()))
	}
	b := &blueSession{
		core:      c,
		red:       redKey,
		statement: m.Envelope,
		slots:     make(chan struct{}, cfg.MaxStreams),
		ready:     make(chan pendingStream, cfg.MaxStreams),
	}
	go c.readControl()
	go b.acceptLoop()
	return b, nil
}

// acceptLoop takes each stream red opens and reads its opening line.
func (b *blueSession) acceptLoop() {
	for {
		raw, err := b.mux.AcceptStream()
		if err != nil {
			return
		}
		st := b.wrap(raw, true)
		select {
		case b.slots <- struct{}{}:
			go b.readLine(st)
		default:
			st.abort()
		}
	}
}

// readLine reads a stream's opening line within HandshakeTimeout, and hands
// the stream to Accept or resets it.
func (b *blueSession) readLine(st *stream) {
	_ = st.SetReadDeadline(time.Now().Add(b.cfg.HandshakeTimeout))
	ap, err := readAddressLine(st)
	if err != nil {
		st.abort()
		<-b.slots
		return
	}
	_ = st.SetReadDeadline(time.Time{})
	p := pendingStream{conn: &browserConn{stream: st, remote: net.TCPAddrFromAddrPort(ap)}, addr: ap}
	select {
	case b.ready <- p:
	case <-b.done():
		st.abort()
		<-b.slots
	}
}

func (b *blueSession) accept(ctx context.Context) (net.Conn, netip.AddrPort, error) {
	if b.mux.IsClosed() {
		return nil, netip.AddrPort{}, b.closedErr()
	}
	select {
	case p := <-b.ready:
		<-b.slots
		return p.conn, p.addr, nil
	case <-ctx.Done():
		return nil, netip.AddrPort{}, ctx.Err()
	case <-b.done():
		return nil, netip.AddrPort{}, b.closedErr()
	}
}
