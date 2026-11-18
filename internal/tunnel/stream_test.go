package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §10: each browser connection is one stream whose bytes pass
// untouched in both directions, after its opening line.
func TestStreamDataBothWays(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	rs, bs := p.open(t, "203.0.113.7:51234")
	up := bytes.Repeat([]byte("browser->service "), 100_000)
	down := bytes.Repeat([]byte("service->browser "), 100_000)
	errc := make(chan error, 2)
	go func() { _, err := rs.Write(up); errc <- err }()
	go func() { _, err := bs.Write(down); errc <- err }()
	gotUp := make([]byte, len(up))
	if _, err := io.ReadFull(bs, gotUp); err != nil || !bytes.Equal(gotUp, up) {
		t.Fatalf("red to blue: %v", err)
	}
	gotDown := make([]byte, len(down))
	if _, err := io.ReadFull(rs, gotDown); err != nil || !bytes.Equal(gotDown, down) {
		t.Fatalf("blue to red: %v", err)
	}
	for range 2 {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
}

type closeWriter interface{ CloseWrite() error }

// Proves SPEC §10: a stream closes one direction at a time (half-close), as
// a TCP connection does.
func TestStreamHalfClose(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	rs, bs := p.open(t, "203.0.113.7:51234")
	if _, err := rs.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := rs.(closeWriter).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(bs)
	if err != nil || string(got) != "request" {
		t.Fatalf("blue read %q %v", got, err)
	}
	// Blue's direction is still open after red's ended.
	if _, err := bs.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	if err := bs.(closeWriter).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err = io.ReadAll(rs)
	if err != nil || string(got) != "response" {
		t.Fatalf("red read %q %v", got, err)
	}
}

// Proves SPEC §10: blue's stream reports the browser's address, from the
// opening line, as its RemoteAddr.
func TestStreamRemoteAddr(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	for _, s := range []string{"203.0.113.7:51234", "[2001:db8::1]:443"} {
		_, bs := p.open(t, s)
		ta, ok := bs.RemoteAddr().(*net.TCPAddr)
		if !ok {
			t.Fatalf("RemoteAddr is %T", bs.RemoteAddr())
		}
		if ta.AddrPort() != mustAddrPort(t, s) {
			t.Fatalf("RemoteAddr %v, want %v", ta, s)
		}
	}
}

// Proves SPEC §10: a missed deadline on a stream is reported as the standard
// library's connections report it (a net.Error with Timeout and Temporary
// both true), and the stream stays usable after the deadline is cleared.
func TestStreamDeadlines(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	rs, bs := p.open(t, "203.0.113.7:51234")
	type temporary interface{ Temporary() bool }
	check := func(what string, err error) {
		t.Helper()
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("%s: %v is not a timeout net.Error", what, err)
		}
		if tmp, ok := err.(temporary); !ok || !tmp.Temporary() {
			t.Fatalf("%s: %v is not Temporary", what, err)
		}
	}
	for _, c := range []net.Conn{rs, bs} {
		c.SetReadDeadline(time.Now().Add(-time.Second))
		_, err := c.Read(make([]byte, 1))
		check("read", err)
		c.SetReadDeadline(time.Time{})
	}
	// A write blocks once the other side's window is full; its deadline ends it.
	rs.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := rs.Write(make([]byte, 4<<20))
	check("write", err)
	rs.SetWriteDeadline(time.Time{})
	// Recovery: blue reads what was sent, and both directions still work.
	got := make([]byte, n)
	if _, err := io.ReadFull(bs, got); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(bs, buf); err != nil || string(buf) != "after" {
		t.Fatalf("after recovery: %q %v", buf, err)
	}
	if _, err := bs.Write([]byte("back!")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(rs, buf); err != nil || string(buf) != "back!" {
		t.Fatalf("after recovery: %q %v", buf, err)
	}
}

// Proves SPEC §10: red closes any stream blue tries to open; it never reaches
// red's application.
func TestBlueOpenedStreamIsReset(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	before := p.red.impl.mux.NumStreams()
	st, err := p.blue.impl.mux.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st.Write([]byte("hello red"))
	st.SetReadDeadline(time.Now().Add(within))
	_, err = st.Read(make([]byte, 1))
	if err == nil || isTimeout(err) {
		t.Fatalf("blue's stream was not reset: %v", err)
	}
	if n := p.red.impl.mux.NumStreams(); n != before {
		t.Fatalf("red holds %d streams, had %d", n, before)
	}
	// The tunnel itself carries on.
	rs, bs := p.open(t, "203.0.113.7:1")
	rs.Write([]byte("x"))
	if _, err := io.ReadFull(bs, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §11: blue holds at most MaxStreams browser streams at once;
// red's further streams are refused until one closes.
func TestMaxStreams(t *testing.T) {
	cfg := fastConfig()
	cfg.MaxStreams = 5
	p := newPair(t, pairOpts{cfg: cfg})
	var held []net.Conn
	for i := range cfg.MaxStreams {
		_, bs := p.open(t, netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), uint16(1000+i)).String())
		held = append(held, bs)
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	extra, err := p.red.Open(ctx, mustAddrPort(t, "203.0.113.7:2000"))
	if err != nil {
		t.Fatal(err)
	}
	// The extra stream is reset by blue.
	extra.SetReadDeadline(time.Now().Add(within))
	if _, err := extra.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("stream beyond the limit was not refused: %v", err)
	}
	// Once one closes, red's next stream is taken.
	held[0].Close()
	testutil.Eventually(t, within, "a new stream is accepted after one closed", func() bool {
		c, err := p.red.Open(ctx, mustAddrPort(t, "203.0.113.7:3000"))
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, err = c.Read(make([]byte, 1))
		if !isTimeout(err) {
			return false // refused again: the slot is not free yet
		}
		return true
	})
	bs, ap, err := p.blue.Accept(ctx)
	if err != nil || ap.Port() != 3000 {
		t.Fatalf("Accept: %v %v", ap, err)
	}
	bs.Close()
}

// Proves SPEC §10: Close ends the tunnel and every stream on it, may be
// called more than once, and Done closes at both ends; every blocked call
// returns.
func TestCloseAndDone(t *testing.T) {
	for _, closer := range []string{"red", "blue"} {
		t.Run(closer+" closes", func(t *testing.T) {
			p := newPair(t, pairOpts{cfg: fastConfig()})
			rs, bs := p.open(t, "203.0.113.7:51234")
			errs := make(chan error, 8)
			ctx := context.Background()
			go func() { _, err := rs.Read(make([]byte, 1)); errs <- err }()
			go func() { _, err := bs.Read(make([]byte, 1)); errs <- err }()
			go func() { _, err := rs.Write(make([]byte, 8<<20)); errs <- err }()
			go func() { _, err := p.red.Receive(ctx); errs <- err }()
			go func() { _, err := p.blue.Receive(ctx); errs <- err }()
			go func() { _, _, err := p.blue.Accept(ctx); errs <- err }()
			if closer == "red" {
				p.red.Close()
				p.red.Close()
			} else {
				p.blue.Close()
				p.blue.Close()
			}
			waitDone(t, "red's Done", p.red.Done())
			waitDone(t, "blue's Done", p.blue.Done())
			for range 6 {
				if err := <-errs; err == nil {
					t.Fatal("a blocked call returned no error")
				}
			}
			if _, err := p.red.Receive(ctx); !errors.Is(err, ErrClosed) {
				t.Fatalf("Receive after close: %v", err)
			}
			if _, _, err := p.blue.Accept(ctx); !errors.Is(err, ErrClosed) {
				t.Fatalf("Accept after close: %v", err)
			}
			if _, err := p.red.Open(ctx, mustAddrPort(t, "203.0.113.7:1")); !errors.Is(err, ErrClosed) {
				t.Fatalf("Open after close: %v", err)
			}
			if err := p.blue.Send(ctx, Message{Type: TypeReport, Envelope: []byte(`{}`)}); !errors.Is(err, ErrClosed) {
				t.Fatalf("Send after close: %v", err)
			}
		})
	}
}

// Proves SPEC §10: when the connection under the tunnel breaks, both ends'
// Done close promptly.
func TestConnectionBreaks(t *testing.T) {
	p := newPair(t, pairOpts{cfg: Config{HandshakeTimeout: 2 * time.Second}}) // default 90 s DeadAfter
	p.blueRawClose()
	waitDone(t, "blue's Done", p.blue.Done())
	waitDone(t, "red's Done", p.red.Done())
}

// Proves SPEC §10: no goroutine outlives a closed tunnel.
func TestNoGoroutineLeak(t *testing.T) {
	base := runtime.NumGoroutine()
	func() {
		p := newPair(t, pairOpts{cfg: fastConfig()})
		for i := range 20 {
			rs, bs := p.open(t, netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1"), uint16(i+1)).String())
			rs.Write([]byte("x"))
			io.ReadFull(bs, make([]byte, 1))
		}
		// Streams red opened but blue never accepted, and one with no line.
		ctx := context.Background()
		p.red.Open(ctx, mustAddrPort(t, "203.0.113.9:9"))
		p.red.impl.mux.OpenStream(ctx)
		go p.blue.Receive(ctx)
		go p.red.Receive(ctx)
		p.red.Close()
		waitDone(t, "blue's Done", p.blue.Done())
	}()
	goroutinesBack(t, base)
}

// Proves SPEC §10: control messages pass in both directions, and each side
// refuses to send a type that is not its own.
func TestControlMessages(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	big := []byte(`{"p":"` + string(bytes.Repeat([]byte("a"), 300_000)) + `"}`)
	if err := p.red.Send(ctx, Message{Type: TypeGrant, Envelope: big}); err != nil {
		t.Fatal(err)
	}
	m, err := p.blue.Receive(ctx)
	if err != nil || m.Type != TypeGrant || !bytes.Equal(m.Envelope, big) {
		t.Fatalf("grant: %v %v", m.Type, err)
	}
	if err := p.blue.Send(ctx, Message{Type: TypeReport, Envelope: []byte(`{"r":1}`)}); err != nil {
		t.Fatal(err)
	}
	m, err = p.red.Receive(ctx)
	if err != nil || m.Type != TypeReport {
		t.Fatalf("report: %v %v", m.Type, err)
	}
	for _, typ := range []MessageType{TypeHello, TypeReport} {
		if err := p.red.Send(ctx, Message{Type: typ, Envelope: []byte(`{}`), Formats: nil}); !errors.Is(err, ErrMessage) {
			t.Fatalf("red sent a %s: %v", typ, err)
		}
	}
	for _, m := range []Message{{Type: TypeGrant, Envelope: []byte(`{}`)}, {Type: TypeStatement, Envelope: []byte(`{}`)}, {Type: TypeHello, Formats: []int{1}}, {Type: TypeDisplaced}} {
		if err := p.blue.Send(ctx, m); !errors.Is(err, ErrMessage) {
			t.Fatalf("blue sent a %s: %v", m.Type, err)
		}
	}
	if isClosed(p.red.Done()) || isClosed(p.blue.Done()) {
		t.Fatal("a refused Send closed the tunnel")
	}
}

// Proves SPEC §5: red can tell blue it was displaced; blue receives the
// message, which carries nothing, and the tunnel stays up until one side
// closes it.
func TestDisplacedMessage(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := p.red.Send(ctx, Message{Type: TypeDisplaced}); err != nil {
		t.Fatal(err)
	}
	m, err := p.blue.Receive(ctx)
	if err != nil || m.Type != TypeDisplaced || m.Envelope != nil || m.Formats != nil {
		t.Fatalf("displaced: %+v %v", m, err)
	}
	if isClosed(p.red.Done()) || isClosed(p.blue.Done()) {
		t.Fatal("the message closed the tunnel")
	}
}

// Proves SPEC §10: a control message of a type the receiving side does not
// take closes the tunnel and is reported as ErrMessage, in each direction.
func TestWrongMessageTypeCloses(t *testing.T) {
	cases := []struct {
		name string
		to   string
		m    Message
	}{
		{"red sends a report", "blue", Message{Type: TypeReport, Envelope: []byte(`{}`)}},
		{"red sends a hello", "blue", Message{Type: TypeHello, Formats: []int{1}}},
		{"blue sends a grant", "red", Message{Type: TypeGrant, Envelope: []byte(`{}`)}},
		{"blue sends a statement", "red", Message{Type: TypeStatement, Envelope: []byte(`{}`)}},
		{"blue sends displaced", "red", Message{Type: TypeDisplaced}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPair(t, pairOpts{cfg: fastConfig()})
			body, err := EncodeMessage(tc.m)
			if err != nil {
				t.Fatal(err)
			}
			// Write past the sender's own check, as a hostile peer would.
			var c *core
			var recv func(context.Context) (Message, error)
			if tc.to == "blue" {
				c, recv = p.red.impl.core, p.blue.Receive
			} else {
				c, recv = p.blue.impl.core, p.red.Receive
			}
			if _, err := c.ctl.Write(frame(body)); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), within)
			defer cancel()
			_, err = recv(ctx)
			if !errors.Is(err, ErrMessage) || !errors.Is(err, ErrClosed) {
				t.Fatalf("got %v, want ErrMessage and ErrClosed", err)
			}
			waitDone(t, "red's Done", p.red.Done())
			waitDone(t, "blue's Done", p.blue.Done())
		})
	}
}

// Proves SPEC §10: a control message that does not decode closes the tunnel
// (a truncated one, and a declared length above MaxMessage).
func TestBadControlFrameCloses(t *testing.T) {
	for name, raw := range map[string][]byte{
		"length above the limit": binary.BigEndian.AppendUint32(nil, MaxMessage+1),
		"not one spelling":       frame([]byte(`{"type":"grant", "envelope":{}}`)),
		"zero length":            {0, 0, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPair(t, pairOpts{cfg: fastConfig()})
			p.red.impl.ctl.Write(raw)
			ctx, cancel := context.WithTimeout(context.Background(), within)
			defer cancel()
			if _, err := p.blue.Receive(ctx); !errors.Is(err, ErrMessage) {
				t.Fatalf("got %v", err)
			}
			waitDone(t, "red's Done", p.red.Done())
		})
	}
	t.Run("truncated", func(t *testing.T) {
		p := newPair(t, pairOpts{cfg: fastConfig()})
		p.red.impl.ctl.Write(frame([]byte(`{"type":"grant","envelope":{}}`))[:10])
		p.red.impl.ctl.CloseWrite()
		ctx, cancel := context.WithTimeout(context.Background(), within)
		defer cancel()
		if _, err := p.blue.Receive(ctx); !errors.Is(err, ErrClosed) {
			t.Fatalf("got %v", err)
		}
		waitDone(t, "blue's Done", p.blue.Done())
	})
}

// Proves SPEC §10: Receive and Accept give up when their context ends,
// without harming the tunnel.
func TestContextEnds(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.blue.Receive(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, _, err := p.blue.Accept(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := p.red.Send(ctx, Message{Type: TypeGrant, Envelope: []byte(`{}`)}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	rs, bs := p.open(t, "203.0.113.7:5")
	rs.Write([]byte("ok"))
	if _, err := io.ReadFull(bs, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §10: red refuses to open a stream for an address blue would
// refuse (one with a zone, or none).
func TestOpenRefusesBadAddress(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	for _, ap := range []netip.AddrPort{{}, netip.AddrPortFrom(netip.MustParseAddr("fe80::1%eth0"), 80)} {
		if _, err := p.red.Open(context.Background(), ap); err == nil {
			t.Fatalf("opened a stream for %v", ap)
		}
	}
}

// Proves SPEC §10: no goroutine outlives a tunnel that failed to set up.
func TestNoGoroutineLeakOnFailedSetup(t *testing.T) {
	base := runtime.NumGoroutine()
	cfg := fastConfig()
	cfg.HandshakeTimeout = 200 * time.Millisecond
	for range 3 {
		if err := newPairErr(t, cfg, errors.New("refused")); !errors.Is(err, ErrStatement) {
			t.Fatal(err)
		}
		// Red sends nothing after the handshake.
		err := dialWith(t, cfg, func(c net.Conn) error {
			tc := tlsServer(c, newID(t))
			if err := tc.Handshake(); err != nil {
				return err
			}
			_, err := io.Copy(io.Discard, tc)
			return err
		})
		if !errors.Is(err, ErrStatement) {
			t.Fatal(err)
		}
	}
	goroutinesBack(t, base)
}

// Proves SPEC §10: red refuses to open a stream for an address an opening line cannot carry.
func TestOpenRefusesAnAddressWithNoOneSpelling(t *testing.T) {
	cfg := Config{}.withDefaults()
	if cfg.KeepAlive >= cfg.DeadAfter {
		t.Fatalf("default keep-alive %v is not below dead-after %v", cfg.KeepAlive, cfg.DeadAfter)
	}
	odd := Config{KeepAlive: time.Minute, DeadAfter: 3 * time.Second}.withDefaults()
	if odd.KeepAlive != time.Second {
		t.Errorf("a keep-alive above dead-after became %v, want a third of dead-after", odd.KeepAlive)
	}
	r := &redSession{}
	for _, bad := range []netip.AddrPort{{}, netip.MustParseAddrPort("[fe80::1%eth0]:443")} {
		if _, err := r.open(context.Background(), bad); !errors.Is(err, ErrAddress) {
			t.Errorf("Open(%v) = %v, want ErrAddress", bad, err)
		}
	}
}
