package red

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// Proves SPEC §4: red reads the server name and pipes the untouched bytes to
// the blue granted that name, which ends TLS; the browser's address
// reaches the machine.
func TestGrantedNameReachesPortal(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	cert, pool := selfSigned(t, "app."+zone)
	b := f.mustBlue(p, tlsEcho(cert))

	raw := f.dial()
	tc := tls.Client(raw, &tls.Config{ServerName: "app." + zone, RootCAs: pool})
	_ = tc.SetDeadline(time.Now().Add(within))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS through red: %v", err)
	}
	msg := bytes.Repeat([]byte("hello through red "), 1000)
	roundTrip(t, tc, msg, true)

	want := netip.MustParseAddrPort(raw.LocalAddr().String())
	select {
	case got := <-b.addrs:
		if got != want {
			t.Fatalf("machine was told %v, want %v", got, want)
		}
	case <-time.After(within):
		t.Fatal("no address at the machine")
	}
}

// Proves SPEC §4: each name goes to the machine granted it, and never to
// another machine.
func TestTwoPortals(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	pa, pb := newPortal(t, "alpha"), newPortal(t, "beta")
	f.load(f.goodStatement(1), f.grantFor(pa, 1, "app."+zone), f.grantFor(pb, 1, "web."+zone))
	f.serve()
	ba := f.mustBlue(pa, nil)
	bb := f.mustBlue(pb, nil)

	f.echoConn("app." + zone)
	if ba.streams() != 1 || bb.streams() != 0 {
		t.Fatalf("app: streams at alpha %d, beta %d", ba.streams(), bb.streams())
	}
	f.echoConn("web." + zone)
	if ba.streams() != 1 || bb.streams() != 1 {
		t.Fatalf("web: streams at alpha %d, beta %d", ba.streams(), bb.streams())
	}
}

// Proves SPEC §5: a server name is taken with ASCII capitals lowered, and
// routed as the lower-case name.
func TestCapitalsLowered(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	b := f.mustBlue(p, nil)
	f.echoConn("ApP.ExAmple.TEST")
	if b.streams() != 1 {
		t.Fatal("mixed-case name not routed")
	}
}

// Proves SPEC §11: the certificate-challenge handshake for a granted name
// reaches its machine like any other connection for the name.
func TestACMEChallengeRouted(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	b := f.mustBlue(p, nil)
	f.echoConn("app."+zone, "acme-tls/1")
	if b.streams() != 1 {
		t.Fatal("challenge handshake not routed")
	}
}

// Proves SPEC §4, §5, §10: a connection is dropped, with nothing sent to it,
// when its hello is not a TLS hello, names no server or no valid name, names
// one no connected machine holds, or asks for the tunnel as a browser.
func TestRefused(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	idle := newPortal(t, "idle")
	f.load(f.goodStatement(1),
		f.grantFor(p, 1, "app."+zone, "a.w."+zone),
		f.grantFor(idle, 1, "idle."+zone))
	f.serve()
	b := f.mustBlue(p, nil)

	// The fixed name under the wildcard is routed; the cases below are not.
	f.echoConn("a.w." + zone)

	big := make([]byte, 70_000)
	_, _ = (&endless{}).Read(big)

	cases := []struct {
		name string
		in   []byte
	}{
		// Proves SPEC §10: bytes that are not a TLS hello are dropped.
		{"not TLS", []byte("GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n")},
		// Proves SPEC §10: a hello that names no server is dropped.
		{"no server name", rawHello(t, "", nil)},
		// Proves SPEC §5: a control character is not in a name.
		{"control character", rawHello(t, "ap\x01p."+zone, nil)},
		// Proves SPEC §5: a space is not in a name.
		{"space", rawHello(t, "ap p."+zone, nil)},
		// Proves SPEC §5: a byte that is not ASCII is not in a name.
		{"non-ASCII", rawHello(t, "app\xc3\xa9."+zone, nil)},
		// Proves SPEC §5: a name has no trailing dot.
		{"trailing dot", rawHello(t, "app."+zone+".", nil)},
		// Proves SPEC §5: a label with hyphens in its third and fourth places is refused.
		{"xn-- label", rawHello(t, "xn--app."+zone, nil)},
		// Proves SPEC §4: a name no grant covers is dropped.
		{"ungranted", rawHello(t, "other."+zone, nil)},
		// Proves SPEC §5: a name under a wildcard that is not provisioned is dropped.
		{"unprovisioned under wildcard", rawHello(t, "zzz.w."+zone, nil)},
		// Proves SPEC §10: a name whose machine has no tunnel is dropped.
		{"machine not connected", rawHello(t, "idle."+zone, nil)},
		// Proves SPEC §10: a browser asking for the tunnel's name is dropped.
		{"tunnel name, no protocol", rawHello(t, tunnelHost, nil)},
		// Proves SPEC §10: the tunnel's name with another protocol is dropped.
		{"tunnel name, other protocol", rawHello(t, tunnelHost, []string{"h2"})},
		// Proves SPEC §11: a hello still going past the bound is dropped.
		{"hello too large", big},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.t = t
			f.sendRefused(c.in)
		})
	}
	f.t = t
	if b.streams() != 1 {
		t.Fatalf("machine was given %d streams; want only the routed one", b.streams())
	}
}

// Proves SPEC §11: a connection that sends no hello within HelloTimeout is
// closed, with nothing sent.
func TestHelloTimeout(t *testing.T) {
	f := newFixture(t, fixtureOpts{helloTimeout: 200 * time.Millisecond})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	c := f.dial()
	start := time.Now()
	expectRefused(t, c)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("closed after %v", d)
	}
	// Half a hello and then silence is cut off the same way.
	c2 := f.dial()
	h := rawHello(t, "app."+zone, nil)
	_, _ = c2.Write(h[:len(h)/2])
	expectRefused(t, c2)
}

// Proves SPEC §10: a machine whose key is in a grant is sent the statement
// first and then its grant, byte for byte; a key in no grant is refused;
// Connected follows the tunnel.
func TestTunnel(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	stranger := newPortal(t, "stranger")
	stmt := f.goodStatement(1)
	g := f.grantFor(p, 1, "app."+zone)
	f.load(stmt, g)
	f.serve()

	if f.r.Connected(p.pub) {
		t.Fatal("connected before dialling")
	}
	b := f.mustBlue(p, nil)
	if !bytes.Equal(b.statement, stmt) {
		t.Fatal("statement not sent byte for byte")
	}
	m := b.next(t)
	if m.Type != tunnel.TypeGrant || !bytes.Equal(m.Envelope, g) {
		t.Fatal("second message is not the machine's grant byte for byte")
	}

	if _, err := f.dialBlue(stranger, nil); err == nil {
		t.Fatal("a key in no grant set up a tunnel")
	}
	if f.r.Connected(stranger.pub) {
		t.Fatal("stranger reported connected")
	}

	b.close()
	testutil.Eventually(t, within, "machine disconnected", func() bool { return !f.r.Connected(p.pub) })
}

// Proves SPEC §10: a second tunnel from the same key replaces the first,
// whose browser connections close with it.
func TestTunnelReplaced(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	first := f.mustBlue(p, nil)
	c := f.echoConn("app." + zone)

	second := f.mustBlue(p, nil)
	select {
	case <-first.b.Done():
	case <-time.After(within):
		t.Fatal("first tunnel not closed")
	}
	expectClosed(t, c)
	if !f.r.Connected(p.pub) {
		t.Fatal("not connected after replacement")
	}
	f.echoConn("app." + zone)
	if second.streams() != 1 {
		t.Fatal("new connection did not reach the second tunnel")
	}
}

// Proves SPEC §5: when a second tunnel arrives from a machine's key, red sends
// the first one a displaced message, and closes it only after that.
func TestDisplacedToldBeforeClosed(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	first := f.mustBlue(p, nil)
	if m := first.next(t); m.Type != tunnel.TypeGrant {
		t.Fatalf("first message %q", m.Type)
	}
	second := f.mustBlue(p, nil)
	if m := first.next(t); m.Type != tunnel.TypeDisplaced || m.Envelope != nil || m.Formats != nil {
		t.Fatalf("the old tunnel got %+v; want a displaced message", m)
	}
	select {
	case <-first.b.Done():
	case <-time.After(within):
		t.Fatal("the old tunnel was not closed")
	}
	select {
	case m := <-second.msgs:
		if m.Type != tunnel.TypeGrant {
			t.Fatalf("the new tunnel got %q", m.Type)
		}
	case <-time.After(within):
		t.Fatal("the new tunnel got no grant")
	}
	select {
	case m := <-second.msgs:
		t.Fatalf("the new tunnel got %q", m.Type)
	default:
	}
	if !f.r.Connected(p.pub) {
		t.Fatal("not connected after the displacement")
	}
}

// Proves SPEC §5: an old tunnel that neither reads nor closes when it is
// displaced does not delay the new one, and is closed within about a second.
func TestStalledOldTunnelDoesNotDelayNew(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()

	// A blue end that never reads a control message and never closes.
	conn, err := net.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	id, err := tunnel.NewIdentity(p.key)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	stalled, err := tunnel.Dial(ctx, conn, tunnelHost, id, []int{1}, func([]byte, signed.PublicKey) error { return nil }, fastTunnel())
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	testutil.Eventually(t, within, "machine connected", func() bool { return f.r.Connected(p.pub) })

	start := time.Now()
	second := f.mustBlue(p, nil)
	select {
	case m := <-second.msgs:
		if m.Type != tunnel.TypeGrant {
			t.Fatalf("the new tunnel got %q", m.Type)
		}
	case <-time.After(within):
		t.Fatal("the new tunnel got no grant")
	}
	select {
	case <-stalled.Done():
		if time.Since(start) < displaceWait/2 {
			t.Fatal("the stalled tunnel was closed before red's wait")
		}
	case <-time.After(within):
		t.Fatal("the stalled tunnel was not closed")
	}
	f.echoConn("app." + zone)
	if second.streams() != 1 {
		t.Fatal("a new connection did not reach the new tunnel")
	}
}

// Proves SPEC §10: a tunnel that ends takes its browser connections with it,
// and new connections for its names are refused until it is back.
func TestTunnelEnds(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	b := f.mustBlue(p, nil)
	c1 := f.echoConn("app." + zone)
	c2 := f.echoConn("app." + zone)
	b.close()
	expectClosed(t, c1)
	expectClosed(t, c2)
	testutil.Eventually(t, within, "machine disconnected", func() bool { return !f.r.Connected(p.pub) })
	f.sendRefused(rawHello(t, "app."+zone, nil))

	f.mustBlue(p, nil)
	f.echoConn("app." + zone)
}

// Proves SPEC §10: a pushed file whose statement is refused, or which is not
// in the one spelling, is refused whole, and red carries on with what it had.
func TestLoadRefusedKeepsOld(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	g := f.grantFor(p, 1, "app."+zone)
	f.load(f.goodStatement(1), g)
	f.serve()
	f.mustBlue(p, nil)
	open := f.echoConn("app." + zone)

	other := newPortal(t, "other")
	gone := f.grantFor(p, 2, "web."+zone) // would remove app if accepted
	files := map[string][]byte{
		"bad statement signature":   f.file(f.statement(2, f.redPub, newAdmin(t)), gone),
		"statement for another key": f.file(f.statement(2, other.pub, f.admin), gone),
		"wrong spelling":            append(f.file(f.goodStatement(2), gone), ' '),
	}
	for name, file := range files {
		t.Run(name, func(t *testing.T) {
			f.t = t
			if p, err := f.r.Load(file); err == nil || p != nil {
				t.Fatal("file accepted")
			}
			roundTrip(t, open, []byte("still open"), true)
			f.echoConn("app." + zone)
			f.sendRefused(rawHello(t, "web."+zone, nil))
		})
	}
	f.t = t
}

// Proves SPEC §10: a single grant that fails its check is left out and
// reported, without affecting the others.
func TestLoadOneBadGrant(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	pa, pb := newPortal(t, "alpha"), newPortal(t, "beta")
	got := f.load(f.goodStatement(1),
		f.grantSigned(pa, 1, newAdmin(t), "app."+zone),
		f.grantFor(pb, 1, "web."+zone))
	if len(got.Rejected) != 1 || got.Rejected[0].Index != 0 || len(got.Grants) != 1 {
		t.Fatalf("rejected %v, kept %d", got.Rejected, len(got.Grants))
	}
	f.serve()
	f.mustBlue(pb, nil)
	f.echoConn("web." + zone)
	if _, err := f.dialBlue(pa, nil); err == nil {
		t.Fatal("machine of the left-out grant set up a tunnel")
	}
}

// Proves SPEC §10: red sends a machine its grant and statement whenever they
// change, and nothing to a machine whose grant did not change.
func TestLoadSendsChanges(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	pa, pb := newPortal(t, "alpha"), newPortal(t, "beta")
	ga1, gb1 := f.grantFor(pa, 1, "app."+zone), f.grantFor(pb, 1, "web."+zone)
	st1 := f.goodStatement(1)
	f.load(st1, ga1, gb1)
	f.serve()
	ba, bb := f.mustBlue(pa, nil), f.mustBlue(pb, nil)
	ba.next(t)
	bb.next(t)

	// alpha's grant changes; beta's does not.
	ga2 := f.grantFor(pa, 2, "app."+zone, "app2."+zone)
	f.load(st1, ga2, gb1)
	if m := ba.next(t); m.Type != tunnel.TypeGrant || !bytes.Equal(m.Envelope, ga2) {
		t.Fatal("alpha not sent its new grant")
	}
	f.echoConn("app2."+zone, "h2") // a name added by a grant is routed
	// Now beta's changes. The next thing beta hears is that grant, so it was
	// sent nothing in between.
	gb2 := f.grantFor(pb, 2, "web."+zone)
	f.load(st1, ga2, gb2)
	if m := bb.next(t); m.Type != tunnel.TypeGrant || !bytes.Equal(m.Envelope, gb2) {
		t.Fatal("beta was sent something other than its new grant")
	}

	// A new statement goes to every connected machine, before any grant.
	st2 := f.goodStatement(2)
	ga3 := f.grantFor(pa, 3, "app."+zone)
	f.load(st2, ga3, gb2)
	if m := ba.next(t); m.Type != tunnel.TypeStatement || !bytes.Equal(m.Envelope, st2) {
		t.Fatal("alpha not sent the new statement first")
	}
	if m := ba.next(t); m.Type != tunnel.TypeGrant || !bytes.Equal(m.Envelope, ga3) {
		t.Fatal("alpha not sent its grant after the statement")
	}
	if m := bb.next(t); m.Type != tunnel.TypeStatement || !bytes.Equal(m.Envelope, st2) {
		t.Fatal("beta not sent the new statement")
	}
}

// Proves SPEC §10: a tunnel whose machine is no longer in the file is closed.
func TestLoadRemovesPortal(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	pa, pb := newPortal(t, "alpha"), newPortal(t, "beta")
	gb := f.grantFor(pb, 1, "web."+zone)
	f.load(f.goodStatement(1), f.grantFor(pa, 1, "app."+zone), gb)
	f.serve()
	ba := f.mustBlue(pa, nil)
	f.mustBlue(pb, nil)
	c := f.echoConn("app." + zone)

	f.load(f.goodStatement(1), gb)
	select {
	case <-ba.b.Done():
	case <-time.After(within):
		t.Fatal("removed machine's tunnel not closed")
	}
	expectClosed(t, c)
	testutil.Eventually(t, within, "machine disconnected", func() bool { return !f.r.Connected(pa.pub) })
	if !f.r.Connected(pb.pub) {
		t.Fatal("other machine disconnected")
	}
	f.sendRefused(rawHello(t, "app."+zone, nil))
}

// Proves SPEC §10: when a grant removes a name, red closes its connections
// and refuses new ones; the machine's other names are untouched.
func TestLoadRemovesName(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone, "web."+zone))
	f.serve()
	f.mustBlue(p, nil)
	app := f.echoConn("app." + zone)
	web := f.echoConn("web." + zone)

	f.load(f.goodStatement(1), f.grantFor(p, 2, "app."+zone))
	expectClosed(t, web)
	roundTrip(t, app, []byte("app stays"), true)
	f.sendRefused(rawHello(t, "web."+zone, nil))
	if !f.r.Connected(p.pub) {
		t.Fatal("tunnel closed")
	}
}

// Proves SPEC §10: red does not serve before it has a file.
func TestServeNoFile(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := f.r.Serve(context.Background(), ln); !errors.Is(err, ErrNoFile) {
		t.Fatalf("Serve: %v", err)
	}
}

// Proves SPEC §10: when red stops it closes its listener, every tunnel and
// every connection, and leaves nothing running.
func TestServeStops(t *testing.T) {
	base := runtime.NumGoroutine()
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	b := f.mustBlue(p, nil)
	routed := f.echoConn("app." + zone)
	silent := f.dial() // still owes its hello

	if err := f.stop(); err != nil {
		t.Fatalf("Serve returned %v", err)
	}
	// Red has closed the tunnel; blue learns of it from the connection.
	select {
	case <-b.b.Done():
	case <-time.After(within):
		t.Fatal("tunnel still up after Serve returned")
	}
	expectClosed(t, routed)
	expectRefused(t, silent)
	if c, err := net.Dial("tcp", f.addr); err == nil {
		c.Close()
		t.Fatal("listener still open")
	}
	b.close()
	routed.Close()
	silent.Close()
	testutil.Eventually(t, within, "goroutines back to the count before the test", func() bool {
		return runtime.NumGoroutine() <= base
	})
}

// Proves SPEC §10: one slow browser does not slow another connection on the
// same tunnel, and red keeps reading the tunnel.
func TestSlowBrowser(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	var flooded atomic.Int64
	chunk := make([]byte, 64<<10)
	f.mustBlue(p, func(c net.Conn, n int) {
		if n != 0 {
			echo(c, n)
			return
		}
		defer c.Close()
		for flooded.Load() < 256<<20 {
			k, err := c.Write(chunk)
			flooded.Add(int64(k))
			if err != nil {
				return
			}
		}
	})
	slow := f.dial()
	if _, err := slow.Write(rawHello(t, "app."+zone, nil)); err != nil {
		t.Fatal(err)
	}
	testutil.Eventually(t, within, "machine wrote megabytes to the slow browser", func() bool {
		return flooded.Load() >= 2<<20
	})
	start := time.Now()
	fast := f.echoConn("app." + zone)
	roundTrip(t, fast, bytes.Repeat([]byte("x"), 100_000), true)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("second connection took %v", d)
	}
	if flooded.Load() >= 256<<20 {
		t.Fatal("the slow browser read everything; the test proves nothing")
	}
}

// Proves SPEC §8: nothing a client sent appears in red's log.
func TestLogHoldsNoClientBytes(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	f.serve()
	f.mustBlue(p, nil)
	f.sendRefused(rawHello(t, "zqmarkerone\x01."+zone, nil))
	f.sendRefused(rawHello(t, "ZQMARKERTHREE."+zone+".", nil))
	f.sendRefused([]byte("GET /zqmarkertwo HTTP/1.1\r\n\r\n"))
	f.echoConn("app." + zone)
	out := strings.ToLower(f.log.String())
	if out == "" {
		t.Fatal("nothing logged")
	}
	if strings.Contains(out, "zqmarker") {
		t.Fatalf("log holds client bytes:\n%s", out)
	}
}

// Proves SPEC §10: red's own checks of a hello, in a table: the name is
// taken only when it is valid.
func TestReadHello(t *testing.T) {
	cases := []struct {
		sni    string
		protos []string
		want   error
		name   string
		tunnel bool
	}{
		// Proves SPEC §5: capitals are lowered.
		{sni: "App.Example.Test", name: "app.example.test"},
		// Proves SPEC §10: the tunnel's protocol is seen.
		{sni: tunnelHost, protos: []string{"h2", tunnel.Protocol}, name: tunnelHost, tunnel: true},
		// Proves SPEC §10: a hello with no server name is refused.
		{sni: "", want: errNoServerName},
		// Proves SPEC §5: a control character is refused.
		{sni: "a\x01b." + zone, want: errBadServerName},
		// Proves SPEC §5: a space is refused.
		{sni: "a b." + zone, want: errBadServerName},
		// Proves SPEC §5: non-ASCII is refused.
		{sni: "caf\xc3\xa9." + zone, want: errBadServerName},
		// Proves SPEC §5: an encoded label is refused.
		{sni: "xn--caf-dma." + zone, want: errBadServerName},
		// Proves SPEC §5: a trailing dot is refused (the parser itself
		// refuses it as no hello).
		{sni: "app." + zone + ".", want: errNotHello},
	}
	for _, c := range cases {
		raw := rawHello(t, c.sni, c.protos)
		h, rec, err := readHello(bytes.NewReader(raw), maxHello)
		if !errors.Is(err, c.want) {
			t.Fatalf("%q: got %v, want %v", c.sni, err, c.want)
		}
		if err != nil {
			continue
		}
		if h.name.String() != c.name || h.tunnel != c.tunnel {
			t.Fatalf("%q: got %q tunnel=%v", c.sni, h.name, h.tunnel)
		}
		if len(rec) == 0 || !bytes.Equal(rec, raw[:len(rec)]) {
			t.Fatalf("%q: recording differs", c.sni)
		}
	}
}

// endless gives a hello that never ends: TLS handshake records of the
// largest size, the first starting a hello of almost the largest length the
// parser takes, so that only the bound stops it.
type endless struct{ n int }

func (e *endless) Read(p []byte) (int, error) {
	const record = 5 + 1<<14
	for i := range p {
		switch at := e.n % record; {
		case at == 0:
			p[i] = 0x16
		case at == 1:
			p[i] = 0x03
		case at == 2:
			p[i] = 0x01
		case at == 3:
			p[i] = 0x40
		case at == 4:
			p[i] = 0x00
		case e.n == 5:
			p[i] = 0x01 // client hello
		case e.n == 6:
			p[i] = 0x00
		case e.n == 7 || e.n == 8:
			p[i] = 0xff // length 0xffff
		default:
			p[i] = 0
		}
		e.n++
	}
	return len(p), nil
}

// Proves SPEC §11: red reads no more of a hello than its bound.
func TestReadHelloBound(t *testing.T) {
	e := &endless{}
	_, _, err := readHello(e, maxHello)
	if !errors.Is(err, errHelloTooLarge) {
		t.Fatalf("got %v", err)
	}
	if e.n > maxHello {
		t.Fatalf("read %d bytes", e.n)
	}
}

// Proves SPEC §10: the bytes read for the hello are given again first.
func TestReplayConn(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() { _, _ = a.Write([]byte("rest")); a.Close() }()
	rc := &replayConn{Conn: b, pending: []byte("hello,")}
	got, err := io.ReadAll(rc)
	if err != nil || string(got) != "hello,rest" {
		t.Fatalf("got %q %v", got, err)
	}
}

// Proves SPEC §8: an address red cannot carry ends the connection; a mapped
// IPv4 address and a zone are made plain.
func TestClientAddr(t *testing.T) {
	cases := []struct {
		addr net.Addr
		want string
		ok   bool
	}{
		{&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5}, "192.0.2.1:5", true},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 5}, "192.0.2.1:5", true},
		{&net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 5, Zone: "eth0"}, "[fe80::1]:5", true},
		{&net.TCPAddr{}, "", false},
		{&net.UnixAddr{Name: "/x", Net: "unix"}, "", false},
	}
	for _, c := range cases {
		got, ok := clientAddr(addrConn{c.addr})
		if ok != c.ok || (ok && got.String() != c.want) {
			t.Fatalf("%v: got %v %v", c.addr, got, ok)
		}
	}
}

type addrConn struct{ a net.Addr }

func (c addrConn) RemoteAddr() net.Addr { return c.a }

func (c addrConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c addrConn) Write([]byte) (int, error)        { return 0, io.EOF }
func (c addrConn) Close() error                     { return nil }
func (c addrConn) LocalAddr() net.Addr              { return c.a }
func (c addrConn) SetDeadline(time.Time) error      { return nil }
func (c addrConn) SetReadDeadline(time.Time) error  { return nil }
func (c addrConn) SetWriteDeadline(time.Time) error { return nil }
