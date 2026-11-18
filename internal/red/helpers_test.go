package red

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

const (
	zone       = "example.test"
	tunnelHost = "tunnel.example.test"
	// within is how long a test waits for what should happen at once.
	within = 10 * time.Second
)

func fastTunnel() tunnel.Config {
	return tunnel.Config{KeepAlive: 100 * time.Millisecond, DeadAfter: 3 * time.Second, HandshakeTimeout: 3 * time.Second}
}

// syncBuffer is a log sink safe for several goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// testPortal is a blue's keys.
type testPortal struct {
	name string
	key  ed25519.PrivateKey
	pub  signed.PublicKey
}

func newPortal(t testing.TB, name string) *testPortal {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.Ed25519Signer(key)
	if err != nil {
		t.Fatal(err)
	}
	return &testPortal{name: name, key: key, pub: s.Public()}
}

func newAdmin(t testing.TB) signed.Signer {
	t.Helper()
	pem, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.ECDSASignerFromPEM(pem)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// fixture is a red under test, with the admin who signs its files.
type fixture struct {
	t      *testing.T
	admin  signed.Signer
	redKey ed25519.PrivateKey
	redPub signed.PublicKey
	r      *Red
	log    *syncBuffer
	addr   string
	cancel context.CancelFunc
	served chan error
	// signedAt, if set, is the signing time of every statement and grant
	// the fixture makes, which then expire 30 days later, as the admin's
	// do. Zero gives the fixed times 1000 and 2000, for a Red loaded
	// directly, which judges no time. A service judges a file by its clock
	// (SPEC §10), so a host sets this to its clock's time.
	signedAt int64
}

// times returns the signing and expiry times of what the fixture makes.
func (f *fixture) times() (signedAt, expires int64) {
	if f.signedAt == 0 {
		return 1000, 2000
	}
	return f.signedAt, f.signedAt + 30*24*3600
}

type fixtureOpts struct {
	helloTimeout time.Duration
	// config, if set, changes the Config before red is made.
	config func(*Config)
}

func newFixture(t *testing.T, o fixtureOpts) *fixture {
	t.Helper()
	_, redKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := signed.Ed25519Signer(redKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, admin: newAdmin(t), redKey: redKey, redPub: rs.Public(), log: &syncBuffer{}}
	ht := o.helloTimeout
	if ht == 0 {
		ht = 3 * time.Second
	}
	cfg := Config{
		TunnelName:   mustName(t, tunnelHost),
		AdminKey:     f.admin.Public(),
		Key:          redKey,
		HelloTimeout: ht,
		Tunnel:       fastTunnel(),
		Log:          slog.New(slog.NewTextHandler(f.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	if o.config != nil {
		o.config(&cfg)
	}
	f.r, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func mustName(t testing.TB, s string) names.Name {
	t.Helper()
	n, err := names.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// statement returns a statement's envelope naming key, signed by signer.
func (f *fixture) statement(serial int64, key signed.PublicKey, signer signed.Signer) []byte {
	f.t.Helper()
	at, exp := f.times()
	p, err := (&grant.Statement{Format: grant.Format, Tunnel: tunnelHost, TunnelKey: key.String(), Serial: serial, Signed: at, Expires: exp}).Marshal()
	if err != nil {
		f.t.Fatal(err)
	}
	env, err := signed.Seal(signed.Statement, p, signer)
	if err != nil {
		f.t.Fatal(err)
	}
	return env
}

// goodStatement is the statement red accepts, with this serial.
func (f *fixture) goodStatement(serial int64) []byte {
	return f.statement(serial, f.redPub, f.admin)
}

// grantFor returns the envelope of a grant for p covering hosts. A host
// under "w.example.test" is a fixed name under the wildcard "w"; any other is
// static.
func (f *fixture) grantFor(p *testPortal, serial int64, hosts ...string) []byte {
	return f.grantSigned(p, serial, f.admin, hosts...)
}

func (f *fixture) grantSigned(p *testPortal, serial int64, signer signed.Signer, hosts ...string) []byte {
	f.t.Helper()
	hosts = append([]string(nil), hosts...)
	sort.Strings(hosts)
	at, exp := f.times()
	g := &grant.Grant{
		Format: grant.Format, Portal: p.name, PortalKey: p.pub.String(),
		Tunnel: tunnelHost, Serial: serial, Signed: at, Expires: exp, CredentialsUntil: grant.CredentialsUntil(at, exp),
		Entries: []grant.Entry{},
	}
	for _, h := range hosts {
		kind := grant.KindStatic
		// Names under "w" and "v" are fixed names of the wildcard.
		for _, w := range []string{"w", "v"} {
			if strings.HasSuffix(h, "."+w+"."+zone) {
				kind = grant.KindFixed
				g.Wildcard = w
			}
		}
		g.Entries = append(g.Entries, grant.Entry{Kind: kind, Name: h, Access: grant.AccessOpen, Port: 8080})
	}
	payload, err := g.Marshal()
	if err != nil {
		f.t.Fatal(err)
	}
	env, err := signed.Seal(signed.Grant, payload, signer)
	if err != nil {
		f.t.Fatal(err)
	}
	return env
}

func (f *fixture) file(statement []byte, grants ...[]byte) []byte {
	f.t.Helper()
	b, err := grant.MarshalPushed(statement, grants)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

// load loads a file that must be accepted.
func (f *fixture) load(statement []byte, grants ...[]byte) *grant.Pushed {
	f.t.Helper()
	p, err := f.r.Load(f.file(statement, grants...))
	if err != nil {
		f.t.Fatalf("Load: %v", err)
	}
	return p
}

// serve starts Serve on a loopback listener; stop ends it.
func (f *fixture) serve() {
	f.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	f.serveOn(ln)
}

// serveOn starts Serve on ln; stop ends it.
func (f *fixture) serveOn(ln net.Listener) {
	f.t.Helper()
	f.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	f.served = make(chan error, 1)
	go func() { f.served <- f.r.Serve(ctx, ln) }()
	f.t.Cleanup(func() { f.stop() })
}

// stop ends Serve and returns what it returned.
func (f *fixture) stop() error {
	if f.cancel == nil {
		return nil
	}
	f.cancel()
	f.cancel = nil
	select {
	case err := <-f.served:
		return err
	case <-time.After(within):
		f.t.Error("Serve did not return")
		return nil
	}
}

func (f *fixture) dial() net.Conn {
	f.t.Helper()
	c, err := net.Dial("tcp", f.addr)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { c.Close() })
	return c
}

// blue plays a blue over a real tunnel.
type blue struct {
	b         *tunnel.Blue
	statement []byte
	msgs      chan tunnel.Message
	addrs     chan netip.AddrPort
	wg        sync.WaitGroup
}

// handler serves one browser stream at blue.
type handler func(c net.Conn, n int)

func echo(c net.Conn, _ int) {
	defer c.Close()
	_, _ = io.Copy(c, c)
}

// dialBlue connects p's tunnel to red. It returns the error of tunnel.Dial.
func (f *fixture) dialBlue(p *testPortal, h handler) (*blue, error) {
	f.t.Helper()
	conn, err := net.Dial("tcp", f.addr)
	if err != nil {
		f.t.Fatal(err)
	}
	id, err := tunnel.NewIdentity(p.key)
	if err != nil {
		f.t.Fatal(err)
	}
	bl := &blue{msgs: make(chan tunnel.Message, 64), addrs: make(chan netip.AddrPort, 64)}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	b, err := tunnel.Dial(ctx, conn, tunnelHost, id, func(st []byte, _ signed.PublicKey) error {
		bl.statement = append([]byte(nil), st...)
		return nil
	}, fastTunnel())
	if err != nil {
		return nil, err
	}
	bl.b = b
	if h == nil {
		h = echo
	}
	bl.wg.Add(2)
	go func() {
		defer bl.wg.Done()
		for {
			m, err := b.Receive(context.Background())
			if err != nil {
				return
			}
			bl.msgs <- m
			if m.Type == tunnel.TypeDisplaced {
				// As a blue does: a displaced tunnel is closed.
				_ = b.Close()
			}
		}
	}()
	go func() {
		defer bl.wg.Done()
		for n := 0; ; n++ {
			c, addr, err := b.Accept(context.Background())
			if err != nil {
				return
			}
			select {
			case bl.addrs <- addr:
			default: // a test with more streams than this does not count them
			}
			bl.wg.Add(1)
			go func() {
				defer bl.wg.Done()
				h(c, n)
			}()
		}
	}()
	f.t.Cleanup(bl.close)
	return bl, nil
}

func (f *fixture) mustBlue(p *testPortal, h handler) *blue {
	f.t.Helper()
	b, err := f.dialBlue(p, h)
	if err != nil {
		f.t.Fatalf("tunnel.Dial: %v", err)
	}
	testutil.Eventually(f.t, within, "machine connected", func() bool { return f.r.Connected(p.pub) })
	return b
}

// close ends blue's tunnel and waits for its goroutines.
func (b *blue) close() {
	_ = b.b.Close()
	b.wg.Wait()
}

// next returns blue's next control message.
func (b *blue) next(t testing.TB) tunnel.Message {
	t.Helper()
	select {
	case m := <-b.msgs:
		return m
	case <-time.After(within):
		t.Fatal("no control message from red")
		return tunnel.Message{}
	}
}

// streams is how many browser streams blue has been given.
func (b *blue) streams() int { return len(b.addrs) }

// captureConn records what a TLS client writes and gives it nothing to read.
type captureConn struct {
	written bytes.Buffer
}

func (c *captureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *captureConn) Write(p []byte) (int, error)      { return c.written.Write(p) }
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }

// rawHello returns the bytes of a real TLS client's hello asking for sni,
// exactly as given (no lowering, no trailing dot removed), offering protos.
// An empty sni sends no server name.
func rawHello(t testing.TB, sni string, protos []string) []byte {
	t.Helper()
	placeholder := strings.Repeat("q", len(sni))
	c := &captureConn{}
	tc := tls.Client(c, &tls.Config{ServerName: placeholder, NextProtos: protos, InsecureSkipVerify: true})
	_ = tc.Handshake()
	b := c.written.Bytes()
	if len(b) == 0 {
		t.Fatal("no hello written")
	}
	if sni == "" {
		return b
	}
	if bytes.Count(b, []byte(placeholder)) != 1 {
		t.Fatal("placeholder not unique in hello; try again")
	}
	return bytes.Replace(b, []byte(placeholder), []byte(sni), 1)
}

// expectRefused checks that red closes c without writing a byte.
func expectRefused(t testing.TB, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(within))
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if n != 0 {
		t.Fatalf("red wrote %d bytes to a refused client", n)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("refused connection was not closed")
	}
	if err == nil {
		t.Fatal("read returned no error")
	}
}

// expectClosed checks that c is closed, whatever it had pending.
func expectClosed(t testing.TB, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(within))
	buf := make([]byte, 4096)
	for {
		_, err := c.Read(buf)
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("connection was not closed")
		}
		return
	}
}

// sendRefused dials red, writes b, and checks the connection is refused.
func (f *fixture) sendRefused(b []byte) {
	f.t.Helper()
	c := f.dial()
	_, _ = c.Write(b)
	expectRefused(f.t, c)
}

// echoConn dials red with a raw hello for sni and checks that the echo blue
// sends that very hello back. It returns the open connection.
func (f *fixture) echoConn(sni string, protos ...string) net.Conn {
	f.t.Helper()
	c := f.dial()
	h := rawHello(f.t, sni, protos)
	if _, err := c.Write(h); err != nil {
		f.t.Fatal(err)
	}
	roundTrip(f.t, c, h, false)
	return c
}

// roundTrip reads len(want) bytes from c and checks them, after writing them
// first if write.
func roundTrip(t testing.TB, c net.Conn, want []byte, write bool) {
	t.Helper()
	if write {
		if _, err := c.Write(want); err != nil {
			t.Fatal(err)
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(within))
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	_ = c.SetReadDeadline(time.Time{})
	if !bytes.Equal(got, want) {
		t.Fatal("round trip changed the bytes")
	}
}

// selfSigned returns a certificate for hosts and a pool that trusts it.
func selfSigned(t testing.TB, hosts ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: hosts[0]},
		DNSNames:     hosts,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool
}

// tlsEcho ends TLS with cert and echoes.
func tlsEcho(cert tls.Certificate) handler {
	return func(c net.Conn, _ int) {
		defer c.Close()
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		if tc.Handshake() != nil {
			return
		}
		_, _ = io.Copy(tc, tc)
	}
}

// len returns how many sources the table holds.
func (t *rateTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.of)
}

// counts returns the connections held, and how many sources hold them.
func (g *tcpGate) counts() (conns, sources int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.n, len(g.src)
}

func (l *limiter) counts() counts {
	l.mu.Lock()
	defer l.mu.Unlock()
	return counts{
		total: l.total, browsers: l.browsers, sources: len(l.source), portals: len(l.portal),
		names: len(l.name), nameSources: len(l.nameSource), challenges: len(l.challenge),
		waiting: l.waiting.len(), waitingSources: len(l.waiting.source),
		handshakes: l.handshakes.len(), handshakeSources: len(l.handshakes.source),
	}
}
