package blue

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

const (
	testTunnel = "tunnel.example.test"
	testZone   = "example.test"
	within     = 10 * time.Second
)

var browserAddr = netip.MustParseAddrPort("192.0.2.7:50123")

func mustName(t testing.TB, s string) names.Name {
	t.Helper()
	n, err := names.Parse(s)
	if err != nil {
		t.Fatalf("name %q: %v", s, err)
	}
	return n
}

func newState(t testing.TB) *state.Dir {
	t.Helper()
	d, err := state.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func newAdmin(t testing.TB) signed.Signer {
	t.Helper()
	pemBytes, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.ECDSASignerFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newRedID(t testing.TB) *tunnel.Identity {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := tunnel.NewIdentity(key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func statementEnv(t testing.TB, admin signed.Signer, tunnelName string, key signed.PublicKey) []byte {
	t.Helper()
	return statementWith(t, admin, tunnelName, key, nil)
}

// lifetime is how long the helpers' grants and statements are valid for.
const lifetime = 30 * 24 * 3600

// statementWith builds a statement signed now (by the machine's clock, which
// a fixture's test clock starts from) and lets edit change it before it is
// signed.
func statementWith(t testing.TB, admin signed.Signer, tunnelName string, key signed.PublicKey, edit func(*grant.Statement)) []byte {
	t.Helper()
	now := time.Now().Unix()
	st := grant.Statement{Format: 1, Tunnel: tunnelName, TunnelKey: key.String(), Serial: 1, Signed: now, Expires: now + lifetime}
	if edit != nil {
		edit(&st)
	}
	payload, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	env, err := signed.Seal(signed.Statement, payload, admin)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func static(name string, mode grant.Mode, port int) grant.Entry {
	e := grant.Entry{Kind: grant.KindStatic, Name: name, Mode: mode, Port: port}
	if mode == grant.ModeLink {
		e.Generation = 1
	}
	return e
}

func fixedEntry(name string, port int) grant.Entry {
	return grant.Entry{Kind: grant.KindFixed, Name: name, Mode: grant.ModeOpen, Port: port}
}

// grantFor builds a grant for portal with entries (in any order), signed now
// (by the machine's clock, which a fixture's test clock starts from) and
// valid for 30 days, and lets edit change it before it is signed.
func grantFor(t testing.TB, admin signed.Signer, portal signed.PublicKey, serial int64, entries []grant.Entry, edit func(*grant.Grant)) []byte {
	t.Helper()
	es := append([]grant.Entry{}, entries...)
	// Static and fixed entries come first in order of name, the random one last.
	slices.SortStableFunc(es, func(a, b grant.Entry) int {
		ar, br := a.Kind == grant.KindRandom, b.Kind == grant.KindRandom
		switch {
		case ar && !br:
			return 1
		case br && !ar:
			return -1
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		}
		return 0
	})
	now := time.Now().Unix()
	g := grant.Grant{
		Format: 1, OldestFormat: 1, Portal: "blue1", PortalKey: portal.String(),
		Tunnel: testTunnel, Serial: serial, Signed: now, Expires: now + lifetime, Entries: es,
	}
	for _, e := range es {
		if e.Kind != grant.KindStatic {
			g.Wildcard = "hive"
		}
	}
	if edit != nil {
		edit(&g)
	}
	payload, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	env, err := signed.Seal(signed.Grant, payload, admin)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// recorder is a slog handler that keeps the messages logged, and each record
// whole as a line of text.
type recorder struct {
	mu    sync.Mutex
	msgs  []string
	lines []string
}

func (r *recorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *recorder) WithAttrs([]slog.Attr) slog.Handler       { return r }
func (r *recorder) WithGroup(string) slog.Handler            { return r }
func (r *recorder) Handle(_ context.Context, rec slog.Record) error {
	var b strings.Builder
	b.WriteString(rec.Level.String() + " " + rec.Message)
	rec.Attrs(func(a slog.Attr) bool {
		b.WriteString(" " + a.Key + "=" + a.Value.String())
		return true
	})
	r.mu.Lock()
	r.msgs = append(r.msgs, rec.Message)
	r.lines = append(r.lines, b.String())
	r.mu.Unlock()
	return nil
}

// all returns every record logged so far, as lines of text.
func (r *recorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.lines...)
}

func (r *recorder) count(msg string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, m := range r.msgs {
		if m == msg {
			n++
		}
	}
	return n
}

// testCA issues certificates for blue's certificate key, standing in for
// the authority.
type testCA struct {
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	roots *x509.CertPool
}

func newTestCA(t testing.TB) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "blue test root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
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
	return &testCA{cert: cert, key: key, roots: pool}
}

func (ca *testCA) issue(name string, key *ecdsa.PrivateKey) (*tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{name},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// fakeCerts is a certificate source without an authority: it issues from a
// testCA at once for every name it is asked to keep. Tests install it with
// portal.newCerts.
type fakeCerts struct {
	ca  *testCA
	key *ecdsa.PrivateKey

	mu    sync.Mutex
	certs map[names.Name]*tls.Certificate
}

func (f *fakeCerts) certificate(hello *tls.ClientHelloInfo, n names.Name) (*tls.Certificate, error) {
	if isChallengeHello(hello) {
		return nil, errNotChallenge
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.certs[n]
	if !ok {
		return nil, errNoCertificate
	}
	return c, nil
}

func (f *fakeCerts) set(want []names.Name) {
	f.mu.Lock()
	defer f.mu.Unlock()
	next := map[names.Name]*tls.Certificate{}
	for _, n := range want {
		if c, ok := f.certs[n]; ok {
			next[n] = c
			continue
		}
		c, err := f.ca.issue(n.String(), f.key)
		if err != nil {
			continue
		}
		next[n] = c
	}
	f.certs = next
}

func (f *fakeCerts) has(n names.Name) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.certs[n]
	return ok
}

func (f *fakeCerts) expiry(n names.Name) (time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.certs[n]
	if !ok || c.Leaf == nil {
		return time.Time{}, false
	}
	return c.Leaf.NotAfter, true
}

func (f *fakeCerts) stop() {}

// fixture is a blue portal running against a test red built on
// tunnel.Accept, with certificates from a testCA.
type fixture struct {
	t      testing.TB
	admin  signed.Signer
	redID  *tunnel.Identity
	keys   Keys
	blue   *Blue
	red    *tunnel.Red
	ca     *testCA
	roots  *x509.CertPool // what the test browser trusts
	log    *recorder
	clock  *testutil.Clock // blue's clock, starting at the machine's time; nil with a real authority
	cancel context.CancelFunc
	done   chan error
	serial int64
}

type fixtureOpts struct {
	// statement replaces the statement red presents.
	statement func(f *fixture) []byte
	// expectDialFail: the tunnel is not expected to come up; the test reads
	// Run's error from fixture.done itself.
	expectDialFail bool
	// authority, if set, is used with blue's own certificate source in place
	// of the testCA.
	authority *Authority
	// state, if set, is the state directory blue runs with, in place of a
	// new one that only Init has made.
	state *state.Dir
}

func tunnelCfg() tunnel.Config {
	return tunnel.Config{HandshakeTimeout: 5 * time.Second}
}

// startFixture starts blue and the test red, and waits until red has the
// tunnel. It does not send a grant.
func startFixture(t testing.TB, o fixtureOpts) *fixture {
	t.Helper()
	dir := o.state
	if dir == nil {
		dir = newState(t)
	}
	keys, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, admin: newAdmin(t), redID: newRedID(t), keys: keys, ca: newTestCA(t), log: &recorder{}, clock: testutil.NewClock(time.Now()), done: make(chan error, 1)}
	f.roots = f.ca.roots
	authority := Authority{DirectoryURL: "https://127.0.0.1:1/dir", Profile: "shortlived"}
	if o.authority != nil {
		authority = *o.authority
	}
	stmt := statementEnv(t, f.admin, testTunnel, f.redID.Public())
	if o.statement != nil {
		stmt = o.statement(f)
	}

	redCh := make(chan *tunnel.Red, 1)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, s, err := tcpPair()
		if err != nil {
			close(redCh)
			return nil, err
		}
		go func() {
			r, err := tunnel.Accept(context.Background(), s, f.redID, stmt, func(k signed.PublicKey) bool { return k == keys.Portal }, tunnelCfg())
			if err != nil {
				close(redCh)
				return
			}
			redCh <- r
		}()
		return c, nil
	}
	cfg := Config{
		State:       dir,
		TunnelAddr:  testTunnel + ":443",
		TunnelName:  mustName(t, testTunnel),
		AdminKey:    f.admin.Public(),
		Authority:   authority,
		Tunnel:      tunnelCfg(),
		Clock:       f.clock,
		DialContext: dial,
		Log:         slog.New(f.log),
	}
	if o.authority != nil {
		// A real authority issues certificates by the machine's clock, and
		// blue judges them by its own: a test clock that stands still would
		// find a certificate issued after it not yet valid.
		cfg.Clock, f.clock = nil, nil
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if o.authority == nil {
		b.impl.newCerts = func(p *portal) (certSource, error) {
			return &fakeCerts{ca: f.ca, key: p.keys.cert}, nil
		}
	}
	f.blue = b
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	go func() { f.done <- b.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if o.expectDialFail {
			return
		}
		select {
		case err := <-f.done:
			if err != nil {
				t.Errorf("Run returned %v after its context ended; want nil", err)
			}
		case <-time.After(within):
			t.Errorf("Run did not return after its context ended")
		}
		if f.red != nil {
			f.red.Close()
		}
	})
	if o.expectDialFail {
		return f
	}
	select {
	case r, ok := <-redCh:
		if !ok {
			t.Fatal("red: tunnel not accepted")
		}
		f.red = r
	case <-time.After(within):
		t.Fatal("red: no tunnel")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), within)
	defer cancel2()
	if m, err := f.red.Receive(ctx2); err != nil || m.Type != tunnel.TypeHello {
		t.Fatalf("red: no hello: %v", err)
	}
	return f
}

// tcpPair returns the two ends of a loopback TCP connection. Blue's Run
// closes the client end; red, or a failed tunnel.Accept, the server end.
func tcpPair() (client, server net.Conn, err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(ch)
			return
		}
		ch <- c
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return nil, nil, err
	}
	server, ok := <-ch
	if !ok {
		client.Close()
		return nil, nil, net.ErrClosed
	}
	return client, server, nil
}

// sendGrant signs a grant with entries and sends it down the tunnel.
func (f *fixture) sendGrant(entries ...grant.Entry) {
	f.t.Helper()
	f.serial++
	f.sendEnvelope(grantFor(f.t, f.admin, f.keys.Portal, f.serial, entries, nil))
}

func (f *fixture) sendEnvelope(env []byte) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := f.red.Send(ctx, tunnel.Message{Type: tunnel.TypeGrant, Envelope: env}); err != nil {
		f.t.Fatalf("send grant: %v", err)
	}
}

func (f *fixture) servingIs(want ...string) bool {
	got := f.blue.Serving()
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i].String() != want[i] {
			return false
		}
	}
	return true
}

func (f *fixture) waitServing(want ...string) {
	f.t.Helper()
	testutil.Eventually(f.t, within, "Serving lists "+strings.Join(want, ","), func() bool { return f.servingIs(want...) })
}

// dialTLS opens a browser stream through red and completes TLS as a browser
// asking for serverName.
func (f *fixture) dialTLS(ctx context.Context, serverName string, protos ...string) (*tls.Conn, error) {
	c, err := f.red.Open(ctx, browserAddr)
	if err != nil {
		return nil, err
	}
	if len(protos) == 0 {
		protos = []string{"http/1.1"}
	}
	tc := tls.Client(c, &tls.Config{ServerName: serverName, RootCAs: f.roots, NextProtos: protos, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

// client is an HTTP client whose every connection is a browser stream
// through red to serverName.
func (f *fixture) client(serverName string, h2 bool) *http.Client {
	protos := []string{"http/1.1"}
	if h2 {
		protos = []string{"h2", "http/1.1"}
	}
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return f.dialTLS(ctx, serverName, protos...)
		},
		ForceAttemptHTTP2: h2,
	}
	f.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: within}
}

func servicePort(t testing.TB, s *httptest.Server) int {
	t.Helper()
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// deadPort returns a loopback port with nothing listening on it.
func deadPort(t testing.TB) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// isRemoteRefusal reports whether a handshake error came from the server
// (an alert it sent) rather than from the client.
func isRemoteRefusal(err error) bool {
	return err != nil && strings.Contains(err.Error(), "remote error")
}
