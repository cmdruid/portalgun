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
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/pairing"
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

// nameSub is the subject of the static name s's own certificate.
func nameSub(t testing.TB, s string) certSubject {
	t.Helper()
	return nameSubject(mustName(t, s))
}

// wildSub is the subject of the wildcard certificate under base,
// "*.<base>".
func wildSub(t testing.TB, base string) certSubject {
	t.Helper()
	return wildcardSubject(mustName(t, base))
}

// readMemory is loadMemory for a test that reads what blue wrote.
func readMemory(dir *state.Dir) (memory, error) {
	m, _, err := loadMemory(dir)
	return m, err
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
	st := grant.Statement{Format: grant.Format, Tunnel: tunnelName, TunnelKey: key.String(), Serial: 1, Signed: now, Expires: now + lifetime}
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

func static(name string, mode grant.Access, port int) grant.Entry {
	return grant.Entry{Kind: grant.KindStatic, Name: name, Access: mode, Port: port}
}

func fixedEntry(name string, port int) grant.Entry {
	return grant.Entry{Kind: grant.KindFixed, Name: name, Access: grant.AccessOpen, Port: port}
}

// grantFor builds a grant for machine with entries (in any order), signed now
// (by the machine's clock, which a fixture's test clock starts from) and
// valid for 30 days, and lets edit change it before it is signed.
func grantFor(t testing.TB, admin signed.Signer, portal signed.PublicKey, serial int64, entries []grant.Entry, edit func(*grant.Grant)) []byte {
	t.Helper()
	es := append([]grant.Entry{}, entries...)
	// Entries come in order of name.
	slices.SortStableFunc(es, func(a, b grant.Entry) int {
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		}
		return 0
	})
	now := time.Now().Unix()
	g := grant.Grant{
		Format: grant.Format, Portal: "blue1", PortalKey: portal.String(),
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
	// Every grant has credentials_until (SPEC §6, "Proposed for phase N",
	// N-3): as the admin writes it for the grant's times, unless edit set
	// its own.
	if g.CredentialsUntil == 0 {
		g.CredentialsUntil = grant.CredentialsUntil(g.Signed, g.Expires)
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
	times []time.Time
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
	r.times = append(r.times, rec.Time)
	r.mu.Unlock()
	return nil
}

// when returns the times at which msg was logged, in order.
func (r *recorder) when(msg string) []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []time.Time
	for i, m := range r.msgs {
		if m == msg {
			out = append(out, r.times[i])
		}
	}
	return out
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

// issueFor issues a certificate valid from a minute ago for life.
func (ca *testCA) issueFor(name string, key *ecdsa.PrivateKey, life time.Duration) (*tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(life),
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
// machine.newCerts.
//
// A failing fake obtains nothing: each name it is asked to keep counts one
// failed attempt, and failAgain counts another for every name it keeps.
type fakeCerts struct {
	ca  *testCA
	key *ecdsa.PrivateKey
	// life is how long its certificates are valid; zero means 30 days,
	// enough that no certificate alarm is raised.
	life time.Duration
	// failing makes every attempt fail, as an authority that cannot be
	// reached would.
	failing bool
	// challengeCert, if set, is the certificate a challenge hello gets, as
	// while the authority validates a name. Guarded by mu.
	challengeCert *tls.Certificate
	// now is blue's time, for the attempts; changed is told of each.
	now     func() time.Time
	changed func()

	mu    sync.Mutex
	certs map[certSubject]*tls.Certificate
	kept  map[certSubject]bool
	tried map[certSubject]certAttempts
	// issued counts the certificates issued; ups the calls of tunnelUp.
	issued int
	ups    int
}

// attempt records one attempt for n; the caller holds f.mu.
func (f *fakeCerts) attempt(n certSubject, ok bool) {
	if f.tried == nil {
		f.tried = map[certSubject]certAttempts{}
	}
	a := f.tried[n]
	if f.now != nil {
		a.last = f.now()
	}
	if ok {
		a.failures, a.lastError = 0, ""
	} else {
		a.failures++
		a.lastError = certErrUnreachable
	}
	f.tried[n] = a
}

func (f *fakeCerts) attempts(n certSubject) certAttempts {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tried[n]
}

// failAgain counts one more failed attempt for every name kept.
func (f *fakeCerts) failAgain() {
	f.mu.Lock()
	for n := range f.kept {
		f.attempt(n, false)
	}
	f.mu.Unlock()
	if f.changed != nil {
		f.changed()
	}
}

func (f *fakeCerts) certificate(hello *tls.ClientHelloInfo, _ names.Name, n certSubject) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if isChallengeHello(hello) {
		if f.challengeCert != nil {
			return f.challengeCert, nil
		}
		return nil, errNotChallenge
	}
	c, ok := f.certs[n]
	if !ok {
		return nil, errNoCertificate
	}
	return c, nil
}

func (f *fakeCerts) set(want []certSubject) {
	f.mu.Lock()
	next := map[certSubject]*tls.Certificate{}
	kept := map[certSubject]bool{}
	changed := false
	for _, n := range want {
		kept[n] = true
		if c, ok := f.certs[n]; ok {
			next[n] = c
			continue
		}
		if f.kept[n] {
			continue
		}
		changed = true
		if f.failing {
			f.attempt(n, false)
			continue
		}
		life := f.life
		if life == 0 {
			life = 30 * 24 * time.Hour
		}
		c, err := f.ca.issueFor(n.identifier(), f.key, life)
		if err != nil {
			continue
		}
		f.attempt(n, true)
		f.issued++
		next[n] = c
	}
	f.certs, f.kept = next, kept
	f.mu.Unlock()
	if changed && f.changed != nil {
		f.changed()
	}
}

func (f *fakeCerts) has(n certSubject) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.certs[n]
	return ok
}

func (f *fakeCerts) expiry(n certSubject) (time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.certs[n]
	if !ok || c.Leaf == nil {
		return time.Time{}, false
	}
	return c.Leaf.NotAfter, true
}

func (f *fakeCerts) stop() {}

func (f *fakeCerts) tick() {}

func (f *fakeCerts) tunnelUp() {
	f.mu.Lock()
	f.ups++
	f.mu.Unlock()
}

// counts returns how many certificates the fake has issued and how many
// times it was told a tunnel came up.
func (f *fakeCerts) counts() (issued, ups int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.issued, f.ups
}

// fixture is a blue running against a test red built on
// tunnel.Accept, with certificates from a testCA. Each time blue dials, the
// test red accepts a new tunnel; the test takes them one by one
// (nextTunnel), and f.red is the one taken last.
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
	fake   *fakeCerts // blue's certificate source; nil with a real authority
	// creds are the keys and links the test made, listed in every grant
	// sendGrant sends.
	creds fixtureCreds
	// authorities are the authorities every grant sendGrant sends lists.
	authorities []string
	// relay is the gateway's relay blue reaches the authority through, if
	// the test gave one.
	relay *testRelay

	// stmt is the statement red presents on the next tunnel.
	stmt atomic.Pointer[[]byte]
	// failDials is how many of blue's first dials fail, as if nothing
	// listened.
	failDials atomic.Int64
	// dials counts blue's dials; tunnels gets each tunnel red accepts.
	dials   atomic.Int64
	tunnels chan *tunnel.Red
	// waits gets each wait blue chose before connecting again.
	waits chan time.Duration
	// ends counts the attempts blue has ended: one more each time it
	// chooses a wait. A tunnel that is down may be up again a moment later,
	// so a test waits for this count to rise, never for "down".
	ends atomic.Int64

	// What blue sent red after its hello, on every tunnel, and every tunnel
	// red accepted.
	rmu      sync.Mutex
	messages []tunnel.Message
	reds     []*tunnel.Red
	// otherDials are the addresses blue asked its dialer for besides
	// TunnelAddr; the dialer refuses each.
	otherDials []string
}

// dialledOther returns the addresses blue asked its dialer for besides
// the gateway's.
func (f *fixture) dialledOther() []string {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	return append([]string{}, f.otherDials...)
}

type fixtureOpts struct {
	// statement replaces the statement red presents.
	statement func(f *fixture) []byte
	// statementFor, if set, gives the statement red presents on blue's
	// dial number n (from 1), in place of statement.
	statementFor func(f *fixture, n int64) []byte
	// failDials is how many of blue's first dials fail.
	failDials int64
	// noTunnel: the tunnel is not expected to come up at the start; the
	// test takes it itself, if at all.
	noTunnel bool
	// authority, if set, is used with blue's own certificate source in place
	// of the testCA.
	authority *Authority
	// setupAuthority, if set, is the authority as setup reaches it (opened),
	// when run reaches it otherwise: through relay.
	setupAuthority *Authority
	// relay, if set, is the gateway's relay blue reaches the authority
	// through: it is told blue's machine key, and every grant sent lists
	// pebbleHost as its authority.
	relay *testRelay
	// probe, if set, is blue's self-test send in place of one of a unit that
	// confines the network.
	probe func(netip.AddrPort) error
	// opened, with authority, has the state's certificate account opened at
	// that authority, as Setup does: the library only looks an account up.
	opened bool
	// state, if set, is the state directory blue runs with, in place of a
	// new one that only Init has made.
	state *state.Dir
	// config, if set, changes blue's configuration before New.
	config func(*Config)
	// fake, if set, changes the fake certificate source before Run.
	fake func(*fakeCerts)
	// admin, redID and clock, if set, are used in place of new ones, so
	// that a test can start blue again on the same state as the same admin
	// and red would.
	admin signed.Signer
	redID *tunnel.Identity
	clock *testutil.Clock
	// write, if set, is given blue's write to its state directory and
	// returns the one blue uses from Run on.
	write func(orig func(string, []byte) error) func(string, []byte) error
}

// stop ends Run and waits for it to return, as a clean stop of the program
// does. The fixture's cleanup still works after it.
func (f *fixture) stop() {
	f.t.Helper()
	f.cancel()
	select {
	case err := <-f.done:
		if err != nil {
			f.t.Fatalf("Run returned %v", err)
		}
	case <-time.After(within):
		f.t.Fatal("Run did not return after its context ended")
	}
	f.done <- nil
}

func tunnelCfg() tunnel.Config {
	return tunnel.Config{HandshakeTimeout: 5 * time.Second}
}

// errTestUnreachable is what the test red's dial returns while it is
// unreachable.
var errTestUnreachable = &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}

// startFixture starts blue and the test red, and waits until red has the
// tunnel. It does not send a grant.
func startFixture(t testing.TB, o fixtureOpts) *fixture {
	t.Helper()
	dir := o.state
	if dir == nil {
		// A new state directory, as setup leaves it: an empty links file,
		// and the keys below.
		dir = newState(t)
		if err := initLinks(dir); err != nil {
			t.Fatal(err)
		}
	}
	keys, err := initWithAccount(dir)
	if err != nil {
		t.Fatal(err)
	}
	if o.opened {
		inv := &pairing.Invite{Format: pairing.Format, Tunnel: testTunnel, AdminKey: newAdmin(t).Public().String()}
		opts := SetupOptions{Authority: *o.authority, AgreeTOS: true, CAAIdentity: testCAA}
		if o.setupAuthority != nil {
			opts.Authority = *o.setupAuthority
		}
		if _, err := Setup(context.Background(), dir, inv, opts); err != nil {
			t.Fatal(err)
		}
	}
	f := &fixture{
		t: t, admin: newAdmin(t), redID: newRedID(t), keys: keys, ca: newTestCA(t), log: &recorder{},
		clock: testutil.NewClock(time.Now()), done: make(chan error, 1),
		tunnels: make(chan *tunnel.Red, 1000), waits: make(chan time.Duration, 1000),
	}
	f.roots = f.ca.roots
	if o.admin != nil {
		f.admin = o.admin
	}
	if o.redID != nil {
		f.redID = o.redID
	}
	if o.clock != nil {
		f.clock = o.clock
	}
	authority := Authority{DirectoryURL: "https://127.0.0.1:1/dir", Profile: "shortlived"}
	if o.authority != nil {
		authority = *o.authority
	}
	stmt := statementEnv(t, f.admin, testTunnel, f.redID.Public())
	if o.statement != nil {
		stmt = o.statement(f)
	}
	f.stmt.Store(&stmt)
	f.failDials.Store(o.failDials)

	var accepts sync.WaitGroup
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if b := f.blue; b != nil && addr != b.impl.cfg.TunnelAddr {
			// Blue dials the gateway's address alone (D-11).
			f.rmu.Lock()
			f.otherDials = append(f.otherDials, addr)
			f.rmu.Unlock()
			return nil, errTestUnreachable
		}
		n := f.dials.Add(1)
		if n <= f.failDials.Load() {
			return nil, errTestUnreachable
		}
		c, s, err := tcpPair()
		if err != nil {
			return nil, err
		}
		st := *f.stmt.Load()
		if o.statementFor != nil {
			st = o.statementFor(f, n)
		}
		accepts.Go(func() {
			r, err := tunnel.Accept(context.Background(), s, f.redID, st, func(k signed.PublicKey) bool { return k == keys.Portal }, tunnelCfg())
			if err != nil {
				return
			}
			f.rmu.Lock()
			f.reds = append(f.reds, r)
			f.rmu.Unlock()
			select {
			case f.tunnels <- r:
			default:
				r.Close()
			}
		})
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
		// A confirmation counts once its page has been served for this
		// long; the tests' own pages are read at once. The rule itself is
		// tested by a handler on a clock of the test's (doubleclick_test).
		ConfirmAfter: time.Nanosecond,
		// Most tests' services are on ports: their machine is set up with
		// --allow-ports. A test of a machine that takes sockets only says so
		// (config).
		AllowPorts: true,
		// A unit that confines the network: no test sends a datagram.
		SendProbe: confinedProbe,
	}
	if o.probe != nil {
		cfg.SendProbe = o.probe
	}
	if o.relay != nil {
		o.relay.setKey(keys.Portal)
		cfg.Relay = o.relay.addr()
		f.authorities = []string{pebbleHost}
		f.relay = o.relay
	}
	if o.authority != nil {
		// A real authority issues certificates by the machine's clock, and
		// blue judges them by its own: a test clock that stands still would
		// find a certificate issued after it not yet valid.
		cfg.Clock, f.clock = nil, nil
	}
	if o.config != nil {
		o.config(&cfg)
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := b.impl
	if o.write != nil {
		p.write = o.write(p.write)
	}
	p.waited = func(d time.Duration) {
		f.ends.Add(1)
		select {
		case f.waits <- d:
		default:
		}
	}
	if o.authority == nil {
		f.fake = &fakeCerts{ca: f.ca, key: p.keys.cert, now: p.timeNow, changed: p.certChanged}
		if o.fake != nil {
			o.fake(f.fake)
		}
		p.newCerts = func(*portal) (certSource, error) { return f.fake, nil }
	}
	f.blue = b
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	go func() { f.done <- b.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-f.done:
			if err != nil {
				t.Errorf("Run returned %v after its context ended; want nil", err)
			}
		case <-time.After(within):
			t.Errorf("Run did not return after its context ended")
		}
		accepts.Wait()
		f.rmu.Lock()
		reds := f.reds
		f.rmu.Unlock()
		for _, r := range reds {
			r.Close()
		}
	})
	if o.noTunnel {
		return f
	}
	f.nextTunnel()
	return f
}

// nextTunnel waits for the next tunnel red accepts on which blue sends its
// hello, makes it f.red, and from then on collects everything blue sends on
// it. A tunnel that blue closed without a hello (its statement refused) is
// passed over.
func (f *fixture) nextTunnel() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	for {
		select {
		case r := <-f.tunnels:
			f.red = r
		case <-ctx.Done():
			f.t.Fatal("red: no tunnel")
		}
		m, err := f.red.Receive(ctx)
		if err == nil && m.Type == tunnel.TypeHello {
			break
		}
		if ctx.Err() != nil {
			f.t.Fatalf("red: no hello: %v", err)
		}
	}
	// Blue notes when a tunnel came up only after its handshake, a moment
	// after red has the hello. A test that moves the clock next must not get
	// ahead of that, or the tunnel would seem to have lasted no time at all.
	testutil.Eventually(f.t, within, "blue has the tunnel up", func() bool { return f.blue.Overview().TunnelUp })
	// Red keeps reading, as it must: everything blue sends from now on is
	// collected.
	r := f.red
	go func() {
		for {
			m, err := r.Receive(context.Background())
			if err != nil {
				return
			}
			f.rmu.Lock()
			f.messages = append(f.messages, m)
			f.rmu.Unlock()
		}
	}()
}

// endTunnel closes the current tunnel from red's side and waits until blue
// has ended its attempt.
func (f *fixture) endTunnel() {
	f.t.Helper()
	before := f.ends.Load()
	f.red.Close()
	testutil.Eventually(f.t, within, "blue sees the tunnel ended", func() bool { return f.ends.Load() > before })
}

// displace sends displaced on the current tunnel, as red does when another
// tunnel from blue's key arrives, and waits until blue has closed it.
func (f *fixture) displace() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := f.red.Send(ctx, tunnel.Message{Type: tunnel.TypeDisplaced}); err != nil {
		f.t.Fatalf("send displaced: %v", err)
	}
	select {
	case <-f.red.Done():
	case <-time.After(within):
		f.t.Fatal("blue did not close a displaced tunnel")
	}
}

// nextWait returns the next wait blue chose before connecting again.
func (f *fixture) nextWait() time.Duration {
	f.t.Helper()
	select {
	case d := <-f.waits:
		return d
	case <-time.After(within):
		f.t.Fatal("blue chose no wait")
		return 0
	}
}

// reportCount returns how many reports red has received so far.
func (f *fixture) reportCount() int {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	n := 0
	for _, m := range f.messages {
		if m.Type == tunnel.TypeReport {
			n++
		}
	}
	return n
}

// reports returns the reports red has received so far, each opened under
// blue's machine key and parsed as the admin would.
func (f *fixture) reports() []*grant.Report {
	f.t.Helper()
	f.rmu.Lock()
	msgs := append([]tunnel.Message{}, f.messages...)
	f.rmu.Unlock()
	var out []*grant.Report
	for _, m := range msgs {
		if m.Type == tunnel.TypeChallenge || m.Type == tunnel.TypeChallengeWithdraw {
			// A wildcard's challenge (challengeMessages).
			continue
		}
		if m.Type != tunnel.TypeReport {
			f.t.Fatalf("blue sent a %q message after its hello", m.Type)
		}
		payload, err := signed.Open(signed.Report, m.Envelope, f.keys.Portal, grant.MaxReport)
		if err != nil {
			f.t.Fatalf("a report does not open under blue's machine key: %v", err)
		}
		r, err := grant.ParseReport(payload)
		if err != nil {
			f.t.Fatalf("a report does not parse: %v", err)
		}
		out = append(out, r)
	}
	return out
}

// waitReport waits for a report that satisfies cond and returns the first.
func (f *fixture) waitReport(what string, cond func(*grant.Report) bool) *grant.Report {
	f.t.Helper()
	var found *grant.Report
	testutil.Eventually(f.t, within, what, func() bool {
		for _, r := range f.reports() {
			if cond(r) {
				found = r
				return true
			}
		}
		return false
	})
	return found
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

// sendGrant signs a grant with entries, and the credentials the fixture
// lists for them (makeLink, makeKey), and sends it down the tunnel. A grant
// that lists credentials is signed at blue's time, so that what a test made
// by blue's time lies within its window.
func (f *fixture) sendGrant(entries ...grant.Entry) {
	f.t.Helper()
	f.sendGrantWith(entries, nil)
}

// sendGrantWith is sendGrant with edit applied to the grant before it is
// signed.
func (f *fixture) sendGrantWith(entries []grant.Entry, edit func(*grant.Grant)) {
	f.t.Helper()
	f.serial++
	if f.authorities != nil {
		more := edit
		edit = func(g *grant.Grant) {
			g.Authorities = f.authorities
			if more != nil {
				more(g)
			}
		}
	}
	es := f.creds.withCreds(entries)
	if listsCreds(es) {
		now, more := f.blueTime().Unix(), edit
		edit = func(g *grant.Grant) {
			g.Signed, g.Expires = now, now+lifetime
			if more != nil {
				more(g)
			}
		}
	}
	f.sendEnvelope(grantFor(f.t, f.admin, f.keys.Portal, f.serial, es, edit))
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

// deadPort returns a loopback port with nothing listening on it, for as
// long as the test runs: the port is held by a socket bound to it that never
// listens, so every connection to it is refused. A port merely closed again
// after the system chose it may be taken by another test's listener at any
// moment.
func deadPort(t testing.TB) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	return sa.(*syscall.SockaddrInet4).Port
}

// isRemoteRefusal reports whether a handshake error came from the server
// (an alert it sent) rather than from the client.
func isRemoteRefusal(err error) bool {
	return err != nil && strings.Contains(err.Error(), "remote error")
}

// inFlight is how many requests by key for name are in flight.
func (a *keyAdmission) inFlight(name names.Name) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s := a.names[name]; s != nil {
		return s.inflight
	}
	return 0
}

// size is how many connections are recorded.
func (b *browserConns) size() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.conns)
}

// grantView is a view of g.
func grantView(g *grant.Grant) view { return view{g: g, idx: indexOf(g)} }

// LoadKeys returns the public halves of the keys in dir, or ErrNoKeys.
func LoadKeys(dir *state.Dir) (Keys, error) {
	return loadKeys(dir)
}

func loadKeys(dir *state.Dir) (Keys, error) {
	priv, err := loadPrivate(dir)
	if err != nil {
		return Keys{}, err
	}
	return priv.public()
}

// initWithAccount is Init and then the certificate account key, as Setup
// leaves a state directory: a machine's certificate source is not built
// without the key. The account itself is never opened at an authority; with
// a key, the library only looks one up.
func initWithAccount(dir *state.Dir) (Keys, error) {
	keys, err := Init(dir)
	if err != nil {
		return Keys{}, err
	}
	if _, err := initAccountKey(dir); err != nil {
		return Keys{}, err
	}
	return keys, nil
}
