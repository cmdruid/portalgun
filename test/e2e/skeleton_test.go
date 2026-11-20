package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const (
	tunnelName = "tunnel.example.test"
	appName    = "app.example.test"
)

// world is one admin key, one red portal and one blue portal on loopback,
// with a service behind blue and the shared test authority in front.
type world struct {
	t         *testing.T
	name      string // the one static name
	admin     signed.Signer
	red       *red.Red
	blue      *blue.Blue
	keys      blue.Keys
	clock     *testutil.RunningClock // blue's clock
	skipped   time.Duration          // time the test has let pass at once
	statement []byte                 // the statement's envelope
	service   *httptest.Server
	seen      chan *http.Request // what the service received
	stop      func()

	redCfg    red.Config // what red is made from, kept to start it again
	pushed    []byte     // the file last pushed, loaded into every red
	blueDir   *state.Dir
	blueCfg   func(*blue.Config)
	ctx       context.Context // ends when the world stops
	redStop   context.CancelFunc
	redDone   chan error    // Serve's result; nil while red is stopped
	extraStop []func()      // what to stop besides red and blue
	blueEnded chan struct{} // closed when blue's Run has returned
	hooks     *relayHooks   // the relay's test hooks and their checks
}

// adminNow is the admin's time: true time plus whatever the test has let
// pass. Blue's clock tells the same until a test sets its wall clock wrong.
func (w *world) adminNow() int64 { return time.Now().Add(w.skipped).Unix() }

// skip lets d pass at once, for the admin and for blue alike.
func (w *world) skip(d time.Duration) {
	w.skipped += d
	w.clock.Skip(d)
}

// grantWith returns the envelope of a grant for the world's name, with the
// given serial number and times.
func (w *world) grantWith(serial, signedAt, expires int64) []byte {
	w.t.Helper()
	g := &grant.Grant{Format: grant.Format, Portal: "private",
		PortalKey: w.keys.Portal.String(), Tunnel: tunnelName, Serial: serial, Signed: signedAt, Expires: expires,
		CredentialsUntil: grant.CredentialsUntil(signedAt, expires), Authorities: testAuthorities(),
		Entries: []grant.Entry{{Kind: grant.KindStatic, Name: w.name, Access: grant.AccessOpen,
			Port: w.service.Listener.Addr().(*net.TCPAddr).Port}}}
	payload, err := g.Marshal()
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := signed.Seal(signed.Grant, payload, w.admin)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

// push gives red a new file with the same statement and this grant.
func (w *world) push(grantEnvelope []byte) {
	w.t.Helper()
	file, err := grant.MarshalPushed(w.statement, [][]byte{grantEnvelope})
	if err != nil {
		w.t.Fatal(err)
	}
	if got, err := w.red.Load(file); err != nil || len(got.Rejected) != 0 {
		w.t.Fatalf("red refused the pushed file: %v %v", err, got)
	}
	w.pushed = file
}

// grantEmpty returns the envelope of a grant that holds no name.
func (w *world) grantEmpty(serial, signedAt, expires int64) []byte {
	w.t.Helper()
	g := &grant.Grant{Format: grant.Format, Portal: "private",
		PortalKey: w.keys.Portal.String(), Tunnel: tunnelName, Serial: serial, Signed: signedAt, Expires: expires,
		CredentialsUntil: grant.CredentialsUntil(signedAt, expires), Authorities: testAuthorities(),
		Entries: []grant.Entry{}}
	payload, err := g.Marshal()
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := signed.Seal(signed.Grant, payload, w.admin)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

// stopRed stops red's Serve, which closes its listener and every tunnel.
func (w *world) stopRed() {
	w.t.Helper()
	w.redStop()
	if err := <-w.redDone; err != nil {
		w.t.Errorf("red ended with an error after being told to stop: %v", err)
	}
	w.redDone = nil
}

// startRed makes a new red from the same configuration, loads the file last
// pushed and serves it on the shared port.
func (w *world) startRed() {
	w.t.Helper()
	r, err := red.New(w.redCfg)
	if err != nil {
		w.t.Fatal(err)
	}
	if got, err := r.Load(w.pushed); err != nil || len(got.Rejected) != 0 {
		w.t.Fatalf("the new red refused the pushed file: %v %v", err, got)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tlsPort))
	if err != nil {
		w.t.Fatal(err)
	}
	w.red = r
	ctx, cancel := context.WithCancel(w.ctx)
	w.redStop = cancel
	w.redDone = w.hooks.serveRed(ctx, r, ln)
}

// blueConfig is the configuration of a blue portal on dir.
func (w *world) blueConfig(dir *state.Dir) blue.Config {
	cfg := blue.Config{
		State:      dir,
		TunnelAddr: redAddr(),
		TunnelName: mustName(w.t, tunnelName),
		AdminKey:   w.admin.Public(),
		Clock:      w.clock,
		Authority:  blue.Authority{DirectoryURL: frontURL(), Roots: authority.APIRoots, Profile: "shortlived"},
		// The world's service listens on a port, so the machine is set up with
		// --allow-ports: a machine takes sockets only by default (phase P, D-1).
		AllowPorts: true,
	}
	w.hooks.blueConfig(&cfg)
	if w.blueCfg != nil {
		w.blueCfg(&cfg)
	}
	return cfg
}

func mustName(t *testing.T, s string) names.Name {
	t.Helper()
	n, err := names.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// worldOptions are what a test may change about a world before it starts.
type worldOptions struct {
	// relayOff starts red with port 80 refusing every relay
	// (relayHooks.refuseRelay).
	relayOff bool
	handler  http.Handler
	red      func(*red.Config)
	blue     func(*blue.Config)
}

type worldOption func(*worldOptions)

// withHandler gives the world's service this handler. The service still
// records each request it receives in w.seen, before the handler runs.
func withHandler(h http.Handler) worldOption { return func(o *worldOptions) { o.handler = h } }

// withRedConfig edits red's configuration before red is made.
func withRedConfig(f func(*red.Config)) worldOption { return func(o *worldOptions) { o.red = f } }

// withBlueConfig edits blue's configuration before blue is made. A second
// blue made from the world gets the same edit.
func withBlueConfig(f func(*blue.Config)) worldOption { return func(o *worldOptions) { o.blue = f } }

// startWorld signs a statement and a grant for one static open name, starts
// red on the port the authority validates against and blue behind it, and
// returns once both are running. It does not wait for the certificate.
func startWorld(t *testing.T, name string, opts ...worldOption) *world {
	t.Helper()
	var o worldOptions
	for _, f := range opts {
		f(&o)
	}
	w := &world{t: t, name: name, blueCfg: o.blue, seen: make(chan *http.Request, 16), clock: testutil.NewRunningClock(), hooks: newRelayHooks(t)}
	w.hooks.off = o.relayOff

	if o.handler != nil {
		// The service records each request before the test's handler answers it.
		w.service = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			w.seen <- r
			o.handler.ServeHTTP(rw, r)
		}))
	} else {
		w.service = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			w.seen <- r
			fmt.Fprintf(rw, "service saw %s %s host=%s body=%s", r.Method, r.URL.RequestURI(), r.Host, body)
		}))
	}

	// The admin's key, in a file as on a machine without a TPM.
	pemKey, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	if w.admin, err = signed.ECDSASignerFromPEM(pemKey); err != nil {
		t.Fatal(err)
	}

	// Red's tunnel key, and blue's keys from init.
	_, redKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	redSigner, err := signed.Ed25519Signer(redKey)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := state.Open(filepath.Join(t.TempDir(), "blue"))
	if err != nil {
		t.Fatal(err)
	}
	w.blueDir = dir
	w.keys = setUpBlue(t, dir, w.admin.Public())
	// As setup leaves it: an empty links file, so that the first grant's
	// links are not refused as lost (SPEC §6, "Proposed for phase N").
	emptyLinks, err := link.NewStore().Encode()
	if err == nil {
		err = dir.Write("links", emptyLinks)
	}
	if err != nil {
		t.Fatal(err)
	}

	// What the admin signs.
	now := time.Now().Unix()
	st := &grant.Statement{Format: grant.Format, Tunnel: tunnelName, TunnelKey: redSigner.Public().String(),
		Serial: now, Signed: now, Expires: now + 30*24*3600}
	stp, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if w.statement, err = signed.Seal(signed.Statement, stp, w.admin); err != nil {
		t.Fatal(err)
	}

	// Red, on the port the authority connects to.
	// Tests shorten blue's ReportSoon below red's one second between
	// reports, so red's is shortened to match.
	redCfg := red.Config{TunnelName: mustName(t, tunnelName), AdminKey: w.admin.Public(), Key: redKey, ReportGap: time.Millisecond,
		RelayTest: w.hooks.relayTest()}
	if o.red != nil {
		o.red(&redCfg)
	}
	w.redCfg = redCfg
	if w.red, err = red.New(redCfg); err != nil {
		t.Fatal(err)
	}
	w.push(w.grantWith(now, now, now+30*24*3600))

	if w.blue, err = blue.New(w.blueConfig(dir)); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	w.ctx = ctx
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tlsPort))
	if err != nil {
		t.Fatal(err)
	}
	rctx, rcancel := context.WithCancel(ctx)
	w.redStop = rcancel
	w.redDone = w.hooks.serveRed(rctx, w.red, ln)
	blueDone := make(chan error, 1)
	w.blueEnded = make(chan struct{})
	go func() {
		err := w.blue.Run(ctx)
		close(w.blueEnded)
		blueDone <- err
	}()
	var once sync.Once
	w.stop = func() {
		once.Do(func() {
			cancel()
			if w.redDone != nil {
				if err := <-w.redDone; err != nil {
					t.Errorf("a portal ended with an error after being told to stop: %v", err)
				}
			}
			if err := <-blueDone; err != nil {
				t.Errorf("a portal ended with an error after being told to stop: %v", err)
			}
			for _, f := range w.extraStop {
				f()
			}
			w.service.Close()
		})
	}
	t.Cleanup(w.stop)
	return w
}

// browser returns a client that resolves every name to red's port and trusts
// only what the test authority issues.
func (w *world) browser() *http.Client {
	w.t.Helper()
	roots, err := authority.IssuerRoots()
	if err != nil {
		w.t.Fatal(err)
	}
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", tlsPort))
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}}
}

// Proves SPEC §15: one static name, end to end. A request to a granted name
// reaches the service through red and blue, on a certificate blue obtained
// through the tunnel.
func TestOneStaticNameEndToEnd(t *testing.T) {
	w := startWorld(t, appName)
	app := mustName(t, appName)
	testutil.Eventually(t, 60*time.Second, "blue to hold a certificate for its name", func() bool {
		return slices.Contains(w.blue.Serving(), app)
	})
	client := w.browser()
	defer client.CloseIdleConnections()

	resp, err := client.Post("https://"+appName+"/path?q=1", "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatalf("request through the portals: %v\nauthority log:\n%s", err, authority.Log())
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	// Proves SPEC §5: a name leads to the service on its port, with the public host unchanged.
	if resp.StatusCode != 200 || string(body) != "service saw POST /path?q=1 host="+appName+" body=hello" {
		t.Errorf("got %d %q", resp.StatusCode, body)
	}
	select {
	case r := <-w.seen:
		if r.Host != appName {
			t.Errorf("the service saw host %q", r.Host)
		}
	default:
		t.Error("the service saw no request")
	}

	// Proves SPEC §4: TLS ends at blue, which holds the certificates.
	// Proves SPEC §5 "Certificates": blue's certificates are short-lived and carry the portal's certificate key.
	// (No section of the specification states that HTTP/2 is what a browser gets; §4 records only that it was seen, "The first end-to-end run".)
	if resp.ProtoMajor != 2 {
		t.Errorf("protocol %s, want HTTP/2", resp.Proto)
	}
	leaf := resp.TLS.PeerCertificates[0]
	if life := leaf.NotAfter.Sub(leaf.NotBefore); life > 8*24*time.Hour {
		t.Errorf("certificate lifetime %v, want the short-lived profile's", life)
	}
	spki, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(spki)
	if got := signed.EncodeText(sum[:]); got != w.keys.CertificateKeyFingerprint {
		t.Errorf("certificate key fingerprint %s, want the portal's %s", got, w.keys.CertificateKeyFingerprint)
	}
	if !slices.Contains(leaf.DNSNames, appName) || len(leaf.DNSNames) != 1 {
		t.Errorf("certificate names %v, want only %s", leaf.DNSNames, appName)
	}

	// Proves SPEC §5: a name that was not provisioned is refused.
	if _, err := client.Get("https://other.example.test/"); err == nil {
		t.Error("a request to a name nobody holds got an answer")
	}

	// Proves SPEC §5: the request's host must equal the handshake's name.
	req, _ := http.NewRequest("GET", "https://"+appName+"/", nil)
	req.Host = "other.example.test"
	if resp, err := client.Do(req); err != nil {
		t.Errorf("request with another host: %v", err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("a request whose host differs from the handshake's name got %d, want 421", resp.StatusCode)
		}
	}

	// Proves SPEC §10: red knows which portal is connected, and stopping leaves nothing running.
	if !w.red.Connected(w.keys.Portal) {
		t.Error("red does not report the portal as connected")
	}
	client.CloseIdleConnections()
	w.stop()
}

// get asks the world's name for a page and returns the status, or 0 if the
// connection was refused.
func (w *world) get(client *http.Client) int {
	client.CloseIdleConnections() // a fresh handshake each time: the gate is at the handshake
	resp, err := client.Get("https://" + w.name + "/")
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Proves SPEC §4: blue accepts a grant only in order and in time, by its own
// time and not its wall clock's, and stops serving when its grant expires.
func TestAcceptanceEndToEnd(t *testing.T) {
	const name = "accept.example.test"
	w := startWorld(t, name)
	testutil.Eventually(t, 60*time.Second, "blue to hold a certificate for its name", func() bool {
		return slices.Contains(w.blue.Serving(), mustName(t, name))
	})
	client := w.browser()
	defer client.CloseIdleConnections()
	if got := w.get(client); got != 200 {
		t.Fatalf("before anything: status %d", got)
	}
	first := w.blue.Status().Grant.Serial
	month := int64(30 * 24 * 3600)
	refusedFor := func(n uint64, why error) {
		t.Helper()
		testutil.Eventually(t, 10*time.Second, "blue to refuse the grant: "+why.Error(), func() bool {
			s := w.blue.Status()
			return s.Refused == n && s.LastRefusal != nil && s.LastRefusal.What == "grant" && s.LastRefusal.Reason == why.Error()
		})
		if got := w.blue.Status().Grant.Serial; got != first {
			t.Fatalf("after a refusal blue holds serial %d, want %d still", got, first)
		}
		if got := w.get(client); got != 200 {
			t.Fatalf("after a refusal the name answers %d, want 200 still", got)
		}
	}

	// Proves SPEC §4: a grant with a serial number lower than the one held is refused.
	now := w.adminNow()
	w.push(w.grantWith(first-1, now, now+month))
	refusedFor(1, grant.ErrSerialLower)

	// Proves SPEC §4: a grant signed more than two minutes in the future is refused.
	w.push(w.grantWith(first+1, now+3600, now+3600+month))
	refusedFor(2, grant.ErrFuture)

	// Proves SPEC §4: blue's clock is not taken on trust. Its wall clock is set
	// back three days, and a grant signed now is still accepted, because blue
	// goes by its time floor.
	w.clock.ShiftWall(-72 * time.Hour)
	now = w.adminNow()
	w.push(w.grantWith(first+2, now, now+90))
	testutil.Eventually(t, 10*time.Second, "blue to accept a grant signed now although its wall clock is three days behind", func() bool {
		return w.blue.Status().Grant.Serial == first+2
	})
	if s := w.blue.Status(); s.Refused != 2 {
		t.Fatalf("refusals: %d, want 2: %+v", s.Refused, s.LastRefusal)
	}
	if got := w.get(client); got != 200 {
		t.Fatalf("with the wall clock set back the name answers %d", got)
	}

	// Proves SPEC §4: when its grant expires, a blue portal stops serving its
	// names, although its wall clock says the grant has days left.
	w.skip(2 * time.Minute)
	testutil.Eventually(t, 10*time.Second, "blue to stop serving an expired grant", func() bool {
		return len(w.blue.Serving()) == 0 && w.get(client) == 0
	})

	// Proves SPEC §4: a later grant brings the names back.
	now = w.adminNow()
	w.push(w.grantWith(first+3, now, now+month))
	testutil.Eventually(t, 20*time.Second, "blue to serve again under a new grant", func() bool {
		return w.blue.Status().Grant.Serial == first+3 && w.get(client) == 200
	})
	client.CloseIdleConnections()
	w.stop()
}

// setUpBlue sets up a machine's state directory as `portal-blue setup` does:
// its keys, and a certificate account opened at the test authority. Blue's
// certificate source is not built without the account's key (the library
// would otherwise make an account of its own on first use), so every world
// holds one, made for it alone.
func setUpBlue(t *testing.T, dir *state.Dir, admin signed.PublicKey) blue.Keys {
	t.Helper()
	invite := &pairing.Invite{Format: pairing.Format, Tunnel: tunnelName, AdminKey: admin.String()}
	opts := blue.SetupOptions{
		Authority: blue.Authority{DirectoryURL: frontURL(), Roots: authority.APIRoots, Profile: "shortlived"},
		// The services are on ports, as the world's are (phase P, D-1).
		AllowPorts: true,
		AgreeTOS:   true,
	}
	// Setup reaches the authority from the machine's own address (D-13).
	var err error
	front.Direct(func() { _, err = blue.Setup(context.Background(), dir, invite, opts) })
	if err != nil {
		t.Fatalf("setting up blue's state: %v", err)
	}
	keys, err := blue.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}
