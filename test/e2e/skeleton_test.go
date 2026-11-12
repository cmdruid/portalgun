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
	"github.com/cmdruid/portalgun/internal/names"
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
	t       *testing.T
	admin   signed.Signer
	red     *red.Red
	blue    *blue.Blue
	keys    blue.Keys
	service *httptest.Server
	seen    chan *http.Request // what the service received
	stop    func()
}

func mustName(t *testing.T, s string) names.Name {
	t.Helper()
	n, err := names.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// startWorld signs a statement and a grant for one static open name, starts
// red on the port the authority validates against and blue behind it, and
// returns once both are running. It does not wait for the certificate.
func startWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, seen: make(chan *http.Request, 16)}

	w.service = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.seen <- r
		fmt.Fprintf(rw, "service saw %s %s host=%s body=%s", r.Method, r.URL.RequestURI(), r.Host, body)
	}))
	servicePort := w.service.Listener.Addr().(*net.TCPAddr).Port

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
	if w.keys, err = blue.Init(dir); err != nil {
		t.Fatal(err)
	}

	// What the admin signs.
	now := time.Now().Unix()
	seal := func(kind signed.Kind, payload []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		env, err := signed.Seal(kind, payload, w.admin)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	st := &grant.Statement{Format: grant.Format, Tunnel: tunnelName, TunnelKey: redSigner.Public().String(),
		Serial: now, Signed: now, Expires: now + 30*24*3600}
	stp, err := st.Marshal()
	statement := seal(signed.Statement, stp, err)
	g := &grant.Grant{Format: grant.Format, OldestFormat: grant.OldestFormat, Portal: "private",
		PortalKey: w.keys.Portal.String(), Tunnel: tunnelName, Serial: now, Signed: now, Expires: now + 30*24*3600,
		Entries: []grant.Entry{{Kind: grant.KindStatic, Name: appName, Mode: grant.ModeOpen, Port: servicePort}}}
	gp, err := g.Marshal()
	pushed, err := grant.MarshalPushed(statement, [][]byte{seal(signed.Grant, gp, err)})
	if err != nil {
		t.Fatal(err)
	}

	// Red, on the port the authority connects to.
	if w.red, err = red.New(red.Config{TunnelName: mustName(t, tunnelName), AdminKey: w.admin.Public(), Key: redKey}); err != nil {
		t.Fatal(err)
	}
	if got, err := w.red.Load(pushed); err != nil || len(got.Rejected) != 0 {
		t.Fatalf("red refused the pushed file: %v %v", err, got)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tlsPort))
	if err != nil {
		t.Fatal(err)
	}

	// Blue, which reaches red at that port and the authority at its own.
	if w.blue, err = blue.New(blue.Config{
		State:      dir,
		TunnelAddr: ln.Addr().String(),
		TunnelName: mustName(t, tunnelName),
		AdminKey:   w.admin.Public(),
		Authority:  blue.Authority{DirectoryURL: authority.DirectoryURL, Roots: authority.APIRoots, Profile: "shortlived"},
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errs <- w.red.Serve(ctx, ln) }()
	go func() { defer wg.Done(); errs <- w.blue.Run(ctx) }()
	var once sync.Once
	w.stop = func() {
		once.Do(func() {
			cancel()
			wg.Wait()
			w.service.Close()
			for i := 0; i < 2; i++ {
				if err := <-errs; err != nil {
					t.Errorf("a portal ended with an error after being told to stop: %v", err)
				}
			}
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
	w := startWorld(t)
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

	// Proves SPEC §5: TLS ends at blue, with HTTP/2, on a short-lived certificate carrying the portal's certificate key.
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
