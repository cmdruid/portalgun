package red

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
	statedir "github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
)

var fastPush = push.Options{Poll: 2 * time.Millisecond, Wait: within}

// host is a red service on a state directory and a spool, with the admin who
// signs its files. It borrows the fixture's way of making statements, grants
// and files; the fixture has no Red of its own here.
type host struct {
	*fixture
	state  *statedir.Dir
	spool  string
	cancel context.CancelFunc
	done   chan error
	log    *syncBuffer
	// clock and statusEvery are given to the service if set.
	clock       clock.Clock
	statusEvery time.Duration
	// withHTTP gives the service a port 80 listener, at httpAddr.
	withHTTP bool
	httpAddr string
	// dnsAddr is given to the service as its DNS address.
	dnsAddr string
}

func newHost(t *testing.T) *host {
	t.Helper()
	dir, err := statedir.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	admin := newAdmin(t)
	pub, err := Init(dir, mustName(t, zone), admin.Public())
	if err != nil {
		t.Fatal(err)
	}
	h := &host{
		// The service judges files by the machine's clock unless a test
		// gives it one, and then sets signedAt to that clock's time.
		fixture: &fixture{t: t, admin: admin, redPub: pub, signedAt: time.Now().Unix()},
		state:   dir,
		spool:   filepath.Join(t.TempDir(), "spool"),
		log:     &syncBuffer{},
	}
	return h
}

// run starts the service; stopService ends it and checks it returned nil.
func (h *host) run() {
	h.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	h.addr = ln.Addr().String()
	var httpLn net.Listener
	if h.withHTTP {
		httpLn, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			h.t.Fatal(err)
		}
		h.httpAddr = httpLn.Addr().String()
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.done = make(chan error, 1)
	go func() {
		h.done <- RunService(ctx, ServiceConfig{
			State: h.state, Spool: h.spool, Listener: ln, HTTPListener: httpLn, Poll: 2 * time.Millisecond,
			Tunnel: fastTunnel(), HelloTimeout: 3 * time.Second, Log: newLogger(h.log),
			Clock: h.clock, StatusEvery: h.statusEvery, DNSAddr: h.dnsAddr,
		})
	}()
	h.t.Cleanup(h.stopService)
}

func (h *host) stopService() {
	if h.cancel == nil {
		return
	}
	h.cancel()
	h.cancel = nil
	select {
	case err := <-h.done:
		if err != nil {
			h.t.Errorf("RunService returned %v", err)
		}
	case <-time.After(within):
		h.t.Error("RunService did not return")
	}
}

// push submits a file naming "any" as what it replaces, so that every
// other rule is judged, and returns the answer, which must be an answer.
func (h *host) push(file []byte) *push.Answer {
	h.t.Helper()
	return h.pushNaming(push.ExpectAny, file)
}

// pushNaming submits a file naming expect as what it replaces, and returns
// the answer, which must be an answer.
func (h *host) pushNaming(expect string, file []byte) *push.Answer {
	h.t.Helper()
	req, err := push.PushRequest(expect, file)
	if err != nil {
		h.t.Fatalf("PushRequest: %v", err)
	}
	b, err := push.Submit(context.Background(), h.spool, push.KindPush, req, fastPush)
	if err != nil {
		h.t.Fatalf("Submit: %v", err)
	}
	a, err := push.ParseAnswer(b)
	if err != nil {
		h.t.Fatalf("ParseAnswer: %v", err)
	}
	if a.File != push.FileHash(file) {
		h.t.Fatal("the answer is about another file")
	}
	return a
}

func (h *host) stored(name string) []byte {
	b, err := h.state.Read(name, 1<<24)
	if err != nil {
		return nil
	}
	return b
}

// Proves SPEC §9: a file red accepts from the spool is written to its own state before it takes effect, with the one before it kept (pushed.prev).
// Proves SPEC §10: a file pushed through the spool is judged, written to
// the state before it takes effect, and accepted; a second accepted file
// moves the first to pushed.prev; an identical one leaves the state alone.
func TestServicePush(t *testing.T) {
	h := newHost(t)
	h.run()
	p := newPortal(t, "alpha")
	file1 := h.file(h.goodStatement(1), h.grantFor(p, 1, "a.example.test"))
	file2 := h.file(h.goodStatement(2), h.grantFor(p, 2, "a.example.test", "b.example.test"))

	if h.stored("pushed") != nil {
		t.Fatal("state holds a file before any push")
	}
	a := h.push(file1)
	if a.Result != push.Accepted || len(a.LeftOut) != 0 || a.Reason != "" {
		t.Fatalf("answer %+v", a)
	}
	if !bytes.Equal(h.stored("pushed"), file1) || h.stored("pushed.prev") != nil {
		t.Fatal("state after the first file")
	}
	// It takes effect: the machine's tunnel is accepted and the name routed.
	h.mustTunnel(p)

	if a := h.push(file2); a.Result != push.Accepted {
		t.Fatalf("answer %+v", a)
	}
	if !bytes.Equal(h.stored("pushed"), file2) || !bytes.Equal(h.stored("pushed.prev"), file1) {
		t.Fatal("state after the second file")
	}

	// The same file again: accepted, and the file before is not lost.
	if a := h.push(file2); a.Result != push.Accepted {
		t.Fatalf("answer %+v", a)
	}
	if !bytes.Equal(h.stored("pushed"), file2) || !bytes.Equal(h.stored("pushed.prev"), file1) {
		t.Fatal("state after pushing the same file again")
	}
	if l := h.log.String(); bytes.Contains([]byte(l), []byte("a.example.test")) {
		t.Errorf("the log repeats a name from the file:\n%s", l)
	}
}

// mustTunnel checks that red accepts the machine's tunnel now.
func (h *host) mustTunnel(p *testPortal) {
	h.t.Helper()
	b, err := h.dialBlue(p, nil)
	if err != nil {
		h.t.Fatalf("the machine's tunnel was refused: %v", err)
	}
	_ = b
}

// Proves SPEC §10: a file whose statement names another key is refused as a
// whole with the reason "statement", and what red held is kept.
func TestServiceRefusesWholeFile(t *testing.T) {
	h := newHost(t)
	h.run()
	p := newPortal(t, "alpha")
	file1 := h.file(h.goodStatement(1), h.grantFor(p, 1, "a.example.test"))
	if a := h.push(file1); a.Result != push.Accepted {
		t.Fatalf("answer %+v", a)
	}
	otherKey := newPortal(t, "x").pub
	bad := h.file(h.statement(2, otherKey, h.admin), h.grantFor(p, 2, "a.example.test", "c.example.test"))
	a := h.push(bad)
	if a.Result != push.Refused || a.Reason != push.ReasonStatement || len(a.LeftOut) != 0 {
		t.Fatalf("answer %+v", a)
	}
	if !bytes.Equal(h.stored("pushed"), file1) || h.stored("pushed.prev") != nil {
		t.Fatal("state changed by a refused file")
	}
	for _, c := range []struct {
		what string
		file []byte
		want string
	}{
		{"not in the spelling", []byte(`{"format":1}`), push.ReasonSpelling},
		{"signed by another admin", h.file(h.statement(3, h.redPub, newAdmin(t)), h.grantFor(p, 3, "a.example.test")), push.ReasonStatement},
	} {
		if a := h.push(c.file); a.Result != push.Refused || a.Reason != c.want {
			t.Errorf("%s: %+v", c.what, a)
		}
	}
	if !bytes.Equal(h.stored("pushed"), file1) {
		t.Fatal("state changed by a refused file")
	}
	h.mustTunnel(p) // still served with the file it had
}

// Proves SPEC §10: a single grant that fails its check is left out and
// reported by its place in the file, without affecting the others.
func TestServiceLeavesOutOneGrant(t *testing.T) {
	h := newHost(t)
	h.run()
	good, bad := newPortal(t, "good"), newPortal(t, "bad")
	file := h.file(h.goodStatement(1),
		h.grantSigned(bad, 1, newAdmin(t), "b.example.test"),
		h.grantFor(good, 1, "a.example.test"))
	a := h.push(file)
	if a.Result != push.Accepted || len(a.LeftOut) != 1 || a.LeftOut[0] != (push.LeftOut{Index: 0, Reason: push.GrantSignature}) {
		t.Fatalf("answer %+v", a)
	}
	if !bytes.Equal(h.stored("pushed"), file) {
		t.Fatal("the file was not kept")
	}
	h.mustTunnel(good)
	if _, err := h.dialBlue(bad, nil); err == nil {
		t.Fatal("the machine whose grant was left out got a tunnel")
	}
}

// Proves SPEC §9: a file red accepts is loaded again when the service starts.
// Proves SPEC §9: the file accepted is written to red's own state and loaded
// again when the service starts, so a restart serves without a new push.
func TestServiceRestart(t *testing.T) {
	h := newHost(t)
	h.run()
	p := newPortal(t, "alpha")
	file := h.file(h.goodStatement(1), h.grantFor(p, 1, "a.example.test"))
	if a := h.push(file); a.Result != push.Accepted {
		t.Fatalf("answer %+v", a)
	}
	h.stopService()

	h.run() // same state directory, no push
	h.mustTunnel(p)
}

// Proves SPEC §9: a stored file that no longer loads is treated as absent,
// and red takes the next file pushed.
func TestServiceStoredFileGone(t *testing.T) {
	h := newHost(t)
	if err := h.state.Write("pushed", []byte("garbage")); err != nil {
		t.Fatal(err)
	}
	h.run()
	p := newPortal(t, "alpha")
	file := h.file(h.goodStatement(1), h.grantFor(p, 1, "a.example.test"))
	if a := h.push(file); a.Result != push.Accepted {
		t.Fatalf("answer %+v", a)
	}
	h.mustTunnel(p)
}

// Proves SPEC §9: a file is written to red's state before it takes effect: when the write fails it takes no effect.
// Proves SPEC §9: if red cannot write its state it refuses the file with the
// reason "state" and does not load it.
func TestServiceStateWriteFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	h := newHost(t)
	h.run()
	p := newPortal(t, "alpha")
	if err := os.Chmod(h.state.Path(), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(h.state.Path(), 0o700) })
	a := h.push(h.file(h.goodStatement(1), h.grantFor(p, 1, "a.example.test")))
	if a.Result != push.Refused || a.Reason != push.ReasonState {
		t.Fatalf("answer %+v", a)
	}
	if _, err := h.dialBlue(p, nil); err == nil {
		t.Fatal("a file that could not be kept took effect")
	}
}

// Proves SPEC §11: red answers port 80 from the start, before any file is
// pushed, and a granted name and a name nobody holds get byte for byte the
// same answer apart from the name, so port 80 tells nobody which names exist.
func TestServiceRedirect(t *testing.T) {
	h := newHost(t)
	h.withHTTP = true
	h.run()
	ask := func(name string) string {
		c, err := net.Dial("tcp", h.httpAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return answer(t, c, "GET /x?y=z HTTP/1.1\r\nHost: "+name+"\r\n\r\n")
	}
	before := ask("app.example.test")
	if !strings.HasPrefix(before, "HTTP/1.1 308 ") || !strings.Contains(before, "\r\nLocation: https://app.example.test/x?y=z\r\n") {
		t.Fatalf("answer before any file: %q", before)
	}

	p := newPortal(t, "alpha")
	if a := h.push(h.file(h.goodStatement(1), h.grantFor(p, 1, "app.example.test"))); a.Result != push.Accepted {
		t.Fatalf("answer %+v", a)
	}
	h.mustTunnel(p)
	granted := ask("app.example.test")
	ungranted := ask("zzz.example.test")
	if granted != before || strings.ReplaceAll(ungranted, "zzz.", "app.") != granted {
		t.Fatalf("granted %q, ungranted %q", granted, ungranted)
	}
	h.stopService()
	if c, err := net.Dial("tcp", h.httpAddr); err == nil {
		c.Close()
		t.Error("port 80 still open after the service stopped")
	}
}

// Proves SPEC §9: red's service stops when its context ends, and returns nil.
func TestServiceStopsBeforeAnyFile(t *testing.T) {
	h := newHost(t)
	h.run()
	h.stopService() // checks the nil
}

// Proves SPEC §9: red init writes the tunnel key and the config once; run
// again with the same zone and admin key it changes nothing, with others it
// refuses.
func TestInit(t *testing.T) {
	dir, err := statedir.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	admin := newAdmin(t)
	z := mustName(t, zone)
	pub, err := Init(dir, z, admin.Public())
	if err != nil {
		t.Fatal(err)
	}
	if pub.Algorithm() != signed.Ed25519 {
		t.Fatalf("tunnel key is %v", pub.Algorithm())
	}
	keyFile := filepath.Join(dir.Path(), "keys", "tunnel.pem")
	before, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	cfgBefore := mustRead(t, filepath.Join(dir.Path(), "config.json"))
	if st, _ := os.Stat(keyFile); st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v", st.Mode())
	}

	again, err := Init(dir, z, admin.Public())
	if err != nil || again != pub {
		t.Fatalf("second Init: %v %v", err, again == pub)
	}
	if !bytes.Equal(before, mustRead(t, keyFile)) || !bytes.Equal(cfgBefore, mustRead(t, filepath.Join(dir.Path(), "config.json"))) {
		t.Fatal("a second Init changed a file")
	}

	if _, err := Init(dir, mustName(t, "other.test"), admin.Public()); !errors.Is(err, ErrInitConflict) {
		t.Errorf("another zone: %v", err)
	}
	if _, err := Init(dir, z, newAdmin(t).Public()); !errors.Is(err, ErrInitConflict) {
		t.Errorf("another admin key: %v", err)
	}
	if !bytes.Equal(before, mustRead(t, keyFile)) || !bytes.Equal(cfgBefore, mustRead(t, filepath.Join(dir.Path(), "config.json"))) {
		t.Fatal("a refused Init changed a file")
	}
	if _, err := Init(dir, z, pub); err == nil {
		t.Error("an Ed25519 key was taken for the admin's")
	}
}

// Proves SPEC §9: a service on a directory Init has not prepared refuses to
// start.
func TestRunServiceNotInitialised(t *testing.T) {
	dir, err := statedir.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	err = RunService(context.Background(), ServiceConfig{State: dir, Spool: t.TempDir(), Listener: ln})
	if !errors.Is(err, ErrNotInitialised) {
		t.Fatalf("error %v", err)
	}
}

// Proves SPEC §8: the service answers DNS on exactly the address it is given, once a grant holds a wildcard; given none, it says once that wildcards cannot get certificates.
func TestServiceDNSAddress(t *testing.T) {
	port, err := testutil.QuietPort()
	if err != nil {
		t.Fatal(err)
	}
	h := newHost(t)
	h.dnsAddr = fmt.Sprintf("127.0.0.1:%d", port)
	h.run()
	p := newPortal(t, "alpha")
	if a := h.push(h.file(h.goodStatement(1), h.grantFor(p, 1, "a.w.example.test"))); a.Result != push.Accepted || len(a.LeftOut) != 0 {
		t.Fatalf("answer %+v", a)
	}
	q := new(dns.Msg)
	q.SetQuestion("www.example.test.", dns.TypeA)
	testutil.Eventually(t, within, "red to answer on its DNS address", func() bool {
		in, _, err := (&dns.Client{Net: "udp", Timeout: time.Second}).Exchange(q, h.dnsAddr)
		return err == nil && in.Rcode == dns.RcodeRefused
	})

	quiet := newHost(t)
	quiet.run()
	if a := quiet.push(quiet.file(quiet.goodStatement(1), quiet.grantFor(p, 1, "a.w.example.test"))); a.Result != push.Accepted {
		t.Fatalf("answer %+v", a)
	}
	const line = "no DNS address given, so wildcards cannot get certificates"
	testutil.Eventually(t, within, "the line logged", func() bool { return strings.Contains(quiet.log.String(), line) })
	if n := strings.Count(quiet.log.String(), line); n != 1 {
		t.Fatalf("logged %d times", n)
	}
}

func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
