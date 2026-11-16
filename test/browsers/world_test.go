//go:build browsers

// Package browsers is the browser gate: real headless browsers against the
// three programs on loopback, through the test certificate authority.
package browsers

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const (
	gateName = "gate.example.test"
	// linkGateName is served in link mode, for the account svc.
	linkGateName = "links.example.test"
	// siblingName is served in open mode: the page of it that an attacker
	// has taken over, in the same zone as the others.
	siblingName = "sibling.example.test"
	svcUID      = 4321
)

var (
	resolver  *testutil.DNS
	authority *testutil.Pebble
	tlsPort   int
)

func TestMain(m *testing.M) { os.Exit(run(m)) }

func run(m *testing.M) int {
	workDir, err := os.MkdirTemp("", "portalgun-browsers-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "browsers: work directory:", err)
		return 1
	}
	defer os.RemoveAll(workDir)
	if tlsPort, err = testutil.QuietPort(); err != nil {
		fmt.Fprintln(os.Stderr, "browsers: free port:", err)
		return 1
	}
	if resolver, err = testutil.StartDNS(); err != nil {
		fmt.Fprintln(os.Stderr, "browsers: starting resolver:", err)
		return 1
	}
	defer resolver.Stop()
	authority, err = testutil.StartPebble(testutil.PebbleOptions{WorkDir: workDir, TLSPort: tlsPort, DNSAddr: resolver.Addr})
	if err != nil {
		fmt.Fprintln(os.Stderr, "browsers: starting authority:", err)
		return 1
	}
	defer authority.Stop()
	code := m.Run()
	if code != 0 {
		fmt.Fprintln(os.Stderr, "authority log:\n"+authority.Log())
	}
	return code
}

// receiver is the push's far end without SSH: each push runs portal-red's
// own `receive` command on a pipe. The command is `push` and what the push
// replaces, joined by one space as SSH joins the words of a remote command.
type receiver struct {
	spool string
	down  bool
}

func (r *receiver) Push(ctx context.Context, _, expect string, file []byte) ([]byte, error) {
	return r.receive(ctx, "push "+expect, bytes.NewReader(file))
}

func (r *receiver) Status(ctx context.Context, _ string) ([]byte, error) {
	return r.receive(ctx, "status", bytes.NewReader(nil))
}

func (r *receiver) receive(ctx context.Context, command string, in io.Reader) ([]byte, error) {
	if r.down {
		return nil, errors.New("unreachable")
	}
	env := func(k string) string {
		if k == "SSH_ORIGINAL_COMMAND" {
			return command
		}
		return ""
	}
	var out bytes.Buffer
	redcmd.Run(ctx, []string{"receive", "--spool", r.spool}, env, in, &out, io.Discard)
	return out.Bytes(), nil
}

// records is the resolver the test supplies: every name has the loopback
// address, and a name has the CAA records the test has "published".
type records struct {
	mu  sync.Mutex
	caa map[string][]admin.CAARecord
}

func (r *records) Addresses(context.Context, names.Name) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func (r *records) CAA(_ context.Context, n names.Name) ([]admin.CAARecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.caa[n.String()], nil
}

func (r *records) NameServers(_ context.Context, z names.Name) ([]names.Name, error) {
	n, err := names.Parse("ns1." + z.String())
	return []names.Name{n}, err
}

// ChallengeNameServers answers the delegation lookup of a wildcard: the
// challenge name under every label is delegated to the tunnel name.
func (r *records) ChallengeNameServers(_ context.Context, base names.Name) ([]names.Name, error) {
	_, zone, _ := strings.Cut(base.String(), ".")
	n, err := names.Parse("tunnel." + zone)
	return []names.Name{n}, err
}

func (r *records) DS(context.Context, names.Name) ([]string, error) {
	return []string{"12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"}, nil
}

func (r *records) publish(name, value string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.caa == nil {
		r.caa = map[string][]admin.CAARecord{}
	}
	r.caa[name] = []admin.CAARecord{{Flag: 0, Tag: "issue", Value: value}}
}

// field returns the word after flag in a printed command line.
func field(t *testing.T, out, flag string) string {
	t.Helper()
	words := strings.Fields(out)
	for i, w := range words {
		if w == flag && i+1 < len(words) {
			return words[i+1]
		}
	}
	t.Fatalf("no %s in:\n%s", flag, out)
	return ""
}

// world is the running system: the three programs set up, one name served
// from the local service.
type world struct {
	svc     *service
	redLog  syncBuffer
	blueLog syncBuffer
	// linkNew makes a link on linkGateName as its account, with
	// `portal-blue link new`; it returns the link's address and identifier.
	linkNew func(t *testing.T) (address, id string)
	// wild is what a world with a wildcard serves under it; nil otherwise.
	wild *wildNames
}

// quickConfirm is blue's ConfirmAfter in every world but the double-click
// test's: a confirmation counts as soon as its link's page has been served,
// so that a test presses the button without waiting a real second. The
// double-click test keeps blue's default (realConfirm), which it proves.
const quickConfirm = time.Nanosecond

// realConfirm leaves blue's ConfirmAfter at its default, one second.
const realConfirm time.Duration = 0

// startWorld sets up the three programs the way an operator would and
// returns when the name is served over HTTPS. confirmAfter is blue's
// ConfirmAfter (quickConfirm, or realConfirm for blue's default).
func startWorld(t *testing.T, confirmAfter time.Duration) *world {
	t.Helper()
	return startWorldWith(t, confirmAfter, worldOptions{})
}

// worldOptions changes what the names lead to. The zero value is the gate's
// own world: every name leads to the test service, which answers /ping.
type worldOptions struct {
	// ports maps a name to the port of the service it leads to, instead of
	// the test service's.
	ports map[string]string
	// ready is the path of an open name that is answered 200 once the name
	// is served, in place of /ping.
	ready string
	// wildcard adds the wildcard *.apps.example.test, whose account is svc,
	// with its fixed names and a random name mapped to its own service:
	// instead of the link name and the sibling of the gate's own world, the
	// names of wildNames.
	wildcard bool
}

// startWorldWith is startWorld with the names' services chosen.
func startWorldWith(t *testing.T, confirmAfter time.Duration, o worldOptions) *world {
	t.Helper()
	if o.ready == "" {
		o.ready = "/ping"
	}
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })

	w := &world{svc: newService()}

	// The control socket's caller is the account the test plays while a
	// command runs, and the account file is the test's own.
	var playing atomic.Int64
	playing.Store(-1)
	k := &kernel{}
	opts := bluecmd.Options{
		Caller: func(c *net.UnixConn) (control.Caller, bool) {
			if v := playing.Load(); v >= 0 {
				return control.Caller{UID: uint32(v)}, true
			}
			return control.PeerCaller(c)
		},
		AccountFile: func() ([]byte, error) {
			return []byte("root:x:0:0:root:/root:/bin/sh\nsvc:x:" + strconv.Itoa(svcUID) + ":" + strconv.Itoa(svcUID) + "::/home/svc:/bin/sh\n"), nil
		},
		PeerOf:       k.peerOf,
		DialPort:     k.dial,
		ConfirmAfter: confirmAfter,
	}

	tmp := t.TempDir()
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	blueState, socket := filepath.Join(tmp, "blue"), filepath.Join(tmp, "run", "control.sock")
	if err := os.Mkdir(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	far := &receiver{spool: spool}
	dns := &records{}
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: dns, Transport: far}
	portalgun := func(args ...string) (int, string) {
		t.Helper()
		var out bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(""), &out, &out
		return admin.Run(ctx, e, args), out.String()
	}
	must := func(want int, args ...string) string {
		t.Helper()
		code, out := portalgun(args...)
		if code != want {
			t.Fatalf("portalgun %s: exit %d, want %d:\n%s", strings.Join(args, " "), code, want, out)
		}
		return out
	}

	handler := w.svc.handler()
	if o.wildcard {
		handler = w.svc.wildHandler()
	}
	service := httptest.NewServer(handler)
	t.Cleanup(service.Close)
	port := strconv.Itoa(service.Listener.Addr().(*net.TCPAddr).Port)
	// The link name has a listener of its own on the same service: the admin
	// refuses a protected name on an open name's destination (SPEC §6).
	linkService := httptest.NewServer(handler)
	t.Cleanup(linkService.Close)
	linkPort := strconv.Itoa(linkService.Listener.Addr().(*net.TCPAddr).Port)
	listen := fmt.Sprintf("127.0.0.1:%d", tlsPort)
	linkName := linkGateName
	// red's DNS listener and the resolver's forwarding of the wildcard's
	// challenge name to it, as the end-to-end tests do.
	redArgs := []string{"run", "--state", redState, "--spool", spool, "--listen", listen, "--listen-http", ""}
	if o.wildcard {
		linkName = wildLink
		dnsPort, err := testutil.QuietPort()
		if err != nil {
			t.Fatal(err)
		}
		dnsAddr := fmt.Sprintf("127.0.0.1:%d", dnsPort)
		redArgs = append(redArgs, "--listen-dns", dnsAddr)
		t.Cleanup(resolver.ForwardTXT("_acme-challenge."+wildBase, dnsAddr))
	}

	out := must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--by-hand")
	adminKey := field(t, out, "--admin-key")
	var rout, rerr bytes.Buffer
	code := redcmd.Run(ctx, []string{"init", "--zone", "example.test", "--admin-key", adminKey, "--state", redState},
		func(string) string { return "" }, strings.NewReader(""), &rout, &rerr)
	if code != 0 {
		t.Fatalf("portal-red init: exit %d: %s%s", code, rout.String(), rerr.String())
	}
	tunnelKey := strings.TrimSpace(rout.String())

	redEnded := make(chan int, 1)
	running.Add(1)
	go func() {
		defer running.Done()
		redEnded <- redcmd.Run(ctx, redArgs,
			func(string) string { return "" }, strings.NewReader(""), io.Discard, &w.redLog)
	}()
	failed := func() {
		if t.Failed() {
			t.Logf("portal-red log:\n%s\nportal-blue log:\n%s\nauthority log:\n%s", w.redLog.String(), w.blueLog.String(), authority.Log())
		}
	}
	t.Cleanup(failed)
	stillRunning := func() {
		t.Helper()
		select {
		case c := <-redEnded:
			t.Fatalf("portal-red run ended with status %d:\n%s", c, w.redLog.String())
		default:
		}
	}

	far.down = true
	must(3, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", tunnelKey)
	far.down = false
	if code, out := portalgun("push"); code != 0 {
		stillRunning()
		t.Fatalf("portalgun push: exit %d:\n%s", code, out)
	}

	invite := strings.TrimSpace(must(0, "gateway", "show", "red1"))
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	var bout bytes.Buffer
	code = bluecmd.MainOptions(ctx, opts, []string{"setup", invite, "--agree-tos", "--state", blueState,
		"--authority", authority.DirectoryURL,
		"--authority-roots", filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem")},
		strings.NewReader(""), &bout, &bout)
	if code != 0 {
		t.Fatalf("portal-blue setup: exit %d: %s", code, bout.String())
	}
	must(0, "machine", "add", "private", "--gateway", "red1", "--pair", strings.TrimSpace(bout.String()))

	running.Add(1)
	go func() {
		defer running.Done()
		bluecmd.MainOptions(ctx, opts, []string{"run", "--state", blueState, "--control", socket, "--dial", listen},
			strings.NewReader(""), io.Discard, &w.blueLog)
	}()

	addName := func(name string, args ...string) {
		to := port
		if name == linkGateName {
			to = linkPort
		}
		if p, ok := o.ports[name]; ok {
			to = p
		}
		label, _, _ := strings.Cut(name, ".")
		out := must(0, append([]string{"open", "--name", label, "--on", "private", "--to", "port:" + to}, args...)...)
		var caaValue string
		prefix := name + ". CAA 0 issue "
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, prefix) {
				caaValue = strings.Trim(strings.TrimPrefix(line, prefix), `"`)
			}
		}
		if caaValue == "" {
			t.Fatalf("open printed no CAA record:\n%s", out)
		}
		dns.publish(name, caaValue)
		must(0, "verify", name)
	}
	addName(gateName, "--access", "public")
	if o.wildcard {
		w.wild = addWildcard(t, w, must, dns, k, port)
	} else {
		addName(linkGateName, "--access", "link", "--account", "svc:"+strconv.Itoa(svcUID))
		addName(siblingName, "--access", "public")
	}

	linkAddress := regexp.MustCompile(`^(https://` + regexp.QuoteMeta(linkName) + `/\.portalgun/link\?t=[A-Za-z0-9_-]{43})\n$`)
	linkIdentifier := regexp.MustCompile(`link ([0-9a-f]{32}), expires `)
	w.linkNew = func(t *testing.T) (string, string) {
		t.Helper()
		playing.Store(svcUID)
		defer playing.Store(-1)
		var lout, lerr bytes.Buffer
		code := bluecmd.MainOptions(ctx, opts, []string{"link", "new", linkName, "--control", socket},
			strings.NewReader(""), &lout, &lerr)
		m, id := linkAddress.FindStringSubmatch(lout.String()), linkIdentifier.FindStringSubmatch(lerr.String())
		if code != 0 || m == nil || id == nil {
			t.Fatalf("link new: exit %d, stdout %q, stderr %q", code, lout.String(), lerr.String())
		}
		return m[1], id[1]
	}

	roots, err := authority.IssuerRoots()
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, listen)
		},
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
	}}
	defer client.CloseIdleConnections()
	served := func(name, path string, status int) {
		testutil.Eventually(t, 90*time.Second, name+" to be served", func() bool {
			stillRunning()
			resp, err := client.Get("https://" + name + path)
			if err != nil {
				client.CloseIdleConnections()
				return false
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return resp.StatusCode == status
		})
	}
	served(gateName, o.ready, 200)
	if o.wildcard {
		// The wildcard's account maps the random name to its service.
		served(wildOpen, "/ping", 200)
		playing.Store(svcUID)
		var mout, merr bytes.Buffer
		code := bluecmd.MainOptions(ctx, opts, []string{"map", w.wild.random, strconv.Itoa(w.wild.randomPort), "--control", socket},
			strings.NewReader(""), &mout, &merr)
		playing.Store(-1)
		if code != 0 {
			t.Fatalf("portal-blue map: exit %d, stdout %q, stderr %q", code, mout.String(), merr.String())
		}
		for _, n := range []string{wildOpen, wildOpen2, w.wild.random} {
			served(n, "/ping", 200)
		}
		served(wildLink, "/", 401)
		return w
	}
	served(siblingName, o.ready, 200)
	// A link name answers 401 to a request without a session; the service
	// hears nothing of it.
	served(linkGateName, "/", 401)
	return w
}
