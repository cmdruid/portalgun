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
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const (
	gateName = "gate.example.test"
	// linkGateName is served in link mode.
	linkGateName = "links.example.test"
	// siblingName is served in open mode: the page of it that an attacker
	// has taken over, in the same zone as the others.
	siblingName = "sibling.example.test"
)

var (
	resolver  *testutil.DNS
	authority *testutil.Pebble
	// authFront is before the authority: the machine reaches it through it, by
	// the gateway's relay ("Proposed for phase P", D-12).
	authFront *testutil.AuthorityFront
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
	if authFront, err = testutil.StartAuthorityFront(authority); err != nil {
		fmt.Fprintln(os.Stderr, "browsers: starting the authority's front:", err)
		return 1
	}
	defer authFront.Close()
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
	// linkNew makes a link on linkGateName with `portalgun link generate`; it
	// returns the link's address and identifier.
	linkNew func(t *testing.T) (address, id string)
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
	// with its fixed names: instead of the link name and the sibling of the
	// gate's own world, the names of the wildcard world.
	wildcard bool
	// wildPortal adds, beside the gate's own names, the wildcard portal
	// *.sites.example.test (open --wildcard sites), whose one service
	// answers each name by its Host ("Proposed for phase P").
	wildPortal bool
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

	opts := bluecmd.Options{ConfirmAfter: confirmAfter}

	tmp := t.TempDir()
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	blueState := filepath.Join(tmp, "blue")
	far := &receiver{spool: spool}
	dns := &records{}
	// The admin's table of known authorities holds the test authority's
	// host, which the grant then lists for the relay (phase P, D-12.4).
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: dns, Transport: far,
		KnownAuthority: func(host string) bool { return host == testutil.FrontHost }}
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
	// Red's port 80, where its relay is: the machine's every request to the
	// authority goes through it, by the gateway's address (phase P, D-12).
	httpPort, err := testutil.QuietPort()
	if err != nil {
		t.Fatal(err)
	}
	redArgs := []string{"run", "--state", redState, "--spool", spool, "--listen", listen, "--listen-http", fmt.Sprintf("127.0.0.1:%d", httpPort)}
	redOpts := redcmd.Options{RelayTest: &red.RelayTest{Admit: authFront.Admit, Port: authFront.Port}}
	opts.RelayPort = uint16(httpPort)
	opts.RelayTestPorts = []uint16{authFront.Port}
	// A unit that confines the network (D-14): the self-test's sends are
	// refused, and no packet is sent.
	opts.SendProbe = func(netip.AddrPort) error { return syscall.EPERM }
	var dialMu sync.Mutex
	var dialled []string
	opts.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != listen {
			dialMu.Lock()
			dialled = append(dialled, addr)
			dialMu.Unlock()
			return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.EPERM}
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	// When the test ends: the relay carried the machine's requests to the
	// authority, nothing reached the authority another way, and the machine
	// dialled nothing but its gateway.
	start := authFront.Counts()
	t.Cleanup(func() {
		if t.Failed() {
			return
		}
		c := authFront.Counts()
		if c.Relayed == start.Relayed || c.Unrelayed != start.Unrelayed {
			t.Errorf("relayed %d, other ways %d connections to the authority", c.Relayed-start.Relayed, c.Unrelayed-start.Unrelayed)
		}
		dialMu.Lock()
		defer dialMu.Unlock()
		if len(dialled) != 0 {
			t.Errorf("the machine dialled %q, not its gateway", dialled)
		}
	})
	if o.wildcard || o.wildPortal {
		if o.wildcard {
			linkName = wildLink
		}
		dnsPort, err := testutil.QuietPort()
		if err != nil {
			t.Fatal(err)
		}
		dnsAddr := fmt.Sprintf("127.0.0.1:%d", dnsPort)
		redArgs = append(redArgs, "--listen-dns", dnsAddr)
		base := wildBase
		if o.wildPortal {
			base = sitesBase
		}
		t.Cleanup(resolver.ForwardTXT("_acme-challenge."+base, dnsAddr))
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
		redEnded <- redcmd.RunOptions(ctx, redOpts, redArgs,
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
	// The services here are on ports: one account runs everything, so a socket
	// of the test's would be blue's own, which blue refuses (phase P, D-1).
	// Setup reaches the authority from the machine's own address (D-13).
	authFront.Direct(func() {
		code = bluecmd.MainOptions(ctx, opts, []string{"setup", invite, "--agree-tos", "--allow-ports", "--state", blueState,
			"--authority", authFront.DirectoryURL,
			"--authority-roots", filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem")},
			strings.NewReader(""), &bout, &bout)
	})
	if code != 0 {
		t.Fatalf("portal-blue setup: exit %d: %s", code, bout.String())
	}
	// The pairing string and the account line come on standard input (phase P, D-2a).
	{
		var out bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(strings.TrimSpace(bout.String())+"\n"), &out, &out
		if code := admin.Run(ctx, e, []string{"machine", "add", "private", "--gateway", "red1"}); code != 0 {
			t.Fatalf("portalgun machine add: exit %d:\n%s", code, out.String())
		}
	}

	running.Add(1)
	go func() {
		defer running.Done()
		bluecmd.MainOptions(ctx, opts, []string{"run", "--state", blueState, "--dial", listen},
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
		out := must(0, append([]string{"open", "private", to, "--name", label}, args...)...)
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
	addName(gateName, "--open")
	if o.wildcard {
		addWildcard(t, w, must, dns, port)
	} else {
		addName(linkGateName, "--restricted")
		addName(siblingName, "--open")
	}
	if o.wildPortal {
		addWildPortal(t, w, must, dns)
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
	// linkNew makes a link on the admin host with `portalgun link generate`, and
	// waits until blue serves its page: the gateway holds the grant at once,
	// and blue receives it a little later. Opening a link's page uses nothing.
	linkAddress := regexp.MustCompile(`^(https://` + regexp.QuoteMeta(linkName) + `/\.portalgun/link\?t=[A-Za-z0-9_-]{43})\n$`)
	linkIdentifier := regexp.MustCompile(`(?m)^link ([0-9a-f]{32}) of `)
	w.linkNew = func(t *testing.T) (string, string) {
		t.Helper()
		var lout, lerr bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(""), &lout, &lerr
		code := admin.Run(ctx, e, []string{"link", "generate", linkName})
		m, id := linkAddress.FindStringSubmatch(lout.String()), linkIdentifier.FindStringSubmatch(lerr.String())
		if code != 0 || m == nil || id == nil {
			t.Fatalf("link generate: exit %d, stdout %q, stderr %q", code, lout.String(), lerr.String())
		}
		testutil.Eventually(t, 60*time.Second, "blue to show the new link's page", func() bool {
			resp, err := client.Get(m[1])
			if err != nil {
				client.CloseIdleConnections()
				return false
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return resp.StatusCode == 200
		})
		return m[1], id[1]
	}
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
		for _, n := range []string{wildOpen, wildOpen2, wildSibling} {
			served(n, "/ping", 200)
		}
		served(wildLink, "/", 401)
		return w
	}
	served(siblingName, o.ready, 200)
	if o.wildPortal {
		for _, n := range []string{sitesAlpha, sitesBeta} {
			served(n, "/id", 200)
		}
	}
	// A link name answers 401 to a request without a session; the service
	// hears nothing of it.
	served(linkGateName, "/", 401)
	return w
}
