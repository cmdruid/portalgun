package e2e

import (
	"bytes"
	"context"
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
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// The names of the request tests: reqFirst is added by the admin directly,
// so that the portal holds a grant and its tunnel comes up; reqName is the
// name svc asks for; reqSecond one it asks for and withdraws.
const (
	reqFirst  = "first.example.test"
	reqName   = "req.example.test"
	reqSecond = "second.example.test"
)

// reqWorld is the whole system on loopback, with the admin's commands and
// the private machine's commands run as an account, and the machine's
// listening sockets played by the test.
type reqWorld struct {
	t       *testing.T
	w       *world
	svc     *recordingService
	port    int // the service's real port, which svc is played as listening on
	socket  string
	browser *http.Client
	dns     *records
	socks   atomic.Pointer[[]playedSocket]
	taken   sync.Map // blue's played connections by its own port: the account that accepted them
	near    atomic.Int64
	// unaccepted is how many of the kernel's answers about each connection
	// of blue's show it not accepted yet (no inode), as the kernel does
	// while it waits in its listener's queue; 0 shows it accepted at once.
	unaccepted atomic.Int64
	askings    sync.Map // blue's connections by its own port: *atomic.Int64, the questions asked about them
	// admin runs an admin command and returns its exit status, standard
	// output and standard error.
	admin func(args ...string) (int, string, string)
	// blue runs a portal-blue command as the account numbered as.
	blue func(as int64, args ...string) (int, string, string)
}

// startReqWorld builds the whole system on loopback as an operator would,
// as startEndWorld does, with Options.Sockets and DialPort played by the test, and
// adds reqFirst as a link name owned by svc so that blue holds a grant.
func startReqWorld(t *testing.T) *reqWorld {
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })

	tmp := t.TempDir()
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	blueState, socket := filepath.Join(tmp, "blue"), filepath.Join(tmp, "run", "control.sock")
	if err := os.Mkdir(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := &reqWorld{t: t, socket: socket, dns: &records{}, svc: &recordingService{}}
	r.socks.Store(&[]playedSocket{})
	far := &receiver{spool: spool}
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: r.dns, Transport: far}
	r.admin = func(args ...string) (int, string, string) {
		t.Helper()
		var out, errs bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(""), &out, &errs
		code := admin.Run(ctx, e, args)
		return code, out.String(), errs.String()
	}
	must := func(args ...string) string {
		t.Helper()
		code, out, errs := r.admin(args...)
		if code != 0 {
			t.Fatalf("portalgun %s: exit %d:\n%s%s", strings.Join(args, " "), code, out, errs)
		}
		return out
	}

	var playing atomic.Int64
	playing.Store(-1)
	accounts := "root:x:0:0:root:/root:/bin/sh\nsvc:x:" + strconv.Itoa(svcUID) + ":" + strconv.Itoa(svcUID) + "::/home/svc:/bin/sh\n" +
		"bystander:x:" + strconv.Itoa(bystanderUID) + ":" + strconv.Itoa(bystanderUID) + "::/home/b:/bin/sh\n"
	opts := bluecmd.Options{
		Caller: func(c *net.UnixConn) (control.Caller, bool) {
			if v := playing.Load(); v >= 0 {
				return control.Caller{UID: uint32(v)}, true
			}
			return control.PeerCaller(c)
		},
		AccountFile:  func() ([]byte, error) { return []byte(accounts), nil },
		PeerOf:       r.peerOf,
		DialPort:     r.dial,
		ConfirmAfter: quickConfirm,
	}
	r.blue = func(as int64, args ...string) (int, string, string) {
		t.Helper()
		playing.Store(as)
		defer playing.Store(-1)
		var out, errs bytes.Buffer
		code := bluecmd.MainOptions(ctx, opts, append(args, "--control", socket), strings.NewReader(""), &out, &errs)
		return code, out.String(), errs.String()
	}

	service := httptest.NewServer(r.svc)
	t.Cleanup(service.Close)
	r.port = service.Listener.Addr().(*net.TCPAddr).Port
	listen := "127.0.0.1:" + strconv.Itoa(tlsPort)

	out := must("gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--by-hand")
	adminKey := field(t, out, "--admin-key")
	var redOut, redErr bytes.Buffer
	if code := redcmd.Run(ctx, []string{"init", "--zone", "example.test", "--admin-key", adminKey, "--state", redState},
		func(string) string { return "" }, strings.NewReader(""), &redOut, &redErr); code != 0 {
		t.Fatalf("portal-red init: exit %d: %s", code, redErr.String())
	}
	tunnelKey := strings.TrimSpace(redOut.String())
	var redLog, blueLog syncBuffer
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("portal-red log:\n%s\nportal-blue log:\n%s", redLog.String(), blueLog.String())
		}
	})
	running.Add(1)
	go func() {
		defer running.Done()
		redcmd.Run(ctx, []string{"run", "--state", redState, "--spool", spool, "--listen", listen, "--listen-http", ""},
			func(string) string { return "" }, strings.NewReader(""), io.Discard, &redLog)
	}()
	must("gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", tunnelKey)
	invite := strings.TrimSpace(must("gateway", "show", "red1"))
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	var pair, errs bytes.Buffer
	if code := bluecmd.MainOptions(ctx, opts, []string{"setup", invite, "--agree-tos", "--state", blueState,
		"--authority", authority.DirectoryURL,
		"--authority-roots", filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem")},
		strings.NewReader(""), &pair, &errs); code != 0 {
		t.Fatalf("portal-blue setup: exit %d: %s", code, errs.String())
	}
	must("machine", "add", "private", "--gateway", "red1", "--pair", strings.TrimSpace(pair.String()))
	running.Add(1)
	go func() {
		defer running.Done()
		bluecmd.MainOptions(ctx, opts, []string{"run", "--state", blueState, "--control", socket, "--dial", listen},
			strings.NewReader(""), io.Discard, &blueLog)
	}()

	r.w = &world{t: t}
	r.browser = r.w.browser()
	r.browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(r.browser.CloseIdleConnections)
	r.publish(reqFirst, must("open", "--name", "first", "--on", "private", "--to", "port:"+strconv.Itoa(r.port), "--access", "link", "--account", "svc:"+strconv.Itoa(svcUID)))
	must("verify", reqFirst)
	r.waitServed(reqFirst)
	return r
}

// publish publishes the CAA record that the admin printed for name.
func (r *reqWorld) publish(name, printed string) {
	r.t.Helper()
	prefix, value := name+". CAA 0 issue ", ""
	for _, line := range strings.Split(printed, "\n") {
		if strings.HasPrefix(line, prefix) {
			value = strings.Trim(strings.TrimPrefix(line, prefix), `"`)
		}
	}
	if value == "" {
		r.t.Fatalf("no CAA record for %s in:\n%s", name, printed)
	}
	r.dns.publish(name, value)
}

// waitServed waits until the link name is served: it answers 401 to a
// request without a session.
func (r *reqWorld) waitServed(name string) {
	r.t.Helper()
	testutil.Eventually(r.t, 90*time.Second, name+" to be served", func() bool {
		resp, err := r.browser.Get("https://" + name + "/")
		if err != nil {
			r.browser.CloseIdleConnections()
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusUnauthorized
	})
}

// listening plays the machine's listening sockets.
func (r *reqWorld) listening(socks ...playedSocket) { r.socks.Store(&socks) }

// playedSocket is a socket listening on Addr:Port that the test plays,
// owned by UID.
type playedSocket struct {
	Addr netip.Addr
	Port int
	UID  uint32
}

// listener is a socket listening on a:port, owned by uid.
func listener(a string, port int, uid uint32) playedSocket {
	return playedSocket{Addr: netip.MustParseAddr(a), Port: port, UID: uid}
}

// playedConn is blue's end of a connection the test plays.
type playedConn struct {
	net.Conn
	local *net.TCPAddr
	done  func()
}

func (c *playedConn) LocalAddr() net.Addr { return c.local }
func (c *playedConn) Close() error {
	c.done()
	return c.Conn.Close()
}

// taker is the played listener that takes a connection to 127.0.0.1:port.
func (r *reqWorld) taker(port int) (playedSocket, bool) {
	for _, s := range *r.socks.Load() {
		if s.Port == port && (s.Addr.String() == "127.0.0.1" || s.Addr.String() == "0.0.0.0") {
			return s, true
		}
	}
	return playedSocket{}, false
}

// dial plays the kernel taking blue's connection to 127.0.0.1:port, for
// the check of ask and map: the played listener on 127.0.0.1 or
// 0.0.0.0 takes it, and its owner accepts it.
func (r *reqWorld) dial(_ context.Context, port int) (net.Conn, error) {
	s, ok := r.taker(port)
	if !ok {
		return nil, syscall.ECONNREFUSED
	}
	near := int(40000 + r.near.Add(1)%20000)
	r.taken.Store(near, s.UID)
	a, b := net.Pipe()
	b.Close()
	return &playedConn{Conn: a, local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: near}, done: func() {
		r.taken.Delete(near)
		r.askings.Delete(near)
	}}, nil
}

// peerOf plays the kernel's answer about the other end of blue's
// connection from local to remote: a played connection is accepted by its
// listener's owner, a real one (a forwarded request) by the owner of the
// listener played on its port, or svc's when none is played; each not yet
// accepted in its first r.unaccepted answers.
func (r *reqWorld) peerOf(local, remote netip.AddrPort) (blue.Peer, error) {
	uid := uint32(svcUID)
	if v, ok := r.taken.Load(int(local.Port())); ok {
		uid = v.(uint32)
	} else if s, ok := r.taker(int(remote.Port())); ok {
		uid = s.UID
	}
	n, _ := r.askings.LoadOrStore(int(local.Port()), new(atomic.Int64))
	if n.(*atomic.Int64).Add(1) <= r.unaccepted.Load() {
		return blue.Peer{State: blue.TCPEstablished, Src: remote, Dst: local}, nil
	}
	return blue.Peer{State: blue.TCPEstablished, UID: uid, Inode: 1, Src: remote, Dst: local}, nil
}

// requestList returns the lines `portalgun requests` prints.
func (r *reqWorld) requestList() []string {
	r.t.Helper()
	code, out, errs := r.admin("requests")
	if code != 0 {
		r.t.Fatalf("requests: exit %d: %s%s", code, out, errs)
	}
	if out == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(out, "\n"), "\n")
}

// waitListed waits until `requests` prints exactly want, in order.
func (r *reqWorld) waitListed(what string, want ...string) {
	r.t.Helper()
	var last []string
	testutil.Eventually(r.t, 60*time.Second, what, func() bool {
		last = r.requestList()
		if len(last) != len(want) {
			return false
		}
		for i := range want {
			if !regexp.MustCompile(want[i]).MatchString(last[i]) {
				return false
			}
		}
		return true
	})
}

// label is the name's first label, which `portal-blue ask` takes.
func label(name string) string { l, _, _ := strings.Cut(name, "."); return l }

// register runs `portal-blue ask` as svc for name on port and
// returns the request's identifier.
func (r *reqWorld) register(name string, port int, mode string) string {
	r.t.Helper()
	code, out, errs := r.blue(svcUID, "ask", "--name", label(name), "--to", "port:"+strconv.Itoa(port), "--access", mode)
	m := regexp.MustCompile(`^requested ` + regexp.QuoteMeta(name) + `: ([0-9a-f]{32})\n$`).FindStringSubmatch(out)
	if code != 0 || m == nil || !strings.Contains(errs, "admin must approve") || !strings.Contains(errs, "seven days") {
		r.t.Fatalf("ask %s: exit %d, stdout %q, stderr %q", name, code, out, errs)
	}
	return m[1]
}

// refused runs `portal-blue ask` as as with args and fails the test
// unless it exits 1 with nothing on standard output and stderr on
// standard error.
func (r *reqWorld) refused(what string, as int64, stderr string, args ...string) {
	r.t.Helper()
	if code, out, errs := r.blue(as, args...); code != 1 || out != "" || errs != stderr {
		r.t.Fatalf("%s: exit %d, stdout %q, stderr %q", what, code, out, errs)
	}
}

// The sentences of the refusals, as portal-blue prints them.
const (
	reqPortNotYours = "portal-blue: only the account whose service takes connections on that port can ask for a portal for it: the socket that takes blue's own connection to 127.0.0.1 on that port must be the account's\n"
	reqNameTaken    = "portal-blue: that portal cannot be asked for: it must be one label directly under this machine's zone, or for the wildcard's account one label under the wildcard, not reserved, not shaped like an unlisted portal's name, and not a portal the machine already has\n"
	reqAskedFor     = "portal-blue: that portal, or a portal for the same destination by this account, has already been asked for, and the request is pending: withdraw this account's own with portal-blue ask --cancel <id>, or wait for the admin\n"
	reqNoSuch       = "portal-blue: no single pending request of this account matches that: give 8 or more digits of its identifier as `portal-blue portals` prints them\n"
)

// Proves SPEC §6 ("A name's account": Asking, Travelling, Approving,
// Arriving), end to end by the real commands: an account listening on a
// port asks for a name for it with `portal-blue ask`; the request
// travels in blue's signed report and `portalgun requests` shows it
// with the account's name and number; `approve` prints the
// records; once they are published and verified the push makes the name
// served, blue drops the request and `requests` shows nothing; the
// account makes a link and it reaches the service with the three headers.
// And the refusals: a port another account listens on, a port nobody
// listens on, a name already served, a second request for a name, and a
// bystander's withdrawal of another's request. `dismiss` hides a
// request that `ask --cancel` then withdraws.
func TestRequestEndToEnd(t *testing.T) {
	r := startReqWorld(t)
	other := r.port + 1
	if other > 65535 {
		other = r.port - 1
	}
	r.listening(listener("127.0.0.1", r.port, svcUID), listener("0.0.0.0", other, bystanderUID))
	nobody := strconv.Itoa(r.port - 2)

	// Refusals before the request.
	// Proves SPEC §6: a port another account listens on is refused, and the command says who may ask.
	r.refused("a port another account listens on", svcUID, reqPortNotYours, "ask", "--name", label(reqName), "--to", "port:"+strconv.Itoa(other), "--access", "link")
	// Proves SPEC §6: a port nobody listens on is refused.
	r.refused("a port nobody listens on", svcUID, reqPortNotYours, "ask", "--name", label(reqName), "--to", "port:"+nobody, "--access", "link")
	// Proves SPEC §6: a name already served is refused.
	r.refused("a name already served", svcUID, reqNameTaken, "ask", "--name", label(reqFirst), "--to", "port:"+strconv.Itoa(r.port), "--access", "link")

	// a. Asking.
	id := r.register(reqName, r.port, "link")
	// Proves SPEC §6: a second request for the same name is refused, by the asker or another account.
	r.refused("a second request", svcUID, reqAskedFor, "ask", "--name", label(reqName), "--to", "port:"+strconv.Itoa(r.port), "--access", "public")
	r.refused("a second request by another", bystanderUID, reqAskedFor, "ask", "--name", label(reqName), "--to", "port:"+strconv.Itoa(other), "--access", "public")
	// Proves SPEC §6: a bystander cannot withdraw another account's request, and learns nothing of it.
	r.refused("a bystander's withdrawal", bystanderUID, reqNoSuch, "ask", "--cancel", id[:8])

	// b. Travelling: the request in blue's signed report, as the admin reads it.
	// Proves SPEC §6 and §9: `requests` shows the request with its name, port, mode and the account's name and number.
	r.waitListed("the request listed", `^private/`+id[:8]+`\t`+regexp.QuoteMeta(reqName)+`\tport `+strconv.Itoa(r.port)+`\tlink\t-\tsvc:`+strconv.Itoa(svcUID)+`\tmade \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)

	// c. Approving.
	code, out, errs := r.admin("approve", "private/"+id, "--yes")
	// Proves SPEC §6: `approve` prints the records of the name, as `open` does.
	if code != 0 || !strings.Contains(out, reqName+". CAA 0 issue ") || !strings.Contains(out, "The portal is pending until `portalgun verify` finds them.") {
		t.Fatalf("approve: exit %d:\n%s%s", code, out, errs)
	}
	r.publish(reqName, out)
	if code, out, errs := r.admin("verify", reqName); code != 0 {
		t.Fatalf("verify: exit %d:\n%s%s", code, out, errs)
	}

	// d. Arriving.
	r.waitServed(reqName)
	// Proves SPEC §6: blue serves the name and has dropped the request; `requests` shows nothing.
	r.waitListed("the request gone from the list")
	if code, out, _ := r.blue(svcUID, "portals"); code != 0 || !regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(reqName)+`\s+link\s+`+strconv.Itoa(r.port)+`\s+yes\s`).MatchString(out) {
		t.Fatalf("portal-blue portals: exit %d:\n%s", code, out)
	}
	// Proves SPEC §6: a name now served cannot be asked for again.
	r.refused("the served name asked for", svcUID, reqNameTaken, "ask", "--name", label(reqName), "--to", "port:"+strconv.Itoa(r.port), "--access", "link")

	// e. The account makes a link, and it works through to the service.
	code, out, errs = r.blue(svcUID, "link", "new", reqName, "--payload", "from-a-request")
	m := regexp.MustCompile(`^https://` + regexp.QuoteMeta(reqName) + `/\.portalgun/link\?t=([A-Za-z0-9_-]{43})\n$`).FindStringSubmatch(out)
	idm := regexp.MustCompile(`^link ([0-9a-f]{32}), expires \S+\n$`).FindStringSubmatch(errs)
	if code != 0 || m == nil || idm == nil {
		t.Fatalf("link new: exit %d, %q, %q", code, out, errs)
	}
	cookie := r.confirm(m[1])
	resp, body := r.send("GET", "/page", "", cookie)
	// Proves SPEC §6: the link of a name approved from a request reaches the service with the three headers.
	if resp.StatusCode != http.StatusOK || body != "service at "+reqName {
		t.Fatalf("the service through the link: %d %q", resp.StatusCode, body)
	}
	h := r.svc.last(t).header
	if v := h.Values("X-Portalgun-Link"); len(v) != 1 || v[0] != idm[1] {
		t.Fatalf("X-Portalgun-Link %q", v)
	}
	if v := h.Values("X-Portalgun-Payload"); len(v) != 1 || v[0] != "from-a-request" {
		t.Fatalf("X-Portalgun-Payload %q", v)
	}
	if v := h.Values("X-Portalgun-Session"); len(v) != 1 || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(v[0]) {
		t.Fatalf("X-Portalgun-Session %q", v)
	}

	// f. A dismissed by the admin and withdrawn by its account.
	id2 := r.register(reqSecond, r.port, "public")
	r.waitListed("the second request listed", `^private/`+id2[:8]+`\t`+regexp.QuoteMeta(reqSecond)+`\t`)
	// Proves SPEC §6 and §9: `dismiss` hides the request from `requests`.
	if code, out, errs := r.admin("dismiss", "private/"+id2); code != 0 || out != "request "+id2+" dismissed\n" {
		t.Fatalf("dismiss: exit %d, %q, %q", code, out, errs)
	}
	if lines := r.requestList(); len(lines) != 0 {
		t.Fatalf("requests after the dismissal: %q", lines)
	}
	// Proves SPEC §6: the account withdraws its request with `ask --cancel`.
	if code, out, errs := r.blue(svcUID, "ask", "--cancel", id2[:8]); code != 0 || out != "request "+id2[:8]+" withdrawn\n" || errs != "" {
		t.Fatalf("ask --cancel: exit %d, %q, %q", code, out, errs)
	}
	// Proves SPEC §6: a withdrawn name can be asked for again, under a new identifier.
	id3 := r.register(reqSecond, r.port, "public")
	if id3 == id2 {
		t.Fatal("an identifier was used twice")
	}
	// The report that shows the new request was made after the withdrawal.
	r.waitListed("the new request listed", `^private/`+id3[:8]+`\t`+regexp.QuoteMeta(reqSecond)+`\t`)
	// Proves SPEC §6: once withdrawn, the newest report no longer holds the request, and the admin cannot approve it.
	if code, out, errs := r.admin("approve", "private/"+id2, "--yes"); code != 1 || !strings.Contains(out+errs, "no such request") {
		t.Fatalf("approving a withdrawn request: exit %d, %q, %q", code, out, errs)
	}
}

// confirm confirms a link of reqName on a client of its own and returns
// the session cookie's value.
func (r *reqWorld) confirm(token string) string {
	r.t.Helper()
	r.send("GET", "/.portalgun/link?t="+token, "", "")
	resp, body := r.send("POST", "/.portalgun/link", "t="+token, "")
	if resp.StatusCode != http.StatusSeeOther {
		r.t.Fatalf("the confirmation: %d %q", resp.StatusCode, body)
	}
	for _, c := range resp.Cookies() {
		if c.Name == lifeCookie {
			return c.Value
		}
	}
	r.t.Fatal("a confirmation without the session cookie")
	return ""
}

// send makes a request to reqName as a browser would, on a client of its
// own, with a cookie if given.
func (r *reqWorld) send(method, path, body, cookie string) (*http.Response, string) {
	r.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, "https://"+reqName+path, rd)
	if err != nil {
		r.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != "" {
		req.Header.Set("Cookie", lifeCookie+"="+cookie)
	}
	if method == "POST" {
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "null")
	}
	c := r.w.browser()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r.t.Cleanup(c.CloseIdleConnections)
	resp, err := c.Do(req)
	if err != nil {
		r.t.Fatalf("%s %s: %v", method, path, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}
