package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// The names of the wildcard names test, under *.apps.example.test: a fixed
// name of mode open and one of mode link, and two random names.
const (
	wnStatic    = "wildnames.example.test"
	wnLabel     = "apps"
	wnBase      = wnLabel + ".example.test"
	wnFixedOpen = "web." + wnBase
	wnFixedLink = "wiki." + wnBase
	wnRandA     = "abcdefghijkmnpq2." + wnBase
	wnRandB     = "qrstuvwxyz234567." + wnBase
)

// The lines portal-blue prints for map, as the operator reads them.
const (
	wnMapNotAllowed = "portal-blue: this account may not do that: only the wildcard's account maps its random names, and root and the service's own account may only unmap them\n"
	wnPortNotMine   = "portal-blue: only the wildcard's account, when its service is listening on that port alone, can map a random name to it"
	wnLinkNotMine   = "portal-blue: this account may not manage links for that name\n"
	wnWarning       = "Warning: a service that trusts local callers is now exposed to the whole internet.\n"
)

// wnGrant returns the envelope of a grant for the world's portal: its static
// name, the wildcard apps whose account is svc, the two fixed names on
// fixedPort, and the random names given with the block first to first+3.
func (w *world) wnGrant(serial int64, fixedPort, first int, randoms ...string) []byte {
	w.t.Helper()
	now := w.adminNow()
	es := []grant.Entry{
		{Kind: grant.KindStatic, Name: wnStatic, Mode: grant.ModeOpen, Port: fixedPort},
		{Kind: grant.KindFixed, Name: wnFixedOpen, Mode: grant.ModeOpen, Port: fixedPort},
		{Kind: grant.KindFixed, Name: wnFixedLink, Mode: grant.ModeLink, Port: fixedPort, Generation: 1},
	}
	slices.SortFunc(es, func(a, b grant.Entry) int { return strings.Compare(a.Name, b.Name) })
	if len(randoms) > 0 {
		es = append(es, grant.Entry{Kind: grant.KindRandom, Names: randoms, FirstPort: first, LastPort: first + 3})
	}
	g := &grant.Grant{Format: grant.Format, OldestFormat: grant.OldestFormat, Portal: "private",
		PortalKey: w.keys.Portal.String(), Tunnel: tunnelName, Serial: serial, Signed: now, Expires: now + 30*24*3600,
		Wildcard: wnLabel, WildcardAccount: &grant.Account{Name: "svc", UID: svcUID}, Entries: es}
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

// randomService answers on the random names: a WebSocket that echoes at
// /ws, and its own words elsewhere.
func randomService() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			websocket.Handler(func(ws *websocket.Conn) { _, _ = io.Copy(ws, ws) }).ServeHTTP(rw, r)
			return
		}
		_, _ = io.WriteString(rw, "random service at "+r.Host)
	})
}

// wnOpenWS opens a WebSocket to name's /ws through red, as a browser would.
func wnOpenWS(t *testing.T, name string) *websocket.Conn {
	t.Helper()
	roots, err := authority.IssuerRoots()
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", tlsPort),
		&tls.Config{ServerName: name, RootCAs: roots, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("handshake for %s: %v", name, err)
	}
	t.Cleanup(func() { c.Close() })
	cfg, err := websocket.NewConfig("wss://"+name+"/ws", "https://"+name)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := websocket.NewClient(cfg, c)
	if err != nil {
		t.Fatalf("upgrade on %s: %v", name, err)
	}
	_ = ws.SetDeadline(time.Now().Add(20 * time.Second))
	if err := websocket.Message.Send(ws, "ping"); err != nil {
		t.Fatal(err)
	}
	var back string
	if err := websocket.Message.Receive(ws, &back); err != nil || back != "ping" {
		t.Fatalf("echo on %s: %q %v", name, back, err)
	}
	return ws
}

// wnGet makes a request through red for host on a connection opened for
// conn, as a browser reusing a connection under one certificate does, with
// the session cookie if given; it returns the status and the body.
func wnGet(t *testing.T, client *http.Client, conn, host, path, cookie string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("GET", "https://"+conn+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	if cookie != "" {
		req.Header.Set("Cookie", lifeCookie+"="+cookie)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s on %s: %v", host, conn, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b)
}

// Proves SPEC §5 and §8 (plan step C3), end to end, with the real commands
// against the portals on loopback: a wildcard with two fixed names, one
// open and one link, and two random names, whose account is svc. svc maps
// a random name with `portal-blue map` and reaches its service through it,
// with no new certificate order; an unmapped random name, a name never
// provisioned and a deeper name each fail the handshake, the last two
// without reaching blue; a bystander's map is refused, and so is a map to a
// port another account's service listens on; a link made by svc on the
// link name works and a bystander's is refused; a request for one name of
// the certificate on another's connection gets 421; `unmap` closes an open
// WebSocket; a grant without the random name ends its mapping.
func TestWildcardNamesEndToEnd(t *testing.T) {
	lg := &blueLog{}
	// The machine's sockets and accounts, played: a connection blue makes to
	// a port is taken by the played listener there.
	k := &reqWorld{t: t}
	k.socks.Store(&[]blue.Socket{})
	accounts := "root:x:0:0:root:/root:/bin/sh\nsvc:x:" + strconv.Itoa(svcUID) + ":" + strconv.Itoa(svcUID) + "::/home/svc:/bin/sh\n" +
		"bystander:x:" + strconv.Itoa(bystanderUID) + ":" + strconv.Itoa(bystanderUID) + "::/home/b:/bin/sh\n"
	w, _ := startWildcardWorld(t, wnStatic, wnLabel, wnFixedOpen, "", lg, func(c *blue.Config) {
		c.AccountFile = func() ([]byte, error) { return []byte(accounts), nil }
		c.Sockets = k.sockets
		c.DialPort = k.dial
		c.ConfirmAfter = quickConfirm
		// The owners' pass, often, so that the world it sees is the one
		// played at each moment.
		c.OwnersEvery = 200 * time.Millisecond
	})
	defer func() {
		if t.Failed() {
			t.Logf("authority log:\n%s", authority.Log())
		}
	}()
	fixedPort := w.service.Listener.Addr().(*net.TCPAddr).Port

	// The random names' service, on a port whose block of four holds no
	// fixed name's port.
	var rsvc *httptest.Server
	for {
		rsvc = httptest.NewServer(randomService())
		p := rsvc.Listener.Addr().(*net.TCPAddr).Port
		if (fixedPort < p || fixedPort > p+3) && p+3 <= 65535 {
			break
		}
		rsvc.Close()
	}
	t.Cleanup(rsvc.Close)
	port := rsvc.Listener.Addr().(*net.TCPAddr).Port

	// The control socket, served by the handler `portal-blue run` serves it
	// with, for this portal; each command is run as the account played.
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(runDir, "control.sock")
	var playing atomic.Int64
	srv, err := control.Listen(control.Config{Path: socket, Handler: bluecmd.ControlHandler(w.blue),
		Caller: func(*net.UnixConn) (control.Caller, bool) { return control.Caller{UID: uint32(playing.Load())}, true }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	run := func(as int64, args ...string) (int, string, string) {
		t.Helper()
		playing.Store(as)
		var out, errs bytes.Buffer
		code := bluecmd.MainOptions(context.Background(), bluecmd.Options{}, append(args, "--socket", socket), strings.NewReader(""), &out, &errs)
		return code, out.String(), errs.String()
	}

	serial := w.adminNow() + 100
	w.push(w.wnGrant(serial, fixedPort, port, wnRandA, wnRandB))
	k.listening(listener("127.0.0.1", fixedPort, svcUID), listener("127.0.0.1", port, svcUID), listener("127.0.0.1", port+1, bystanderUID))
	testutil.Eventually(t, 60*time.Second, "blue to serve the two fixed names on the wildcard's certificate", func() bool {
		s := w.blue.Serving()
		return slices.Contains(s, mustName(t, wnFixedOpen)) && slices.Contains(s, mustName(t, wnFixedLink))
	})
	client := w.browser()
	defer client.CloseIdleConnections()
	if code, body := wnGet(t, client, wnFixedOpen, wnFixedOpen, "/", ""); code != 200 || !strings.Contains(body, "host="+wnFixedOpen) {
		t.Fatalf("the fixed open name: %d %q", code, body)
	}

	// What is closed. The unmapped random name reaches blue and is closed
	// there; the name never provisioned and the deeper name are closed by
	// red and never reach blue.
	refused := w.blue.RefusedHandshakes()
	// Proves SPEC §5: an unmapped random name is closed at the handshake.
	if _, err := w.servedLeafFor(wnRandA); err == nil {
		t.Fatal("the unmapped random name completed a handshake")
	}
	testutil.Eventually(t, 10*time.Second, "blue's gate to count the unmapped random name", func() bool {
		return w.blue.RefusedHandshakes() == refused+1
	})
	refused = w.blue.RefusedHandshakes()
	for _, n := range []string{"bcdefghijkmnpq23." + wnBase, "x." + wnRandA} {
		// Proves SPEC §8 (rule 5): a name never provisioned under the wildcard, and a deeper name, fail the handshake.
		if _, err := w.servedLeafFor(n); err == nil {
			t.Fatalf("%s completed a handshake", n)
		}
	}
	// Proves SPEC §8 (rule 5): red refuses them itself: they never reach blue's gate.
	if got := w.blue.RefusedHandshakes(); got != refused {
		t.Fatalf("blue's gate closed %d more handshakes: a name red should refuse reached blue", got-refused)
	}

	// Map, as a bystander and to another's port: refused.
	// Proves SPEC §8: a bystander's map is refused, and it is told only that it may not.
	if code, out, errs := run(bystanderUID, "map", wnRandA, strconv.Itoa(port)); code != 1 || out != "" || errs != wnMapNotAllowed {
		t.Fatalf("a bystander's map: exit %d, %q, %q", code, out, errs)
	}
	// Proves SPEC §8: a map to a port another account's service listens on is refused.
	if code, out, errs := run(svcUID, "map", wnRandA, strconv.Itoa(port+1)); code != 1 || out != "" || !strings.HasPrefix(errs, wnPortNotMine) {
		t.Fatalf("a map to another's port: exit %d, %q, %q", code, out, errs)
	}

	// Map, as the wildcard's account: served at once, with no new order.
	obtained := len(lg.records("certificate obtained"))
	wildAttempt := w.blue.Overview().Wildcard.LastAttempt
	// Proves SPEC §8: the wildcard's account maps a random name with `portal-blue map`, which prints the mapping and the standing warning.
	if code, out, errs := run(svcUID, "map", wnRandA, strconv.Itoa(port)); code != 0 || out != "mapped "+wnRandA+" to port "+strconv.Itoa(port)+"\n" || errs != wnWarning {
		t.Fatalf("map: exit %d, %q, %q", code, out, errs)
	}
	// Proves SPEC §5: the mapped random name reaches its service, on the wildcard's certificate.
	if code, body := wnGet(t, client, wnRandA, wnRandA, "/", ""); code != 200 || body != "random service at "+wnRandA {
		t.Fatalf("the mapped random name: %d %q", code, body)
	}
	if got, err := w.servedLeafFor(wnRandA); err != nil || !slices.Equal(got, []string{"*." + wnBase}) {
		t.Fatalf("the mapped random name was served %v (%v)", got, err)
	}
	// Proves SPEC §5: a mapping takes effect with no certificate ordered: the wildcard's covers it.
	if n := len(lg.records("certificate obtained")); n != obtained || w.blue.Overview().Wildcard.LastAttempt != wildAttempt {
		t.Fatalf("a certificate was ordered for the mapping: %d obtained, then %d", obtained, n)
	}
	// Proves SPEC §8: `portal-blue names` shows the mapping, with its port, as served.
	if code, out, _ := run(svcUID, "names"); code != 0 ||
		!regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(wnRandA)+`\s+open\s+`+strconv.Itoa(port)+`\s+yes\s`).MatchString(out) ||
		!regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(wnRandB)+`\s+open\s+-\s+no\s`).MatchString(out) {
		t.Fatalf("portal-blue names: exit %d:\n%s", code, out)
	}

	// Links on the fixed link name.
	// Proves SPEC §8: a bystander may not make a link on a fixed name under the wildcard.
	if code, out, errs := run(bystanderUID, "link", "new", wnFixedLink); code != 1 || out != "" || errs != wnLinkNotMine {
		t.Fatalf("a bystander's link: exit %d, %q, %q", code, out, errs)
	}
	code, out, errs := run(svcUID, "link", "new", wnFixedLink)
	m := regexp.MustCompile(`^https://` + regexp.QuoteMeta(wnFixedLink) + `/\.portalgun/link\?t=([A-Za-z0-9_-]{43})\n$`).FindStringSubmatch(out)
	if code != 0 || m == nil {
		t.Fatalf("link new by the wildcard's account: exit %d, %q, %q", code, out, errs)
	}
	if code, _ := wnGet(t, client, wnFixedLink, wnFixedLink, "/", ""); code != http.StatusUnauthorized {
		t.Fatalf("the link name without a session: %d", code)
	}
	cookie := wnConfirm(t, w, wnFixedLink, m[1])
	// Proves SPEC §8: the link made by the wildcard's account signs a visitor in, and the request reaches the service.
	if code, body := wnGet(t, client, wnFixedLink, wnFixedLink, "/after", cookie); code != 200 || !strings.Contains(body, "host="+wnFixedLink) {
		t.Fatalf("the link name with the session: %d %q", code, body)
	}

	// 421 between names of the certificate.
	for _, c := range []struct{ conn, host string }{
		// Proves SPEC §5: between two fixed names.
		{wnFixedOpen, wnFixedLink},
		// Proves SPEC §5: between a fixed and a mapped random name.
		{wnFixedOpen, wnRandA},
		// Proves SPEC §5: between a mapped random name and a fixed name.
		{wnRandA, wnFixedOpen},
		// Proves SPEC §5: between the fixed link name and a random name.
		{wnFixedLink, wnRandA},
	} {
		if code, _ := wnGet(t, client, c.conn, c.host, "/", ""); code != http.StatusMisdirectedRequest {
			t.Errorf("%s on %s's connection: %d; want 421", c.host, c.conn, code)
		}
	}

	// Proves SPEC §8: `unmap` closes an open WebSocket on the name at once.
	ws := wnOpenWS(t, wnRandA)
	if code, out, errs := run(svcUID, "unmap", wnRandA); code != 0 || out != "unmapped "+wnRandA+"\n" || errs != "" {
		t.Fatalf("unmap: exit %d, %q, %q", code, out, errs)
	}
	_ = ws.SetReadDeadline(time.Now().Add(20 * time.Second))
	var s string
	if err := websocket.Message.Receive(ws, &s); err == nil {
		t.Fatal("a message arrived on the unmapped name's WebSocket")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the unmapped name's WebSocket was not closed")
	}
	if _, err := w.servedLeafFor(wnRandA); err == nil {
		t.Fatal("the unmapped random name completed a handshake")
	}

	// Proves SPEC §8: a grant without the random name ends its mapping, and it is served no more.
	if code, out, errs := run(svcUID, "map", wnRandA, strconv.Itoa(port)); code != 0 {
		t.Fatalf("map again: exit %d, %q, %q", code, out, errs)
	}
	if code, body := wnGet(t, client, wnRandA, wnRandA, "/", ""); code != 200 {
		t.Fatalf("mapped again: %d %q", code, body)
	}
	serial++
	w.push(w.wnGrant(serial, fixedPort, port, wnRandB))
	testutil.Eventually(t, 30*time.Second, "the mapping ended by the grant", func() bool {
		for _, n := range w.blue.Overview().Names {
			if n.Name == wnRandA {
				return false
			}
		}
		_, err := w.servedLeafFor(wnRandA)
		return err != nil
	})
	if b, err := os.ReadFile(filepath.Join(w.blueDir.Path(), "mappings")); err != nil || strings.Contains(string(b), wnRandA) {
		t.Fatalf("the mappings file after the grant: %q %v", b, err)
	}
}

// wnConfirm shows a link's page and confirms it on host, as a browser would,
// and returns the session cookie's value.
func wnConfirm(t *testing.T, w *world, host, token string) string {
	t.Helper()
	c := w.browser()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer c.CloseIdleConnections()
	resp, err := c.Get("https://" + host + "/.portalgun/link?t=" + token)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	req, err := http.NewRequest("POST", "https://"+host+"/.portalgun/link", strings.NewReader("t="+token))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "null")
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the confirmation: %d", resp.StatusCode)
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == lifeCookie {
			return ck.Value
		}
	}
	t.Fatal("a confirmation without the session cookie")
	return ""
}
