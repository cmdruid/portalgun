package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// The names of the wildcard names test, under *.apps.example.test: a fixed
// name of mode open and one of mode link.
const (
	wnStatic    = "wildnames.example.test"
	wnLabel     = "apps"
	wnBase      = wnLabel + ".example.test"
	wnFixedOpen = "web." + wnBase
	wnFixedLink = "wiki." + wnBase
	wnMore      = "more." + wnBase
)

// The line portal-blue prints when an account may not manage a portal's
// links, as the operator reads it.
const wnLinkNotMine = "portal-blue: this account may not manage links for that portal\n"

// wnGrant returns the envelope of a grant for the world's portal: its static
// name, the wildcard apps whose account is svc, and the two fixed names on
// fixedPort, with the fixed names given besides.
func (w *world) wnGrant(serial int64, fixedPort int, more ...string) []byte {
	w.t.Helper()
	now := w.adminNow()
	es := []grant.Entry{
		{Kind: grant.KindStatic, Name: wnStatic, Mode: grant.ModeOpen, Port: fixedPort},
		{Kind: grant.KindFixed, Name: wnFixedOpen, Mode: grant.ModeOpen, Port: fixedPort},
		{Kind: grant.KindFixed, Name: wnFixedLink, Mode: grant.ModeLink, Port: fixedPort, Generation: 1},
	}
	for _, n := range more {
		es = append(es, grant.Entry{Kind: grant.KindFixed, Name: n, Mode: grant.ModeOpen, Port: fixedPort})
	}
	slices.SortFunc(es, func(a, b grant.Entry) int { return strings.Compare(a.Name, b.Name) })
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
// open and one link, whose account is svc. A name under the wildcard that
// the grant does not hold, and a deeper name, each fail the handshake
// without reaching blue; a link made by svc on the link name works and a
// bystander's is refused; a request for one name of the certificate on
// another's connection gets 421, and each name reached on a connection
// reused for it; a grant without a fixed name serves it no more.
func TestWildcardNamesEndToEnd(t *testing.T) {
	lg := &blueLog{}
	// The machine's sockets and accounts, played: the played listener on a
	// port is the one blue's connection to it reaches.
	k := &playedKernel{}
	k.socks.Store(&[]playedSocket{})
	accounts := "root:x:0:0:root:/root:/bin/sh\nsvc:x:" + strconv.Itoa(svcUID) + ":" + strconv.Itoa(svcUID) + "::/home/svc:/bin/sh\n" +
		"bystander:x:" + strconv.Itoa(bystanderUID) + ":" + strconv.Itoa(bystanderUID) + "::/home/b:/bin/sh\n"
	w, _ := startWildcardWorld(t, wnStatic, wnLabel, wnFixedOpen, "", lg, func(c *blue.Config) {
		c.AccountFile = func() ([]byte, error) { return []byte(accounts), nil }
		c.PeerOf = k.peerOf
		c.ConfirmAfter = quickConfirm
	})
	defer func() {
		if t.Failed() {
			t.Logf("authority log:\n%s", authority.Log())
		}
	}()
	fixedPort := w.service.Listener.Addr().(*net.TCPAddr).Port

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
		code := bluecmd.MainOptions(context.Background(), bluecmd.Options{}, append(args, "--control", socket), strings.NewReader(""), &out, &errs)
		return code, out.String(), errs.String()
	}

	serial := w.adminNow() + 100
	w.push(w.wnGrant(serial, fixedPort, wnMore))
	k.listening(listener("127.0.0.1", fixedPort, svcUID))
	testutil.Eventually(t, 60*time.Second, "blue to serve the fixed names on the wildcard's certificate", func() bool {
		s := w.blue.Serving()
		return slices.Contains(s, mustName(t, wnFixedOpen)) && slices.Contains(s, mustName(t, wnFixedLink)) && slices.Contains(s, mustName(t, wnMore))
	})
	client := w.browser()
	defer client.CloseIdleConnections()
	if code, body := wnGet(t, client, wnFixedOpen, wnFixedOpen, "/", ""); code != 200 || !strings.Contains(body, "host="+wnFixedOpen) {
		t.Fatalf("the fixed open name: %d %q", code, body)
	}
	if got, err := w.servedLeafFor(wnFixedOpen); err != nil || !slices.Equal(got, []string{"*." + wnBase}) {
		t.Fatalf("the fixed name was served %v (%v)", got, err)
	}

	// What is closed: a name never provisioned and a deeper name are closed
	// by red and never reach blue.
	refused := w.blue.RefusedHandshakes()
	for _, n := range []string{"bcdefghijkmnpq23." + wnBase, "x." + wnFixedOpen} {
		// Proves SPEC §8 (rule 5): a name never provisioned under the wildcard, and a deeper name, fail the handshake.
		if _, err := w.servedLeafFor(n); err == nil {
			t.Fatalf("%s completed a handshake", n)
		}
	}
	// Proves SPEC §8 (rule 5): red refuses them itself: they never reach blue's gate.
	if got := w.blue.RefusedHandshakes(); got != refused {
		t.Fatalf("blue's gate closed %d more handshakes: a name red should refuse reached blue", got-refused)
	}
	// Proves SPEC §8: `portal-blue portals` shows the fixed names, with their port, as served.
	if code, out, _ := run(svcUID, "portals"); code != 0 ||
		!regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(wnFixedOpen)+`\s+public\s+`+strconv.Itoa(fixedPort)+`\s+yes\s`).MatchString(out) {
		t.Fatalf("portal-blue portals: exit %d:\n%s", code, out)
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
		// Proves SPEC §5: between the fixed link name and an open one.
		{wnFixedLink, wnMore},
	} {
		if code, _ := wnGet(t, client, c.conn, c.host, "/", ""); code != http.StatusMisdirectedRequest {
			t.Errorf("%s on %s's connection: %d; want 421", c.host, c.conn, code)
		}
	}
	// Proves SPEC §5: a request for the connection's own name goes through on a connection reused for it.
	for range 2 {
		if code, body := wnGet(t, client, wnMore, wnMore, "/", ""); code != 200 || !strings.Contains(body, "host="+wnMore) {
			t.Fatalf("the name on its own connection: %d %q", code, body)
		}
	}

	// Proves SPEC §8: a grant without a fixed name serves it no more.
	serial++
	w.push(w.wnGrant(serial, fixedPort))
	testutil.Eventually(t, 30*time.Second, "the dropped name to be served no more", func() bool {
		_, err := w.servedLeafFor(wnMore)
		return err != nil
	})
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
