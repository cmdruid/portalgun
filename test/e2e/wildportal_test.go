package e2e

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

const sitesBase = "sites.example.test"

// madeUp returns a name under the label that nobody registered.
func madeUp(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "x" + hex.EncodeToString(b) + "." + sitesBase
}

// h2Conn is one HTTP/2 connection to red, made for serverName.
type h2Conn struct {
	cc *http.ClientConn
}

func dialH2(t *testing.T, serverName string) *h2Conn {
	t.Helper()
	roots, err := authority.IssuerRoots()
	if err != nil {
		t.Fatal(err)
	}
	var protos http.Protocols
	protos.SetHTTP2(true) // HTTP/2 only: a connection that is not fails
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, redAddr())
		},
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		Protocols:       &protos,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cc, err := tr.NewClientConn(ctx, "https", serverName+":443")
	if err != nil {
		t.Fatalf("an HTTP/2 connection for %s: %v", serverName, err)
	}
	t.Cleanup(func() { cc.Close() })
	return &h2Conn{cc: cc}
}

// get asks for path with this Host on the connection.
func (h *h2Conn) get(t *testing.T, host, path string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("GET", "https://"+host+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	resp, err := h.cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("request for %s on the connection: %v", host, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// ended reports whether the connection has been closed under the client.
func ended(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal, by commands alone: `open --open --wildcard sites` prints the wildcard's records and is pending until `verify`; then every name one label under the label, registered or made up, reaches the one service with its Host intact over one wildcard certificate (P-C1, P-C2, P-C6, P-C9, P-C11).
func TestWildcardPortalEndToEnd(t *testing.T) {
	w := startCmdWorld(t, sitesBase)
	// Ports: one account runs everything here, so a socket of the test's
	// would be blue's own, which blue refuses; the machines are set up with
	// --allow-ports (phase P, D-1). The socket form is the same entry with
	// "socket" for "port" (internal/blue, internal/admin).
	w.addMachine("private", w.setUp("private", true))
	w.addMachine("other", w.setUp("other", true))
	sites, moved := newHostService(t, "notes"), newHostService(t, "moved")
	gate, elsewhere := newHostService(t, "gate"), newHostService(t, "elsewhere")
	w.openName("private", "gate", gate.port, "--restricted")
	w.openName("other", "elsewhere", elsewhere.port, "--open")

	out := w.must(0, "open", "private", sites.port, "--open", "--wildcard", "sites")
	value, _ := caaValue(out, sitesBase)
	if value == "" || !strings.Contains(out, "_acme-challenge."+sitesBase+". NS tunnel.example.test.") ||
		!strings.Contains(out, "Next: portalgun verify '*."+sitesBase+"'") {
		t.Fatalf("open --wildcard printed:\n%s", out)
	}
	// Proves SPEC §8 ("Proposed for phase P"): a pending wildcard portal is in no grant: red serves no name under it (P-C2).
	expectNothing(t, rawHello(t, "alpha."+sitesBase))
	w.dns.publish(sitesBase, value)
	w.must(0, "verify", "*."+sitesBase)

	testutil.Eventually(t, 120*time.Second, "a name under the label to be served", func() bool {
		code, _, _ := getOnce("alpha."+sitesBase, "/")
		return code == 200
	})
	testutil.Eventually(t, 90*time.Second, "the other portals to be served", func() bool {
		g, _, _ := getOnce("gate.example.test", "/")
		e, _, _ := getOnce("elsewhere.example.test", "/")
		return g == http.StatusUnauthorized && e == 200
	})

	// Two names, and one nobody registered, reach the one service with their Host.
	invented := madeUp(t)
	for _, name := range []string{"alpha." + sitesBase, "beta." + sitesBase, invented} {
		code, body, h := getOnce(name, "/page")
		if code != 200 || body != "notes saw host="+name+" path=/page" {
			t.Fatalf("%s: %d %q", name, code, body)
		}
		// Proves SPEC §6 ("Proposed for phase P"): blue sets no cookie of its own on a wildcard portal's answers (P-C10, "Cookies").
		if v := h.Values("Set-Cookie"); len(v) != 0 {
			t.Fatalf("%s: Set-Cookie %q", name, v)
		}
	}
	// Proves SPEC §6 ("Proposed for phase P"): neither the admin nor red knows a made-up name, which is served all the same (P-C6).
	if out := w.must(0, "list"); strings.Contains(out, invented) {
		t.Fatalf("list knows the made-up name:\n%s", out)
	}
	// Proves SPEC §6 ("Proposed for phase P"): /.portalgun/ on a wildcard portal is forwarded to the service untouched (P-C10).
	if code, body, _ := getOnce("alpha."+sitesBase, "/.portalgun/link"); code != 200 || body != "notes saw host=alpha."+sitesBase+" path=/.portalgun/link" {
		t.Fatalf("/.portalgun/ on a wildcard portal: %d %q", code, body)
	}

	// Proves SPEC §6 ("Proposed for phase P"): the label itself and a name two labels under it are names nobody holds: red closes them with nothing sent (P-C5).
	expectNothing(t, rawHello(t, sitesBase))
	expectNothing(t, rawHello(t, "a.b."+sitesBase))

	// Proves SPEC §6 ("Proposed for phase P"): one HTTP/2 connection made for one site serves its siblings with their own Host, with no 421; a Host of the machine's restricted portal on it is 421, and a connection made for the restricted portal cannot reach a site by Host (P-C10).
	h := dialH2(t, "alpha."+sitesBase)
	for _, name := range []string{"alpha." + sitesBase, "beta." + sitesBase, invented} {
		if code, body := h.get(t, name, "/"); code != 200 || body != "notes saw host="+name+" path=/" {
			t.Fatalf("on alpha's connection, Host %s: %d %q", name, code, body)
		}
	}
	heardSites, heardGate := sites.count(), gate.count()
	if code, _ := h.get(t, "gate.example.test", "/"); code != http.StatusMisdirectedRequest {
		t.Fatalf("the restricted portal's Host on a site's connection: %d, want 421", code)
	}
	if code, _ := h.get(t, "a.b."+sitesBase, "/"); code != http.StatusMisdirectedRequest {
		t.Fatalf("a name two labels under on a site's connection: %d, want 421", code)
	}
	g := dialH2(t, "gate.example.test")
	if code, _ := g.get(t, "beta."+sitesBase, "/"); code != http.StatusMisdirectedRequest {
		t.Fatalf("a site's Host on the restricted portal's connection: %d, want 421", code)
	}
	if code, _ := g.get(t, "gate.example.test", "/"); code != http.StatusUnauthorized {
		t.Fatalf("the restricted portal on its own connection: %d, want 401", code)
	}
	if sites.count() != heardSites || gate.count() != heardGate {
		t.Fatal("a misdirected request reached a service")
	}
	h.cc.Close()
	g.cc.Close()

	// Proves SPEC §6 ("Proposed for phase P"): status and list show the wildcard portal by its registry name (P-C12, P-C13).
	testutil.Eventually(t, 60*time.Second, "status to show the wildcard portal", func() bool {
		return strings.Contains(w.must(0, "status"), "machine private: serves *."+sitesBase+": open, port "+sites.port)
	})
	if out := w.must(0, "list"); !strings.Contains(out, "*."+sitesBase+" private port:"+sites.port+" open - - active - keys 0 links 0\n") {
		t.Fatalf("list:\n%s", out)
	}

	floodUnderLabel(t)

	// Proves SPEC §6 ("Proposed for phase P"): set --to moves every name under the label, and cuts each connection under it (P-C10, P-C14).
	held, err := tlsFrom("", "beta."+sitesBase)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	w.must(0, "set", "*."+sitesBase, "--to", moved.port)
	testutil.Eventually(t, 60*time.Second, "the connection under the label to be cut", func() bool { return ended(held) })
	for _, name := range []string{"alpha." + sitesBase, "beta." + sitesBase, madeUp(t)} {
		testutil.Eventually(t, 60*time.Second, name+" to reach the new service", func() bool {
			code, body, _ := getOnce(name, "/")
			return code == 200 && body == "moved saw host="+name+" path=/"
		})
	}

	// Proves SPEC §6 ("Proposed for phase P"): close ends every connection under the label, and red then serves no name under it (P-C2).
	held2, err := tlsFrom("", madeUp(t))
	if err != nil {
		t.Fatal(err)
	}
	defer held2.Close()
	w.must(0, "close", "*."+sitesBase)
	testutil.Eventually(t, 60*time.Second, "the connection under the label to end", func() bool { return ended(held2) })
	expectNothing(t, rawHello(t, "alpha."+sitesBase))
	if code, _, _ := getOnce("gate.example.test", "/"); code != http.StatusUnauthorized {
		t.Fatalf("the machine's other portal after close: %d", code)
	}
}

// floodUnderLabel opens connections to many made-up names under the label
// from several sources and holds them. Each source is held to 20 for the
// whole label and the label to 200 (SPEC §11), while the machine's other
// portal and another machine's portal keep answering.
//
// Proves SPEC §11 ("Proposed for phase P"): names under one wildcard portal count as one name: made-up names from one source stop at 20, from all at 200, and a flood of them leaves the machine's other portal and another machine's portal answering (P-C7).
func floodUnderLabel(t *testing.T) {
	t.Helper()
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	const sources, tries = 12, 23
	total := 0
	for i := range sources {
		src := fmt.Sprintf("127.0.0.%d", 10+i)
		got := 0
		for range tries {
			c, err := tlsFrom(src, madeUp(t))
			if err != nil {
				continue
			}
			held = append(held, c)
			got++
		}
		total += got
		switch {
		case got > 20:
			t.Fatalf("source %s held %d connections under the label, more than 20", src, got)
		case i == 0 && got != 20:
			t.Fatalf("the first source held %d connections under the label, want 20", got)
		case i >= 10 && got != 0:
			t.Fatalf("source %s held %d connections with the label full", src, got)
		}
	}
	if total > 200 {
		t.Fatalf("%d connections under the label, more than 200", total)
	}
	// The label is full for everyone, and for no one else.
	expectNothing(t, rawHello(t, madeUp(t)))
	if code, _, _ := getOnce("gate.example.test", "/"); code != http.StatusUnauthorized {
		t.Fatalf("the machine's other portal under the flood: %d", code)
	}
	if code, _, _ := getOnce("elsewhere.example.test", "/"); code != 200 {
		t.Fatalf("another machine's portal under the flood: %d", code)
	}
	for _, c := range held {
		c.Close()
	}
	held = nil
	testutil.Eventually(t, 30*time.Second, "the label to be served again once the flood ends", func() bool {
		code, _, _ := getOnce(madeUp(t), "/")
		return code == 200
	})
}
