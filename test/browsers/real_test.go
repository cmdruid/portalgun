//go:build realbrowsers

package browsers

import (
	"net"
	"os"
	"strings"
	"testing"
)

// realUsage says how to run TestRealBrowsers; the test prints it when it
// cannot run. No gate compiles this file: it needs the tag realbrowsers.
const realUsage = `TestRealBrowsers drives headless Chromium and Firefox against real machines. It is run by
test/smoke/real-links.sh, or by hand with:

  REAL_LINK_URL=<a fresh link's address>     REAL_LINK_ID=<its identifier>        (for Chromium)
  REAL_LINK_URL_2=<another fresh link>       REAL_LINK_ID_2=<its identifier>      (for Firefox)
  REAL_LINK_NAME=<the link name>             REAL_SIBLING_NAME=<an open name of the same zone>
  REAL_CA_ROOT=<a PEM file with the roots to trust>
  REAL_CONNECT_IP=<optional: an address both names are made to reach; empty, real DNS>
  go test -tags realbrowsers -count=1 -run TestRealBrowsers ./test/browsers/

A link has one use, so each browser needs a link of its own. Both names must be served by portal-hello.`

// realEnv reads a variable the test needs, or fails with how to run it.
func realEnv(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Fatalf("%s is not set.\n%s", name, realUsage)
	}
	return v
}

// TestRealBrowsers runs the walk of walk_test.go, once in each browser,
// against real machines whose names, link and roots come from the
// environment. It proves, on real machines, what TestBrowserHello proves on
// loopback.
func TestRealBrowsers(t *testing.T) {
	if os.Getenv("REAL_LINK_URL") == "" {
		t.Fatalf("REAL_LINK_URL is not set.\n%s", realUsage)
	}
	linkName, siblingName := realEnv(t, "REAL_LINK_NAME"), realEnv(t, "REAL_SIBLING_NAME")
	rootFile := realEnv(t, "REAL_CA_ROOT")
	roots, err := os.ReadFile(rootFile)
	if err != nil {
		t.Fatalf("REAL_CA_ROOT: %v", err)
	}
	type visit struct{ address, id string }
	chromiumLink := visit{realEnv(t, "REAL_LINK_URL"), realEnv(t, "REAL_LINK_ID")}
	firefoxLink := visit{realEnv(t, "REAL_LINK_URL_2"), realEnv(t, "REAL_LINK_ID_2")}
	chromium, firefox := findChromium(t), findFirefox(t)

	// With an address, both names are made to reach it, as the loopback gate
	// maps its names; without, the proxy asks real DNS for each name. Either
	// way the browser may reach these two names and nothing else.
	target := ""
	if ip := strings.TrimSpace(os.Getenv("REAL_CONNECT_IP")); ip != "" {
		target = net.JoinHostPort(strings.Trim(ip, "[]"), "443")
	}
	p := startProxy(t, target, linkName, siblingName)
	_, proxyPort, _ := net.SplitHostPort(p.ln.Addr().String())

	run := func(name, bin string, v visit, start func(*testing.T, string, string, []byte) driven) {
		t.Run(name, func(t *testing.T) {
			p.reset()
			t.Cleanup(func() {
				if t.Failed() {
					refused, connects := p.report()
					t.Logf("proxy refused: %q; CONNECTs: %v", refused, connects)
				}
			})
			b := start(t, bin, proxyPort, roots)
			t.Cleanup(b.Close)
			walkLink(t, b, v.address, linkName, siblingName, v.id)
		})
	}
	run("chromium", chromium, chromiumLink, startChromiumTrusting)
	run("firefox", firefox, firefoxLink, startFirefoxTrusting)
}
