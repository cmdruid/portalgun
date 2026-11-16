//go:build browsers

package browsers

import (
	"fmt"
	"net"
	"net/http/httptest"
	"testing"

	"github.com/cmdruid/portalgun/internal/hello"
)

// Proves SPEC §13: the walk the operator runs against real machines works
// in a real browser on loopback: a link followed and pressed, the service
// reached with a session, and a page on a sibling name unable to use that
// session through a WebSocket, a credentialed fetch or a frame, with the
// service counting that none of the attack's requests arrived. The service
// behind both names is portal-hello's own handler.
func TestBrowserHello(t *testing.T) {
	t.Skip("phase N: waits for portalgun key/link (N5c)")
	chromium, firefox := findChromium(t), findFirefox(t)

	// Each name leads to a service of its own, as on two real machines'
	// ports; the gate name, which the world adds as well, leads to the
	// sibling's.
	linkService, siblingService := httptest.NewServer(hello.Handler()), httptest.NewServer(hello.Handler())
	t.Cleanup(linkService.Close)
	t.Cleanup(siblingService.Close)
	port := func(s *httptest.Server) string { return fmt.Sprint(s.Listener.Addr().(*net.TCPAddr).Port) }
	w := startWorldWith(t, realConfirm, worldOptions{
		ports: map[string]string{
			linkGateName: port(linkService),
			siblingName:  port(siblingService),
			gateName:     port(siblingService),
		},
		ready: "/echo",
	})
	p := startProxy(t, fmt.Sprintf("127.0.0.1:%d", tlsPort), linkGateName, siblingName)
	_, proxyPort, _ := net.SplitHostPort(p.ln.Addr().String())

	run := func(name, bin string, start func(*testing.T, string, string) driven) {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("portal-red log:\n%s\nportal-blue log:\n%s", tail(w.redLog.String(), 4000), tail(w.blueLog.String(), 4000))
				}
			})
			address, id := w.linkNew(t)
			b := start(t, bin, proxyPort)
			t.Cleanup(b.Close)
			walkLink(t, b, address, linkGateName, siblingName, id)
		})
	}
	run("chromium", chromium, startChromium)
	run("firefox", firefox, startFirefox)
}
