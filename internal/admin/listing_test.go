package admin

import (
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Proves SPEC §6 ("Proposed for phase N"), N-39: `list` prints one line for each portal with fixed fields, "-" for an empty one, the destination as one token and the counts of keys and links the registry holds.
func TestListShowsCounts(t *testing.T) {
	f := credFixture(t)
	f.must(0, "key", "generate", "k.example.test")
	f.must(0, "key", "generate", "k.example.test")
	f.must(0, "link", "generate", "l.example.test")
	want := "k.example.test b1 port:8081 restricted GET,POST:/api/v1 1048576 active - keys 2 links 0\n" +
		"l.example.test b1 port:8082 restricted - - active - keys 0 links 1\n"
	if got := f.must(0, "list").out; got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// Proves SPEC §6 ("Proposed for phase N"), V-15: `status` shows a socket's whole path and a portal's whole name, which are not cut at 200 characters, the words of a served line separated by ", ", and, for a restricted portal that leads to a port, the line that any local account can reach the port.
func TestStatusServedWholeAndPortLine(t *testing.T) {
	w := newWorld(t)
	w.activeProtected("k.example.test", "b1", "--route", "GET:/", "8081")
	long := "/" + strings.Repeat("a", 120) + "/" + strings.Repeat("b", 120) + ".sock"
	if len(long) <= 200 || !grant.ValidSocketPath(long) {
		t.Fatalf("test path: %d bytes", len(long))
	}
	w.refresh("b1", func(r *grant.Report) {
		r.Served = []grant.Served{
			{Name: "app.example.test", Socket: long, Path: "ok", Connect: "nothing listening"},
			{Name: "k.example.test", Port: 8081, Connect: "ok"},
		}
	})
	r := w.must(0, "status")
	for _, want := range []string{
		"machine b1: serves app.example.test: open, socket " + long + ", path ok, last connection nothing listening\n",
		"machine b1: serves k.example.test: restricted, port 8081, reachable by any local account, last connection ok\n",
		"machine b1: Any local account on that machine can reach this port directly, without a key or a link, and can take the port while the service is down; deploy/README.md shows how to give a TCP-only service a socket.\n",
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("missing %q in\n%s", want, r.out)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"), V-15: `open` of a restricted portal on a port says that any local account can reach the port, and `open` of a portal on a socket says that portal-blue must be given access to it; an open portal on a port says neither.
func TestOpenSaysWhatPortsAndSocketsMean(t *testing.T) {
	f := keyFixture(t)
	const port = "Any local account on that machine can reach this port directly, without a key or a link, and can take the port while the service is down; deploy/README.md shows how to give a TCP-only service a socket.\n"
	const sock = "portal-blue on that machine must reach this socket: give it access to that socket and to nothing else (deploy/README.md has the recipes). `portalgun status` shows why a socket is not served.\n"
	if r := f.must(0, "open", "b1", "8080", "--name", "p"); !strings.Contains(r.out, port) || strings.Contains(r.out, sock) {
		t.Errorf("port: %s", r.out)
	}
	if r := f.must(0, "open", "b1", "/run/s/s.sock", "--route", "GET:/", "--name", "s"); !strings.Contains(r.out, sock) || strings.Contains(r.out, port) {
		t.Errorf("socket: %s", r.out)
	}
	if r := f.must(0, "open", "b1", "8081", "--open", "--name", "o"); strings.Contains(r.out, port) || strings.Contains(r.out, sock) {
		t.Errorf("open port: %s", r.out)
	}
}
