package blue

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// withRoute returns a function for entriesWith that gives an entry route r
// (nil for none) and keeps it.
func withRoute(r *grant.Route) func(*grant.Entry) bool {
	return func(e *grant.Entry) bool { e.Route = r; return true }
}

// Proves SPEC §6 ("Proposed for phase P"): a grant that changes only a
// name's route closes every connection of that name, a WebSocket upgraded
// before the route was added and a streamed answer included, and a new
// connection is bound by the new route; a route change of another name
// leaves this name's connections open (P-B9).
// Proves SPEC §6 ("Proposed for phase P"): a route change keeps the name's
// sessions, its links and its keys (P-B10).
func TestRouteChangeCutsConnections(t *testing.T) {
	w := startLife(t, nil)
	app := mustName(t, linkHost)
	_, unused := w.makeLink(t, linkHost, link.DefaultOptions())
	usedLink, used := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, used)
	k := w.makeKey(t, linkHost, 0)
	o := w.open(t, linkHost, cookie)
	w.waitReport("one session", func(rep *grant.Report) bool {
		u, ok := useOf(rep, usedLink.ID)
		return ok && u.Sessions == 1
	})

	// Another name's route changes: this name's connections stay.
	before := w.sweptCount(linkHost)
	w.entries = entriesWith(w.entries, linkHostB, withRoute(&grant.Route{Path: "/", Methods: []string{"GET"}}))
	w.sendAccepted(t, w.entries, nil)
	wsEchoes(t, o.ws)
	if n := w.sweptCount(linkHost); n != before {
		t.Fatalf("%d connections of a name whose entry did not change were closed", n-before)
	}

	// This name gains a route: its WebSocket and its streamed answer end.
	w.entries = entriesWith(w.entries, linkHost, withRoute(&grant.Route{Path: "/", Methods: []string{"GET"}}))
	w.sendAccepted(t, w.entries, nil)
	wsClosedBySweep(t, w.fixture, o.ws, linkHost, before)
	o.st.closed(t, w)
	testutil.Eventually(t, within, "both connections swept", func() bool { return w.sweptCount(linkHost) >= before+2 })

	if linkOK, sessOK := w.linkLives(t, app, unused, cookie); !linkOK || !sessOK {
		t.Fatalf("after the route change: link usable %v, session live %v", linkOK, sessOK)
	}
	if logged(w.log, "sessions ended") {
		t.Fatal("a route change ended sessions")
	}
	if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusOK {
		t.Fatalf("the session on the route: %d", s)
	}
	if res, _ := get(t, w.client(linkHost, false), "https://"+linkHost+"/", bearerHeader(k.Key)); res.StatusCode != http.StatusOK {
		t.Fatalf("the key on the route: %d", res.StatusCode)
	}
	if s := w.statusWith(t, linkHost, "/ws", cookie); s != http.StatusNotFound {
		t.Fatalf("a path outside the new route: %d", s)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a grant that changes a name's
// destination ends its sessions and keeps its links usable, and its keys
// reach the new destination (P-B10).
func TestDestinationChangeKeepsKeys(t *testing.T) {
	w := startLife(t, nil)
	app := mustName(t, linkHost)
	newSvc := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(rw, "the new service")
	}))
	t.Cleanup(newSvc.Close)
	_, unused := w.makeLink(t, linkHost, link.DefaultOptions())
	_, used := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, used)
	k := w.makeKey(t, linkHost, 0)
	ws := w.openWSWith(t, linkHost, cookie)

	before := w.sweptCount(linkHost)
	w.entries = entriesWith(w.entries, linkHost, func(e *grant.Entry) bool { e.Port = servicePort(t, newSvc); return true })
	w.sendAccepted(t, w.entries, nil)
	wsClosedBySweep(t, w.fixture, ws, linkHost, before)
	if linkOK, sessOK := w.linkLives(t, app, unused, cookie); !linkOK || sessOK {
		t.Fatalf("after the destination change: link usable %v, session live %v", linkOK, sessOK)
	}
	res, body := get(t, w.client(linkHost, false), "https://"+linkHost+"/", bearerHeader(k.Key))
	if res.StatusCode != http.StatusOK || body != "the new service" {
		t.Fatalf("the key after the destination change: %d %q", res.StatusCode, body)
	}
}
