package blue

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
)

// The names of the wildcard tests, under the wildcard *.hive.example.test:
// a fixed name of mode open and one of mode link.
const (
	fixedOpen = "grafana.hive.example.test"
	fixedLink = "wiki.hive.example.test"
)

var svcAccount = grant.Account{Name: "svc", UID: ownerUID}

// wildGrant is a grant with the wildcard hive, whose account is svc, and two
// fixed names on fixedPort.
func wildGrant(fixedPort int) *grant.Grant {
	return &grant.Grant{
		Wildcard: "hive", WildcardAccount: &svcAccount,
		Entries: []grant.Entry{
			fixedEntry(fixedOpen, fixedPort),
			{Kind: grant.KindFixed, Name: fixedLink, Mode: grant.ModeLink, Port: fixedPort, Generation: 1},
		},
	}
}

// wildWorld is a blue with played accounts (ownerWorld), holding the
// wildcard hive whose account is svc, with two fixed names on one WebSocket
// service.
type wildWorld struct {
	*ownerWorld
	fixedSvc  *wsService
	fixedPort int
}

func startWild(t *testing.T, more func(*fixtureOpts)) *wildWorld {
	t.Helper()
	w := &wildWorld{fixedSvc: newWSService()}
	fsrv := httptest.NewServer(w.fixedSvc)
	t.Cleanup(fsrv.Close)
	w.fixedPort = servicePort(t, fsrv)
	w.ownerWorld = startOwners(t, more)
	w.sendWild(wildGrant(w.fixedPort))
	w.waitServing(fixedOpen, fixedLink)
	return w
}

// sendWild signs g, with the fixture's next serial number, and sends it.
func (w *wildWorld) sendWild(g *grant.Grant) {
	w.t.Helper()
	w.serial++
	w.sendEnvelope(grantFor(w.t, w.admin, w.keys.Portal, w.serial, g.Entries, func(x *grant.Grant) {
		x.Wildcard, x.WildcardAccount = g.Wildcard, g.WildcardAccount
	}))
}

// openedOn is what a test holds open on one name: a WebSocket and a
// streamed answer, each on a connection of its own.
type openedOn struct {
	ws  *websocket.Conn
	st  *stream
	svc *wsService
}

// openOn opens a WebSocket and a streamed answer on name, served by svc.
func (w *wildWorld) openOn(t *testing.T, name string, svc *wsService) openedOn {
	t.Helper()
	ws := w.openWS(t, name)
	wsEchoes(t, ws)
	rc := w.rawTo(t, name)
	rc.write(request("GET", name, "/hold", ""))
	resp, err := http.ReadResponse(rc.br, &http.Request{Method: "GET"})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the streamed answer did not begin: %v", err)
	}
	select {
	case <-svc.held:
	case <-time.After(within):
		t.Fatal("the service does not hold the request")
	}
	return openedOn{ws: ws, st: &stream{rc: rc, resp: resp}, svc: svc}
}

// closedNow fails the test unless both are closed by blue.
func (o openedOn) closedNow(t *testing.T) {
	t.Helper()
	wsClosed(t, o.ws)
	_, err := io.Copy(io.Discard, o.st.resp.Body)
	if err != nil && isTimeout(err) {
		t.Fatalf("the streamed answer was not ended within %v", within)
	}
	select {
	case <-o.svc.ended:
	case <-time.After(within):
		t.Fatal("the service's request did not end")
	}
}

// Proves SPEC §8: a grant that drops a fixed name closes at once an open
// WebSocket and a streamed answer on it, and leaves another fixed name's
// connections alone.
func TestGrantDropsFixedNameClosesConnections(t *testing.T) {
	w := startWild(t, nil)
	const kept = "metrics.hive.example.test"
	g := wildGrant(w.fixedPort)
	g.Entries = append(g.Entries, fixedEntry(kept, w.fixedPort))
	w.sendWild(g)
	w.waitServing(fixedOpen, kept, fixedLink)
	a := w.openOn(t, fixedOpen, w.fixedSvc)
	b := w.openWS(t, kept)
	wsEchoes(t, b)
	g.Entries = g.Entries[1:]
	w.sendWild(g)
	a.closedNow(t)
	wsEchoes(t, b)
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"): a stream already open was checked when it opened, and is closed when a grant changes its name's account, as when its port or mode changes.
func TestOwnerChangeClosesConnections(t *testing.T) {
	w := startWild(t, nil)
	fx := w.openOn(t, fixedOpen, w.fixedSvc)
	g := wildGrant(w.fixedPort)
	g.WildcardAccount = &grant.Account{Name: "other", UID: otherUID}
	w.sendWild(g)
	fx.closedNow(t)
}

// Proves SPEC §8: the report carries each name served with its destination
// and owner, and the overview shows each fixed name with its port, as served.
func TestReportServedUnderWildcard(t *testing.T) {
	w := startWild(t, nil)
	r := w.waitReport("the names reported", func(r *grant.Report) bool { return len(r.Served) == 2 })
	var got []string
	for _, s := range r.Served {
		if s.Owner == nil || *s.Owner != ownerUID {
			t.Fatalf("served %+v without the wildcard's owner", s)
		}
		got = append(got, s.Name+":"+itoa(s.To.Port))
	}
	want := []string{fixedOpen + ":" + itoa(w.fixedPort), fixedLink + ":" + itoa(w.fixedPort)}
	if !slices.Equal(got, want) {
		t.Fatalf("served %v; want %v", got, want)
	}
	if _, err := r.Marshal(); err != nil {
		t.Fatalf("the report is not valid: %v", err)
	}
	o := w.blue.Overview()
	if len(o.Names) != 2 {
		t.Fatalf("overview names: %+v", o.Names)
	}
	for _, n := range o.Names {
		if !n.Served || n.Port != w.fixedPort || n.CertificateExpires == 0 {
			t.Fatalf("a fixed name: %+v", n)
		}
	}
}

// Proves SPEC §5: a request for one name on another's connection under the
// same certificate is answered 421, between two fixed names, and for a name
// under the wildcard that the grant does not hold.
func TestMisdirectedUnderWildcard(t *testing.T) {
	w := startWild(t, nil)
	for _, tc := range []struct{ conn, host string }{
		// Proves SPEC §5: two fixed names.
		{fixedOpen, fixedLink},
		{fixedLink, fixedOpen},
		// Proves SPEC §5: a fixed name's connection, a name under the wildcard that the grant does not hold.
		{fixedOpen, "other.hive.example.test"},
	} {
		rc := w.rawTo(t, tc.conn)
		rc.write(request("GET", tc.host, "/", ""))
		resp, body := rc.response("GET")
		if resp.StatusCode != http.StatusMisdirectedRequest || body != bodyMisdirected {
			t.Errorf("%s on %s: %d %q", tc.host, tc.conn, resp.StatusCode, body)
		}
	}
}

// Proves SPEC §5: a name under the wildcard that the grant does not hold
// gets no handshake: it is closed with nothing sent.
func TestUnheldNameUnderWildcardRefused(t *testing.T) {
	w := startWild(t, nil)
	n := "other.hive.example.test"
	tc, err := w.dialTLS(ctxWithin(t), n)
	if err == nil {
		tc.Close()
		t.Fatalf("the handshake for %s completed", n)
	}
	if !isSilentRefusal(err) {
		t.Fatalf("the handshake for %s: %v; want a silent close", n, err)
	}
}

// Proves SPEC §8: a fixed name of mode link is served, and its account,
// for who may make its links, is the wildcard's: that account may make a
// link and a bystander may not; the link signs a visitor in.
func TestFixedLinkName(t *testing.T) {
	w := startWild(t, nil)
	n := mustName(t, fixedLink)
	m, err := w.blue.NewLink(ownerUID, n, link.DefaultOptions())
	if err != nil {
		t.Fatalf("the wildcard's account: %v", err)
	}
	if _, err := w.blue.NewLink(otherUID, n, link.DefaultOptions()); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("a bystander: %v", err)
	}
	tok := m.URL[len(m.URL)-link.SecretLen:]
	w.showPage(t, fixedLink, tok)
	cookie := w.confirm(t, fixedLink, tok)
	if code := w.statusWith(t, fixedLink, "/", cookie); code != http.StatusOK {
		t.Fatalf("with the session: %d", code)
	}
	if code := w.statusWith(t, fixedLink, "/"); code == http.StatusOK {
		t.Fatal("without a session the service was reached")
	}
}
