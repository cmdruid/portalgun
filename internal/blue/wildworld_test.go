package blue

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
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

// wildWorld is a blue with played accounts and sockets (ownerWorld), holding
// the wildcard hive whose account is svc, with two fixed names on one
// WebSocket service that svc listens on.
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
	w.listen(w.fixedPort, ownerUID)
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

// waitAccepted waits until the grant in force has the fixture's last serial
// number.
func (w *wildWorld) waitAccepted() {
	w.t.Helper()
	testutil.Eventually(w.t, within, "the grant accepted", func() bool {
		g := w.blue.impl.inForce()
		return g != nil && g.Serial == w.serial
	})
}

// getOK fails the test unless GET / on name answers 200 "ok".
func (w *wildWorld) getOK(t *testing.T, name string) {
	t.Helper()
	if code, body := w.bodyOf(t, name); code != http.StatusOK || body != "ok" {
		t.Fatalf("%s: %d %q", name, code, body)
	}
}

// bodyOf is what GET / on name answers through blue.
func (w *wildWorld) bodyOf(t *testing.T, name string) (int, string) {
	t.Helper()
	rc := w.rawTo(t, name)
	rc.write(request("GET", name, "/", ""))
	resp, body := rc.response("GET")
	return resp.StatusCode, body
}

// refusedAsNotOwners fails the test unless GET / on name is refused with
// blue's fixed 502, and logged under the owner's rule with reason.
func (w *wildWorld) refusedAsNotOwners(t *testing.T, name, reason string) {
	t.Helper()
	if code, body := w.bodyOf(t, name); code != http.StatusBadGateway || body != bodyBadGateway {
		t.Fatalf("%s: %d %q; want blue's 502", name, code, body)
	}
	if !slices.ContainsFunc(w.log.all(), func(l string) bool {
		return strings.Contains(l, "its connection was not accepted by the name's account") && strings.Contains(l, name) && strings.Contains(l, reason)
	}) {
		t.Fatalf("%s: the log does not say %q: %q", name, reason, w.log.all())
	}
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

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"): the
// owner of a port is the account whose process accepts blue's own connection
// to 127.0.0.1 on it: a bystander listening on another address of a port
// (127.0.0.2, ::1, 0.0.0.0 beside the owner's 127.0.0.1) does not refuse a
// request.
func TestBystanderOnAnotherAddress(t *testing.T) {
	w := startWild(t, nil)
	more := append([]playedSocket{}, *w.socks.Load()...)
	more = append(more, listening("127.0.0.2", w.fixedPort, otherUID), listening("::1", w.fixedPort, otherUID), listening("0.0.0.0", w.fixedPort, otherUID))
	w.socks.Store(&more)
	w.getOK(t, fixedOpen)
	if raised(w.log, alarmOwner, ownerWordTaken+" "+fixedOpen) != 0 {
		t.Fatalf("an alarm for a bystander: %q", w.log.all())
	}
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"):
// each request to a name with an owner is judged on its own connection: one
// whose connection another account accepted is refused with a fixed 502, and
// raises "owner taken <name>" once however many are refused; the name stays
// served; when the owner accepts again the name is served again. A kernel
// that cannot be asked refuses each request and raises "owner unknown";
// nothing ends.
func TestOwnerCheckedAtEachConnection(t *testing.T) {
	w := startWild(t, nil)
	w.getOK(t, fixedOpen)
	// Another account accepts on the fixed names' port.
	w.listen(w.fixedPort, otherUID)
	for range 2 {
		w.refusedAsNotOwners(t, fixedOpen, ownedReasonNotYours)
	}
	if !w.servingIs(fixedOpen, fixedLink) {
		t.Fatalf("a name ended or held by what the kernel shows: %v", w.blue.Serving())
	}
	if raised(w.log, alarmOwner, ownerWordTaken+" "+fixedOpen) != 1 {
		t.Fatalf("the alarm for %s: %q", fixedOpen, w.log.all())
	}
	// The owner back: served again.
	w.listen(w.fixedPort, ownerUID)
	w.getOK(t, fixedOpen)
	// The kernel cannot be asked: refused, nothing ends.
	w.fail.Store(true)
	w.refusedAsNotOwners(t, fixedOpen, ownedReasonUnasked)
	if raised(w.log, alarmOwner, ownerWordUnknown) != 1 {
		t.Fatalf("the alarm for unknown owners: %q", w.log.all())
	}
	if !w.servingIs(fixedOpen, fixedLink) {
		t.Fatalf("the kernel unasked: %v", w.blue.Serving())
	}
	w.fail.Store(false)
	w.getOK(t, fixedOpen)
	// A name with no owner is not judged.
	w.fail.Store(true)
	defer w.fail.Store(false)
	g := wildGrant(w.fixedPort)
	g.Entries = append(g.Entries, static("plain.example.test", grant.ModeOpen, w.fixedPort))
	w.sendWild(g)
	w.waitAccepted()
	w.getOK(t, "plain.example.test")
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"):
// a connection not yet accepted is waited for, with nothing sent: accepted
// after a few questions, the request is served; never accepted within the
// second, the request is refused as not accepted in time, never as another
// account's.
func TestUnacceptedConnection(t *testing.T) {
	w := startWild(t, nil)
	w.unaccepted.Store(3)
	w.getOK(t, fixedOpen)
	w.unaccepted.Store(1000)
	w.refusedAsNotOwners(t, fixedOpen, ownedReasonUnaccepted)
	if raised(w.log, alarmOwner, ownerWordTaken+" "+fixedOpen) != 0 {
		t.Fatalf("an alarm of a port taken: %q", w.log.all())
	}
	w.unaccepted.Store(0)
	w.getOK(t, fixedOpen)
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
