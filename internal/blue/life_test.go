package blue

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// In these tests app.example.test (linkHost) is a link name owned by svc
// (1001), b.example.test (linkHostB) a link name owned by other (1002), and
// www.example.test (openHost) an open name, all on one service that echoes
// WebSocket messages at /ws and holds a streamed answer at /hold.
const (
	linkHostB = "b.example.test"
	otherUID  = 1002
	bystander = 1003
)

// lifeWorld is a blue portal serving the three names, with an alarm sink,
// its alarm's conditions looked at every few milliseconds, and the periodic
// pass over the links every few milliseconds.
type lifeWorld struct {
	*fixture
	svc      *wsService
	drip     *dripService
	accounts atomic.Pointer[string]
	sink     *alarmSink
	entries  []grant.Entry
}

func startLife(t *testing.T, more func(*fixtureOpts)) *lifeWorld {
	t.Helper()
	w := &lifeWorld{svc: newWSService(), sink: newSink(false)}
	w.svc.held, w.svc.ended = make(chan struct{}, 64), make(chan struct{}, 64)
	p := passwdSample
	w.accounts.Store(&p)
	w.drip = newDripService(w.svc)
	srv := httptest.NewServer(w.drip)
	t.Cleanup(srv.Close)
	// The other account's name has a port of its own (one destination, one
	// owner), served by the same service.
	srvB := httptest.NewServer(w.drip)
	t.Cleanup(srvB.Close)
	port, portB := servicePort(t, srv), servicePort(t, srvB)
	o := fixtureOpts{config: func(c *Config) {
		c.UID = func() uint32 { return selfUID }
		c.AccountFile = func() ([]byte, error) { return []byte(*w.accounts.Load()), nil }
		withAlarm(w.sink)(c)
		c.ReportSoon = 10 * time.Millisecond
		c.LinksEvery = 10 * time.Millisecond
		// The services run in this test's account; the grant gives them to
		// svc and other.
		c.Sockets = ownedPorts(map[int]uint32{port: ownerUID, portB: otherUID})
	}}
	if more != nil {
		more(&o)
	}
	w.fixture = startFixture(t, o)
	a := static(linkHost, grant.ModeLink, port)
	a.Account = &grant.Account{Name: "svc", UID: ownerUID}
	b := static(linkHostB, grant.ModeLink, portB)
	b.Account = &grant.Account{Name: "other", UID: otherUID}
	w.entries = []grant.Entry{a, b, static(openHost, grant.ModeOpen, port)}
	w.sendGrant(w.entries...)
	w.waitServing(linkHost, linkHostB, openHost)
	return w
}

// also adds o's changes to the configuration after those already set.
func also(more func(*Config)) func(*fixtureOpts) {
	return func(o *fixtureOpts) {
		prev := o.config
		o.config = func(c *Config) { prev(c); more(c) }
	}
}

// makeLink makes a link of host with o as blue's own account, and returns it
// and its token.
func (f *fixture) makeLink(t *testing.T, host string, o link.Options) (LinkMade, string) {
	t.Helper()
	m, err := f.blue.NewLink(selfUID, mustName(t, host), o)
	if err != nil {
		t.Fatal(err)
	}
	return m, m.URL[len(m.URL)-link.SecretLen:]
}

// rawTo is a browser's HTTP/1.1 connection to host through red.
func (f *fixture) rawTo(t *testing.T, host string) *rawConn {
	t.Helper()
	tc, err := f.dialTLS(ctxWithin(t), host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tc.Close() })
	_ = tc.SetDeadline(time.Now().Add(within))
	return &rawConn{t: t, tc: tc, br: bufio.NewReader(tc)}
}

// browserPostFields are the fetch headers a browser sends with a form
// posted from the name's own page under the confirmation page's policy
// (SPEC §6: "Under that policy both browsers send the confirmation with
// Origin: null", and Sec-Fetch-Site: same-origin), in HTTP/2's spelling.
func browserPostFields() [][2]string {
	return [][2]string{{"sec-fetch-site", "same-origin"}, {"sec-fetch-mode", "navigate"}, {"sec-fetch-dest", "document"}, {"origin", "null"}}
}

// browserPost returns the same fetch headers as a header.
func browserPost() http.Header {
	h := http.Header{}
	for _, f := range browserPostFields() {
		h.Add(f[0], f[1])
	}
	return h
}

// request is an HTTP/1.1 request written out, with one Cookie line for each
// of cookies (each a session cookie's value) and body as a form. A method
// other than GET and HEAD carries what a browser sends with a form posted
// from the name's own page (browserPostFields).
func request(method, host, path, body string, cookies ...string) string {
	s := method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\n"
	if method != "GET" && method != "HEAD" {
		for _, f := range browserPostFields() {
			s += f[0] + ": " + f[1] + "\r\n"
		}
	}
	for _, c := range cookies {
		s += "Cookie: " + link.CookieName + "=" + c + "\r\n"
	}
	if body != "" {
		s += "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n"
	}
	return s + "\r\n" + body
}

// sessionCookie returns the value of the one session cookie resp sets.
func sessionCookie(t *testing.T, resp *http.Response) string {
	t.Helper()
	cs := resp.Cookies()
	if len(cs) != 1 || cs[0].Name != link.CookieName || len(cs[0].Value) != link.SecretLen {
		t.Fatalf("%d: not one session cookie", resp.StatusCode)
	}
	return cs[0].Value
}

// showPage opens token's link on host, on a connection of its own, as a
// browser does before its visitor presses the button: a confirmation counts
// only once its page has been served (SPEC §6).
func (f *fixture) showPage(t *testing.T, host, token string) {
	t.Helper()
	if st := f.statusWith(t, host, link.Path+"?t="+token); st != http.StatusOK {
		t.Fatalf("the confirmation page: %d", st)
	}
}

// confirm confirms token on host in a browser with no session, once its
// page has been shown, and returns the session cookie's value.
func (f *fixture) confirm(t *testing.T, host, token string) string {
	t.Helper()
	f.showPage(t, host, token)
	rc := f.rawTo(t, host)
	rc.write(request("POST", host, link.Path, "t="+token))
	resp, _ := rc.response("POST")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirm: %d", resp.StatusCode)
	}
	return sessionCookie(t, resp)
}

// statusWith is the status of GET path on host, on a new connection, with
// the session cookies given.
func (f *fixture) statusWith(t *testing.T, host, path string, cookies ...string) int {
	t.Helper()
	rc := f.rawTo(t, host)
	rc.write(request("GET", host, path, "", cookies...))
	resp, _ := rc.response("GET")
	return resp.StatusCode
}

// openWSWith opens a WebSocket to host's /ws with the session cookie and
// checks that it echoes.
func (f *fixture) openWSWith(t *testing.T, host, cookie string) *websocket.Conn {
	t.Helper()
	tc, err := f.dialTLS(ctxWithin(t), host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tc.Close() })
	cfg, err := websocket.NewConfig("wss://"+host+"/ws", "https://"+host)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Header = http.Header{"Cookie": {link.CookieName + "=" + cookie}}
	ws, err := websocket.NewClient(cfg, tc)
	if err != nil {
		t.Fatalf("upgrade with the session: %v", err)
	}
	wsEchoes(t, ws)
	return ws
}

// wsClosed fails the test unless ws is closed by blue within the package's
// deadline; nothing else closes it that soon (the idle limit is two
// minutes).
func wsClosed(t *testing.T, ws *websocket.Conn) {
	t.Helper()
	_ = ws.SetReadDeadline(time.Now().Add(within))
	var s string
	err := websocket.Message.Receive(ws, &s)
	if err == nil {
		t.Fatal("a message arrived on a WebSocket that should be closed")
	}
	if isTimeout(err) {
		t.Fatalf("the WebSocket was not closed within %v", within)
	}
}

// stream is a streamed answer in flight: the service has sent its header
// and holds the rest until its request ends.
type stream struct {
	rc   *rawConn
	resp *http.Response
}

// openStream starts GET /hold on host with the session cookie, on its own
// connection, and waits until the service holds it.
func (w *lifeWorld) openStream(t *testing.T, host, cookie string) *stream {
	t.Helper()
	rc := w.rawTo(t, host)
	rc.write(request("GET", host, "/hold", "", cookie))
	resp, err := http.ReadResponse(rc.br, &http.Request{Method: "GET"})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the streamed answer did not begin: %v", err)
	}
	select {
	case <-w.svc.held:
	case <-time.After(within):
		t.Fatal("the service does not hold the request")
	}
	return &stream{rc: rc, resp: resp}
}

// closed fails the test unless the streamed answer is cut off by blue
// within the deadline, and the service sees its request end.
func (s *stream) closed(t *testing.T, w *lifeWorld) {
	t.Helper()
	_, err := io.Copy(io.Discard, s.resp.Body)
	if err != nil && isTimeout(err) {
		t.Fatalf("the streamed answer was not ended within %v", within)
	}
	select {
	case <-w.svc.ended:
	case <-time.After(within):
		t.Fatal("the service's request did not end")
	}
}

// opened is what one session holds open: a WebSocket and a streamed answer
// in flight, each on a connection of its own.
type opened struct {
	ws *websocket.Conn
	st *stream
}

func (w *lifeWorld) open(t *testing.T, host, cookie string) opened {
	t.Helper()
	return opened{ws: w.openWSWith(t, host, cookie), st: w.openStream(t, host, cookie)}
}

func (o opened) closed(t *testing.T, w *lifeWorld) {
	t.Helper()
	wsClosed(t, o.ws)
	o.st.closed(t, w)
}

// Proves SPEC §6: one rule decides who may make, list and revoke a name's
// links. The name's account, root and blue's own account may; a bystander
// is told only that it may not, for every request and whatever identifier
// it names (one that exists, one that does not, one of another name); the
// owner of one name may not touch another's; and only a caller who may
// manage a name learns that it has no such link.
func TestLinkRequestsWho(t *testing.T) {
	w := startLife(t, nil)
	app, b, www, nope := mustName(t, linkHost), mustName(t, linkHostB), mustName(t, openHost), mustName(t, "nope.example.test")
	ofA := func() link.ID { m, _ := w.makeLink(t, linkHost, link.DefaultOptions()); return link.ID(m.ID) }
	ofB := func() link.ID { m, _ := w.makeLink(t, linkHostB, link.DefaultOptions()); return link.ID(m.ID) }
	missing := func() link.ID { return link.ID(strings.Repeat("0", 32)) }
	// target is a link of app that every refused request names; it must
	// outlive them all.
	target := ofA()
	theTarget := func() link.ID { return target }

	do := func(kind string, caller uint32, n names.Name, id link.ID) error {
		switch kind {
		case "new":
			_, err := w.blue.NewLink(caller, n, link.DefaultOptions())
			return err
		case "list":
			_, err := w.blue.Links(caller, n)
			return err
		case "revoke":
			_, err := w.blue.RevokeLink(caller, n, id)
			return err
		case "revoke-all":
			_, err := w.blue.RevokeLinks(caller, n)
			return err
		}
		panic(kind)
	}
	all := []string{"new", "list", "revoke", "revoke-all"}
	for _, c := range []struct {
		what   string
		caller uint32
		n      names.Name
		kinds  []string
		id     func() link.ID
		want   error
	}{
		// Proves SPEC §6: a bystander may not make, list or revoke a name's links, naming a link that exists.
		{"bystander, a link of the name", bystander, app, all, theTarget, ErrLinkNotAllowed},
		// Proves SPEC §6: a bystander naming a link that does not exist is told only that it may not.
		{"bystander, no such link", bystander, app, []string{"revoke"}, missing, ErrLinkNotAllowed},
		// Proves SPEC §6: a bystander naming a link of another name is told only that it may not.
		{"bystander, a link of another name", bystander, app, []string{"revoke"}, ofB, ErrLinkNotAllowed},
		// Proves SPEC §6: the owner of name A may not make, list or revoke name B's links.
		{"owner of A on B", ownerUID, b, all, ofB, ErrLinkNotAllowed},
		// Proves SPEC §6: the owner of name A asking for an identifier B lacks is told only that it may not.
		{"owner of A on B, no such link", ownerUID, b, []string{"revoke"}, missing, ErrLinkNotAllowed},
		// Proves SPEC §6: a bystander asking about an open name is told only that it may not.
		{"bystander, open name", bystander, www, all, missing, ErrLinkNotAllowed},
		// Proves SPEC §6: root asking about an open name is told it is not a link name in force.
		{"root, open name", 0, www, all, missing, ErrNotLinkName},
		// Proves SPEC §6: blue's own account asking about an unknown name is told it is not a link name in force.
		{"blue's own, unknown name", selfUID, nope, all, missing, ErrNotLinkName},
		// Proves SPEC §6: the name's account may make, list and revoke its links.
		{"owner", ownerUID, app, all, ofA, nil},
		// Proves SPEC §6: root may make, list and revoke a link name's links.
		{"root", 0, app, all, ofA, nil},
		// Proves SPEC §6: blue's own account may make, list and revoke a link name's links.
		{"blue's own", selfUID, app, all, ofA, nil},
		// Proves SPEC §6: the owner of B manages B's links.
		{"owner of B", otherUID, b, all, ofB, nil},
		// Proves SPEC §6: the name's account is told when the name has no link of that identifier.
		{"owner, no such link", ownerUID, app, []string{"revoke"}, missing, ErrNoSuchLink},
		// Proves SPEC §6: a link of another name is no link of this one, to its owner too.
		{"owner, a link of another name", ownerUID, app, []string{"revoke"}, ofB, ErrNoSuchLink},
	} {
		for _, kind := range c.kinds {
			if kind == "revoke-all" && c.want == nil {
				// Keep the target: revoke-all is proved below.
				continue
			}
			var id link.ID
			if kind == "revoke" {
				id = c.id()
			}
			if err := do(kind, c.caller, c.n, id); !errors.Is(err, c.want) {
				t.Errorf("%s, %s: %v; want %v", c.what, kind, err, c.want)
			}
		}
	}
	l, err := w.blue.Links(selfUID, app)
	if err != nil {
		t.Fatal(err)
	}
	kept := false
	for _, k := range l.Links {
		kept = kept || k.ID == target
	}
	if !kept {
		t.Fatal("a refused revocation ended the link it named")
	}
	// Proves SPEC §6: the name's account may revoke all of its name's links, and those of another name stay.
	if _, err := w.blue.RevokeLinks(ownerUID, app); err != nil {
		t.Fatal(err)
	}
	if l, _ := w.blue.Links(selfUID, app); len(l.Links) != 0 {
		t.Fatalf("%d links left after revoking all", len(l.Links))
	}
	if l, _ := w.blue.Links(selfUID, b); len(l.Links) == 0 {
		t.Fatal("revoking all of A's links ended B's")
	}
}

// Proves SPEC §6: a link's options beyond the limits are refused as
// ErrLinkOptions and make nothing; a name's 257th live link is refused as
// ErrLinksFull.
func TestNewLinkOptions(t *testing.T) {
	w := startLife(t, nil)
	app := mustName(t, linkHost)
	with := func(f func(*link.Options)) link.Options { o := link.DefaultOptions(); f(&o); return o }
	for _, c := range []struct {
		what string
		o    link.Options
	}{
		// Proves SPEC §6: a lifetime of zero is refused.
		{"no lifetime", with(func(o *link.Options) { o.TTL = 0 })},
		// Proves SPEC §6: a lifetime beyond seven days is refused.
		{"lifetime too long", with(func(o *link.Options) { o.TTL = link.MaxTTL + time.Second })},
		// Proves SPEC §6: a lifetime that is not whole seconds is refused.
		{"lifetime not whole seconds", with(func(o *link.Options) { o.TTL = time.Hour + time.Millisecond })},
		// Proves SPEC §6: no uses is refused.
		{"no uses", with(func(o *link.Options) { o.Uses = 0 })},
		// Proves SPEC §6: more than ten uses is refused.
		{"too many uses", with(func(o *link.Options) { o.Uses = 11 })},
		// Proves SPEC §6: a session beyond seven days is refused.
		{"session too long", with(func(o *link.Options) { o.Session = link.MaxSession + time.Second; o.Idle = time.Hour })},
		// Proves SPEC §6: a session of zero is refused.
		{"no session", with(func(o *link.Options) { o.Session = 0 })},
		// Proves SPEC §6: an idle timeout longer than the session is refused.
		{"idle beyond session", with(func(o *link.Options) { o.Idle = o.Session + time.Second })},
		// Proves SPEC §6: an idle timeout of zero is refused.
		{"no idle", with(func(o *link.Options) { o.Idle = 0 })},
		// Proves SPEC §6: a payload over 1024 bytes is refused.
		{"payload too long", with(func(o *link.Options) { o.Payload = strings.Repeat("a", link.MaxPayload+1) })},
		// Proves SPEC §6: a payload with a byte that is not printable ASCII is refused.
		{"payload not printable", with(func(o *link.Options) { o.Payload = "a\x1bb" })},
		// Proves SPEC §6: a payload beginning with a space is refused.
		{"payload leading space", with(func(o *link.Options) { o.Payload = " a" })},
		// Proves SPEC §6: a payload ending with a space is refused.
		{"payload trailing space", with(func(o *link.Options) { o.Payload = "a " })},
	} {
		if _, err := w.blue.NewLink(selfUID, app, c.o); !errors.Is(err, ErrLinkOptions) {
			t.Errorf("%s: %v; want ErrLinkOptions", c.what, err)
		}
	}
	if l, _ := w.blue.Links(selfUID, app); len(l.Links) != 0 {
		t.Fatalf("refused options made %d links", len(l.Links))
	}
	// Proves SPEC §6: the payload is given back to the service byte for byte; at the limit it is allowed.
	if _, err := w.blue.NewLink(selfUID, app, with(func(o *link.Options) { o.Payload = strings.Repeat("~", link.MaxPayload) })); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < link.MaxLinks; i++ {
		if _, err := w.blue.NewLink(selfUID, app, link.DefaultOptions()); err != nil {
			t.Fatalf("link %d: %v", i+1, err)
		}
	}
	if _, err := w.blue.NewLink(selfUID, app, link.DefaultOptions()); !errors.Is(err, ErrLinksFull) {
		t.Fatalf("the 257th live link: %v", err)
	}
	if l, _ := w.blue.Links(selfUID, app); len(l.Links) != link.MaxLinks {
		t.Fatalf("%d links; want %d", len(l.Links), link.MaxLinks)
	}
	// Proves SPEC §6: the limit is per name.
	if _, err := w.blue.NewLink(selfUID, mustName(t, linkHostB), link.DefaultOptions()); err != nil {
		t.Fatalf("another name's link: %v", err)
	}
}

// Proves SPEC §6: signing out is POST /.portalgun/logout: with a live
// session it ends the session, answers the signed-out page with blue's own
// headers and no X-Portalgun-Answer, expires the cookie and closes the
// connection; without one it answers the same; any other method is 405.
func TestLogout(t *testing.T) {
	w := startLife(t, nil)
	_, token := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, token)
	for _, c := range []struct {
		what   string
		cookie []string
	}{
		// Proves SPEC §6: signing out with a live session.
		{"with a session", []string{cookie}},
		// Proves SPEC §6: signing out without a session answers the same, and expires the cookie all the same.
		{"without a session", nil},
		// Proves SPEC §6: signing out with a session that has ended answers the same.
		{"with an ended session", []string{cookie}},
	} {
		rc := w.rawTo(t, linkHost)
		rc.write(request("POST", linkHost, logoutPath, "ignored=1", c.cookie...))
		resp, body := rc.response("POST")
		if resp.StatusCode != http.StatusOK || body != wantSignedOut {
			t.Fatalf("%s: %d %q", c.what, resp.StatusCode, body)
		}
		wantOwn(t, resp.Header, true)
		if v := resp.Header.Values("Set-Cookie"); len(v) != 1 || v[0] != "__Host-portalgun.session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax" {
			t.Fatalf("%s: Set-Cookie %q", c.what, v)
		}
		if resp.Header.Get(headerAnswer) != "" {
			t.Fatalf("%s: the page after signing out carries X-Portalgun-Answer", c.what)
		}
		if !resp.Close {
			t.Fatalf("%s: the connection is not closed after signing out", c.what)
		}
		rc.closed()
	}
	if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusUnauthorized {
		t.Fatalf("the session after signing out: %d", s)
	}
	if !logged(w.log, "session ended", "reason=signed out", "saved=true") {
		t.Fatal("the session's end is not logged")
	}
	// Proves SPEC §6: signing out by GET is answered 405 with Allow: POST, and ends nothing.
	_, token = w.makeLink(t, linkHost, link.DefaultOptions())
	cookie = w.confirm(t, linkHost, token)
	for _, m := range []string{"GET", "HEAD", "PUT"} {
		rc := w.rawTo(t, linkHost)
		rc.write(request(m, linkHost, logoutPath, "", cookie))
		resp, _ := rc.response(m)
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "POST" {
			t.Fatalf("%s logout: %d, Allow %q", m, resp.StatusCode, resp.Header.Get("Allow"))
		}
		wantOwn(t, resp.Header, false)
	}
	if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusOK {
		t.Fatalf("the session after a GET of the logout path: %d", s)
	}
}

// Proves SPEC §6: opening a link in a browser that already has a session
// of the name says that continuing replaces it; without a live session the
// page is as before.
func TestConfirmationSaysReplaces(t *testing.T) {
	w := startLife(t, nil)
	_, first := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, first)
	_, token := w.makeLink(t, linkHost, link.DefaultOptions())
	for _, c := range []struct {
		what    string
		cookies []string
		want    string
	}{
		// Proves SPEC §6: with a live session of the name the page says continuing replaces it.
		{"live session", []string{cookie}, wantReplacing(token)},
		// Proves SPEC §6: without a session the page is the plain one.
		{"no session", nil, wantConfirmation(token)},
		// Proves SPEC §6: a cookie that is no session is no session to the page either.
		{"unknown cookie", []string{strings.Repeat("A", link.SecretLen)}, wantConfirmation(token)},
		// Proves SPEC §6: two session cookies are no session to the page either.
		{"two cookies", []string{cookie, cookie}, wantConfirmation(token)},
	} {
		rc := w.rawTo(t, linkHost)
		rc.write(request("GET", linkHost, link.Path+"?t="+token, "", c.cookies...))
		resp, body := rc.response("GET")
		if resp.StatusCode != http.StatusOK || body != c.want {
			t.Errorf("%s: %d %q", c.what, resp.StatusCode, body)
		}
		wantOwn(t, resp.Header, true)
	}
	// Proves SPEC §6: a session of another link name is no session of this one, to the page either.
	_, tokB := w.makeLink(t, linkHostB, link.DefaultOptions())
	cookieB := w.confirm(t, linkHostB, tokB)
	rc := w.rawTo(t, linkHost)
	rc.write(request("GET", linkHost, link.Path+"?t="+token, "", cookieB))
	if resp, body := rc.response("GET"); resp.StatusCode != http.StatusOK || body != wantConfirmation(token) {
		t.Fatalf("another name's session: %d %q", resp.StatusCode, body)
	}
}

// Proves SPEC §6: a session belongs to the name its link was made for: on
// another link name of the same portal it is no session (401); two session
// cookies, in one line or two, are no session.
func TestSessionOnlyItsName(t *testing.T) {
	w := startLife(t, nil)
	_, token := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, token)
	if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusOK {
		t.Fatalf("on its own name: %d", s)
	}
	// Proves SPEC §6: a session presented on another link name of the same portal is no session.
	if s := w.statusWith(t, linkHostB, "/", cookie); s != http.StatusUnauthorized {
		t.Fatalf("on another link name: %d", s)
	}
	// Proves SPEC §6: two session cookies on two lines are no session.
	if s := w.statusWith(t, linkHost, "/", cookie, cookie); s != http.StatusUnauthorized {
		t.Fatalf("two cookie lines: %d", s)
	}
	// Proves SPEC §6: two session cookies, one of them not blue's, in one line are no session.
	rc := w.rawTo(t, linkHost)
	rc.write("GET / HTTP/1.1\r\nHost: " + linkHost + "\r\nCookie: " + link.CookieName + "=" + cookie + "; " + link.CookieName + "=" + strings.Repeat("A", link.SecretLen) + "\r\n\r\n")
	if resp, _ := rc.response("GET"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("two cookies in one line: %d", resp.StatusCode)
	}
}

// switchRand is a source of random bytes that can be made to fail.
type switchRand struct{ fail atomic.Bool }

func (s *switchRand) Read(b []byte) (int, error) {
	if s.fail.Load() {
		return 0, errors.New("no entropy")
	}
	return rand.Read(b)
}

// confirmTryLater fails the test unless a confirmation of token is answered
// with the try-later page, sets no cookie, and the link stays usable.
func confirmTryLater(t *testing.T, w *lifeWorld, token string) {
	t.Helper()
	rc := w.rawTo(t, linkHost)
	rc.write(request("POST", linkHost, link.Path, "t="+token))
	resp, body := rc.response("POST")
	if resp.StatusCode != http.StatusServiceUnavailable || body != wantTryLater || len(resp.Cookies()) != 0 {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	wantOwn(t, resp.Header, true)
	if resp.Header.Get(headerAnswer) != "" {
		t.Fatal("the try-later page carries X-Portalgun-Answer")
	}
}

// Proves SPEC §6 ("Before phase B is built", items 8 and 9): a usable link
// whose confirmation cannot be counted just now is answered 503 with a page
// saying to try later, for each reason (the change could not be saved, no
// random bytes, the name's 1024 live sessions); the use is not counted, and
// the log says which.
func TestConfirmTryLater(t *testing.T) {
	var failing atomic.Bool
	rnd := &switchRand{}
	w := startLife(t, func(o *fixtureOpts) {
		also(func(c *Config) { c.Rand = rnd })(o)
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				if name == linksFile && failing.Load() {
					return errTestWrite
				}
				return orig(name, data)
			}
		}
	})
	app := mustName(t, linkHost)
	made, token := w.makeLink(t, linkHost, link.DefaultOptions())
	w.showPage(t, linkHost, token)

	// Proves SPEC §6: a confirmation that cannot be saved is told to try later.
	failing.Store(true)
	confirmTryLater(t, w, token)
	failing.Store(false)
	if !logged(w.log, "link not confirmed", "reason=could not be saved") {
		t.Fatal("the reason, not saved, is not logged")
	}
	// Proves SPEC §6: a confirmation without random bytes is told to try later.
	rnd.fail.Store(true)
	confirmTryLater(t, w, token)
	rnd.fail.Store(false)
	if !logged(w.log, "link not confirmed", "reason=no random bytes") {
		t.Fatal("the reason, no random bytes, is not logged")
	}
	// Proves SPEC §6: a confirmation on a name with 1024 live sessions is told to try later; nothing is ended to make room.
	p := w.blue.impl
	now := p.timeNow()
	p.lmu.Lock()
	full := link.Options{TTL: link.DefaultTTL, Uses: link.MaxUses, Session: link.DefaultSession, Idle: link.DefaultIdle}
	for n := 0; n < link.MaxSessions; {
		tok, _, err := p.links.NewLink(app, link.Entry{Generation: 1, Account: "svc", UID: ownerUID}, full, now, rand.Reader)
		if err != nil {
			p.lmu.Unlock()
			t.Fatal(err)
		}
		for range link.MaxUses {
			if n == link.MaxSessions {
				break
			}
			if _, _, _, err := p.links.Confirm(app, tok, now, rand.Reader); err != nil {
				p.lmu.Unlock()
				t.Fatal(err)
			}
			n++
		}
	}
	p.lmu.Unlock()
	confirmTryLater(t, w, token)
	if !logged(w.log, "link not confirmed", "reason=too many sessions") {
		t.Fatal("the reason, too many sessions, is not logged")
	}
	if _, s := p.links.Counts(app, now); s != link.MaxSessions {
		t.Fatalf("%d sessions; want %d", s, link.MaxSessions)
	}
	// None of it counted the link's one use.
	l, _ := w.blue.Links(selfUID, app)
	for _, k := range l.Links {
		if k.ID == link.ID(made.ID) && k.UsesLeft != 1 {
			t.Fatalf("the link has %d uses left", k.UsesLeft)
		}
	}
	// Proves SPEC §6: a link that is not usable is still the 403 page, never the try-later one.
	failing.Store(true)
	rc := w.rawTo(t, linkHost)
	rc.write(request("POST", linkHost, link.Path, "t="+strings.Repeat("A", link.SecretLen)))
	if resp, body := rc.response("POST"); resp.StatusCode != http.StatusForbidden || body != wantUnusable {
		t.Fatalf("an unknown link while saving fails: %d %q", resp.StatusCode, body)
	}
}

// confirmOnce posts a confirmation of token on its own connection, already
// dialled, once start is closed, and reports its status and whether it set
// a cookie. It does not touch the testing.T.
func confirmOnce(rc *rawConn, token string, start <-chan struct{}) (int, bool, error) {
	<-start
	if _, err := io.WriteString(rc.tc, request("POST", linkHost, link.Path, "t="+token)); err != nil {
		return 0, false, err
	}
	resp, err := http.ReadResponse(rc.br, &http.Request{Method: "POST"})
	if err != nil {
		return 0, false, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, len(resp.Cookies()) == 1, nil
}

// Proves SPEC §6: one confirmation at a time for each link: twenty
// confirmations of a one-use link at once make exactly one session, and of a
// three-use link exactly three; the others get the page for a link that
// cannot be used.
func TestConfirmRace(t *testing.T) {
	w := startLife(t, nil)
	for _, uses := range []int{1, 3} {
		o := link.DefaultOptions()
		o.Uses = uses
		_, token := w.makeLink(t, linkHost, o)
		w.showPage(t, linkHost, token)
		const n = 20
		conns := make([]*rawConn, n)
		for i := range conns {
			conns[i] = w.rawTo(t, linkHost)
		}
		start := make(chan struct{})
		type result struct {
			status int
			cookie bool
			err    error
		}
		results := make([]result, n)
		var wg sync.WaitGroup
		for i := range conns {
			wg.Go(func() {
				s, c, err := confirmOnce(conns[i], token, start)
				results[i] = result{s, c, err}
			})
		}
		close(start)
		wg.Wait()
		made, refused := 0, 0
		for _, r := range results {
			switch {
			case r.err != nil:
				t.Fatalf("a confirmation failed: %v", r.err)
			case r.status == http.StatusSeeOther && r.cookie:
				made++
			case r.status == http.StatusForbidden && !r.cookie:
				refused++
			default:
				t.Fatalf("a confirmation answered %d", r.status)
			}
		}
		if made != uses || refused != n-uses {
			t.Fatalf("%d uses: %d sessions made, %d refused", uses, made, refused)
		}
	}
}

// Proves SPEC §6: revoking a link ends its sessions and closes at once
// every connection they were using, an open WebSocket and a streamed answer
// in flight; a session of another link of the same name is untouched.
func TestRevokeClosesConnections(t *testing.T) {
	w := startLife(t, nil)
	m1, tok1 := w.makeLink(t, linkHost, link.DefaultOptions())
	_, tok2 := w.makeLink(t, linkHost, link.DefaultOptions())
	c1, c2 := w.confirm(t, linkHost, tok1), w.confirm(t, linkHost, tok2)
	o := w.open(t, linkHost, c1)
	other := w.openWSWith(t, linkHost, c2)
	v, err := w.blue.RevokeLink(ownerUID, mustName(t, linkHost), link.ID(m1.ID))
	if err != nil || v != (Revoked{Sessions: 1, Saved: true}) {
		t.Fatalf("revoke: %+v %v", v, err)
	}
	o.closed(t, w)
	wsEchoes(t, other)
	if s := w.statusWith(t, linkHost, "/", c1); s != http.StatusUnauthorized {
		t.Fatalf("the revoked link's session: %d", s)
	}
	if s := w.statusWith(t, linkHost, "/", c2); s != http.StatusOK {
		t.Fatalf("another link's session: %d", s)
	}
	if !logged(w.log, "link revoked", "link="+m1.ID, "sessions=1", "saved=true") {
		t.Fatal("the revocation is not logged")
	}
}

// Proves SPEC §6: revoking all of a name's links ends every session of the
// name and closes their connections at once; another name's stay.
func TestRevokeAllClosesConnections(t *testing.T) {
	w := startLife(t, nil)
	_, tok1 := w.makeLink(t, linkHost, link.DefaultOptions())
	_, tok2 := w.makeLink(t, linkHost, link.DefaultOptions())
	_, tokB := w.makeLink(t, linkHostB, link.DefaultOptions())
	c1, c2, cB := w.confirm(t, linkHost, tok1), w.confirm(t, linkHost, tok2), w.confirm(t, linkHostB, tokB)
	o := w.open(t, linkHost, c1)
	ws2 := w.openWSWith(t, linkHost, c2)
	wsB := w.openWSWith(t, linkHostB, cB)
	v, err := w.blue.RevokeLinks(selfUID, mustName(t, linkHost))
	if err != nil || v != (Revoked{Sessions: 2, Saved: true}) {
		t.Fatalf("revoke all: %+v %v", v, err)
	}
	o.closed(t, w)
	wsClosed(t, ws2)
	wsEchoes(t, wsB)
}

// Proves SPEC §6: signing out closes the session's other connections at
// once, its WebSocket and its streamed answer, and the connection that
// carried the sign-out after its answer.
func TestLogoutClosesConnections(t *testing.T) {
	w := startLife(t, nil)
	_, token := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, token)
	o := w.open(t, linkHost, cookie)
	rc := w.rawTo(t, linkHost)
	// The connection that signs out has carried a request of the session.
	rc.write(request("GET", linkHost, "/", "", cookie))
	if resp, _ := rc.response("GET"); resp.StatusCode != http.StatusOK {
		t.Fatalf("with the session: %d", resp.StatusCode)
	}
	rc.write(request("POST", linkHost, logoutPath, "", cookie))
	resp, body := rc.response("POST")
	if resp.StatusCode != http.StatusOK || body != wantSignedOut {
		t.Fatalf("sign out: %d", resp.StatusCode)
	}
	o.closed(t, w)
	rc.closed()
}

// Proves SPEC §6: a confirmation in a browser that has a session replaces
// it in one saved change: the old session's other connections are closed at
// once, its WebSocket and its streamed answer, and the connection that
// carried the confirmation is spared and carries the new session.
func TestReplacedSessionClosesConnections(t *testing.T) {
	w := startLife(t, nil)
	_, first := w.makeLink(t, linkHost, link.DefaultOptions())
	old := w.confirm(t, linkHost, first)
	o := w.open(t, linkHost, old)
	rc := w.rawTo(t, linkHost)
	rc.write(request("GET", linkHost, "/", "", old))
	if resp, _ := rc.response("GET"); resp.StatusCode != http.StatusOK {
		t.Fatalf("with the old session: %d", resp.StatusCode)
	}
	_, token := w.makeLink(t, linkHost, link.DefaultOptions())
	w.showPage(t, linkHost, token)
	rc.write(request("POST", linkHost, link.Path, "t="+token, old))
	resp, _ := rc.response("POST")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirm: %d", resp.StatusCode)
	}
	fresh := sessionCookie(t, resp)
	o.closed(t, w)
	rc.write(request("GET", linkHost, "/", "", fresh))
	if resp, _ := rc.response("GET"); resp.StatusCode != http.StatusOK {
		t.Fatalf("the new session on the confirming connection: %d", resp.StatusCode)
	}
	if s := w.statusWith(t, linkHost, "/", old); s != http.StatusUnauthorized {
		t.Fatalf("the replaced session: %d", s)
	}
	l, _ := w.blue.Links(selfUID, mustName(t, linkHost))
	if len(l.Sessions) != 1 {
		t.Fatalf("%d sessions; want the new one alone", len(l.Sessions))
	}
	if !logged(w.log, "session ended", "reason=replaced") {
		t.Fatal("the replaced session's end is not logged")
	}
}

// Proves SPEC §6: a session that ends by idleness, or by its lifetime, has
// its connections closed by the periodic pass. A session with nothing in
// flight ends at its idle timeout, and the connection that carried its
// request is closed; a session at its lifetime's end has its WebSocket and
// its streamed answer closed, however recently used (an open WebSocket or an
// answer in flight keeps a session from idleness, never past its lifetime).
func TestExpiryClosesConnections(t *testing.T) {
	// Proves SPEC §6: a session with nothing in flight ends at its idle timeout, and the connection that carried its request is closed.
	t.Run("idle", func(t *testing.T) {
		w := startLife(t, nil)
		o := link.DefaultOptions()
		o.Session, o.Idle = 12*time.Hour, 2*time.Hour
		_, token := w.makeLink(t, linkHost, o)
		cookie := w.confirm(t, linkHost, token)
		rc := w.rawTo(t, linkHost)
		rc.write(request("GET", linkHost, "/", "", cookie))
		if resp, _ := rc.response("GET"); resp.StatusCode != http.StatusOK {
			t.Fatalf("with the session: %d", resp.StatusCode)
		}
		w.clock.Advance(link.DefaultIdle)
		rc.closed()
		testutil.Eventually(t, within, "the session's end logged", func() bool {
			return logged(w.log, "session ended", "reason=expired or idle")
		})
	})
	// Proves SPEC §6: a session at the end of its lifetime has its connections closed, its WebSocket and its streamed answer included, however recently used.
	t.Run("expired", func(t *testing.T) {
		w := startLife(t, nil)
		o := link.DefaultOptions()
		o.Session, o.Idle = 2*time.Hour, 2*time.Hour
		_, token := w.makeLink(t, linkHost, o)
		cookie := w.confirm(t, linkHost, token)
		op := w.open(t, linkHost, cookie)
		w.clock.Advance(time.Hour)
		if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusOK {
			t.Fatalf("an hour in: %d", s)
		}
		w.clock.Advance(time.Hour)
		op.closed(t, w)
		if !logged(w.log, "session ended", "reason=expired or idle") {
			t.Fatal("the session's end is not logged")
		}
	})
}

// inFlightWorld is a lifeWorld whose periodic pass runs only when the test
// runs it (pass), with one session of linkHost by the default options.
func inFlightWorld(t *testing.T) (*lifeWorld, string) {
	t.Helper()
	w := startLife(t, also(func(c *Config) { c.LinksEvery = time.Hour }))
	_, token := w.makeLink(t, linkHost, link.DefaultOptions())
	return w, w.confirm(t, linkHost, token)
}

// pass runs the periodic pass over the links once, as its ticker would.
func (w *lifeWorld) pass(t *testing.T) {
	t.Helper()
	if err := w.blue.impl.linksPass(); err != nil {
		t.Fatal(err)
	}
}

// liveSession returns the one session of host that blue lists as live at
// its time, if there is exactly one.
func (w *lifeWorld) liveSession(t *testing.T, host string) (link.Session, bool) {
	t.Helper()
	l, err := w.blue.Links(selfUID, mustName(t, host))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Sessions) != 1 {
		return link.Session{}, false
	}
	return l.Sessions[0], true
}

// nothingInFlight waits until blue holds no forwarded request of session id
// in flight: what it forwarded has returned.
func (w *lifeWorld) nothingInFlight(t *testing.T, id link.ID) {
	t.Helper()
	p := w.blue.impl
	testutil.Eventually(t, within, "the session's forwards returned", func() bool {
		p.fmu.Lock()
		defer p.fmu.Unlock()
		return len(p.forwards[id]) == 0
	})
}

// dripping is a streamed answer of the dripService in flight on its own
// HTTP/1.1 connection: its first chunk has arrived.
type dripping struct {
	d    *drip
	body io.Reader
}

// openDrip starts GET /drip/<key> on host with the session cookie and reads
// its first chunk.
func (w *lifeWorld) openDrip(t *testing.T, host, key, cookie string) *dripping {
	t.Helper()
	d := w.drip.key(key)
	rc := w.rawTo(t, host)
	rc.write(request("GET", host, "/drip/"+key, "", cookie))
	resp, err := http.ReadResponse(rc.br, &http.Request{Method: "GET"})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the streamed answer did not begin: %v", err)
	}
	waitOn(t, d.held, "the service holds the request")
	s := &dripping{d: d, body: resp.Body}
	s.reads(t, "first")
	return s
}

// reads fails the test unless the stream's next bytes are want.
func (s *dripping) reads(t *testing.T, want string) {
	t.Helper()
	b := make([]byte, len(want))
	if _, err := io.ReadFull(s.body, b); err != nil || string(b) != want {
		t.Fatalf("the stream: %q %v; want %q", b, err, want)
	}
}

// flows fails the test unless the stream still carries what the service
// sends.
func (s *dripping) flows(t *testing.T) {
	t.Helper()
	s.d.poke <- struct{}{}
	s.reads(t, "more")
}

// Proves SPEC §6: an open WebSocket counts as its session's activity (the
// owner's decision of 2026-11-12): with blue's clock past the idle timeout,
// the pass keeps the session, its last activity is the pass's time, the
// WebSocket stays open, and the session still serves a new request.
func TestOpenWebSocketIsActivity(t *testing.T) {
	w, cookie := inFlightWorld(t)
	ws := w.openWSWith(t, linkHost, cookie)
	w.clock.Advance(link.DefaultIdle + time.Minute)
	w.pass(t)
	s, ok := w.liveSession(t, linkHost)
	if !ok {
		t.Fatal("the session with a WebSocket open was ended as idle")
	}
	if now := w.blue.impl.timeNow(); !s.Last.Equal(now) {
		t.Fatalf("last activity %v; want the pass's time %v", s.Last, now)
	}
	wsEchoes(t, ws)
	if st := w.statusWith(t, linkHost, "/", cookie); st != http.StatusOK {
		t.Fatalf("a new request of the session: %d", st)
	}
}

// Proves SPEC §6: a streamed answer in flight counts as its session's
// activity: with blue's clock past the idle timeout, the pass keeps the
// session and the stream still flows.
func TestStreamInFlightIsActivity(t *testing.T) {
	w, cookie := inFlightWorld(t)
	st := w.openDrip(t, linkHost, "a", cookie)
	w.clock.Advance(link.DefaultIdle + time.Minute)
	w.pass(t)
	if _, ok := w.liveSession(t, linkHost); !ok {
		t.Fatal("the session with a streamed answer in flight was ended as idle")
	}
	st.flows(t)
	if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusOK {
		t.Fatalf("a new request of the session: %d", s)
	}
}

// Proves SPEC §6: when nothing of a session is in flight any more, its idle
// timeout runs from the moment the last of it ended, not from when its
// request arrived: a WebSocket opened, held for 90 minutes and closed leaves
// the session live 90 minutes later (three hours after the WebSocket was
// opened, past the two-hour idle timeout), and ended once the idle timeout
// has passed since the close, by the pass.
func TestIdleRunsFromTheEndOfWhatWasInFlight(t *testing.T) {
	w, cookie := inFlightWorld(t)
	ws := w.openWSWith(t, linkHost, cookie)
	s, ok := w.liveSession(t, linkHost)
	if !ok {
		t.Fatal("no session")
	}
	w.clock.Advance(90 * time.Minute)
	ws.Close()
	w.nothingInFlight(t, s.ID)
	w.clock.Advance(90 * time.Minute)
	w.pass(t)
	if _, ok := w.liveSession(t, linkHost); !ok {
		t.Fatal("the session was ended as idle within the idle timeout of its WebSocket's close")
	}
	w.clock.Advance(link.DefaultIdle - 90*time.Minute + time.Minute)
	w.pass(t)
	if _, ok := w.liveSession(t, linkHost); ok {
		t.Fatal("the session lives past the idle timeout with nothing in flight")
	}
	if !logged(w.log, "session ended", "session="+string(s.ID), "reason=expired or idle") {
		t.Fatal("the session's end is not logged")
	}
	if st := w.statusWith(t, linkHost, "/", cookie); st != http.StatusUnauthorized {
		t.Fatalf("the idle session: %d", st)
	}
}

// Proves SPEC §6: a session's own lifetime still ends it while it has a
// WebSocket open and a streamed answer in flight: the pass keeps it past its
// idle timeout, and at its lifetime's end ends it and closes both.
func TestLifetimeEndsASessionInUse(t *testing.T) {
	w := startLife(t, also(func(c *Config) { c.LinksEvery = time.Hour }))
	o := link.DefaultOptions()
	o.Session, o.Idle = 3*time.Hour, time.Hour
	_, token := w.makeLink(t, linkHost, o)
	cookie := w.confirm(t, linkHost, token)
	op := w.open(t, linkHost, cookie)
	for range 5 {
		w.clock.Advance(35 * time.Minute)
		w.pass(t)
		if _, ok := w.liveSession(t, linkHost); !ok {
			t.Fatal("the session in use was ended before its lifetime's end")
		}
	}
	w.clock.Advance(5 * time.Minute)
	w.pass(t)
	if _, ok := w.liveSession(t, linkHost); ok {
		t.Fatal("the session lives past its lifetime")
	}
	op.closed(t, w)
	if st := w.statusWith(t, linkHost, "/", cookie); st != http.StatusUnauthorized {
		t.Fatalf("the expired session: %d", st)
	}
}

// failingLinks makes blue's writes of the links file fail while failing is
// set.
func failingLinks(failing *atomic.Bool) func(*fixtureOpts) {
	return func(o *fixtureOpts) {
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				if name == linksFile && failing.Load() {
					return errTestWrite
				}
				return orig(name, data)
			}
		}
	}
}

// Proves SPEC §6 ("Before phase B is built", item 9): when the links cannot
// be saved, a revocation still ends the session at once and closes its
// connections, the caller is told it was not saved, and the alarm is raised
// once; a making change is not in force. Once saving works again, the
// periodic pass saves what was ended.
func TestRevokeNotSaved(t *testing.T) {
	var failing atomic.Bool
	w := startLife(t, failingLinks(&failing))
	app := mustName(t, linkHost)
	m1, tok1 := w.makeLink(t, linkHost, link.DefaultOptions())
	m2, _ := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, tok1)
	o := w.open(t, linkHost, cookie)

	failing.Store(true)
	v, err := w.blue.RevokeLink(selfUID, app, link.ID(m1.ID))
	if err != nil || v != (Revoked{Sessions: 1, Saved: false}) {
		t.Fatalf("revoke while saving fails: %+v %v", v, err)
	}
	o.closed(t, w)
	if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusUnauthorized {
		t.Fatalf("the revoked session: %d", s)
	}
	if raised(w.log, alarmLinks, linksUnsaved) != 1 {
		t.Fatal("the alarm was not raised for a revocation not saved")
	}
	testutil.Eventually(t, within, "the alarm program told", func() bool { return w.sink.count("portal-blue alarm: links unsaved") == 1 })
	// A second ending not saved, within the hour, raises nothing more.
	if v, err := w.blue.RevokeLink(selfUID, app, link.ID(m2.ID)); err != nil || v.Saved {
		t.Fatalf("second revoke: %+v %v", v, err)
	}
	// Proves SPEC §6: a link that cannot be saved is not made, and is not in force.
	if _, err := w.blue.NewLink(selfUID, app, link.DefaultOptions()); !errors.Is(err, ErrLinkNotSaved) {
		t.Fatalf("NewLink while saving fails: %v", err)
	}
	if l, _ := w.blue.Links(selfUID, app); len(l.Links) != 0 || len(l.Sessions) != 0 {
		t.Fatalf("after failed saves: %d links, %d sessions", len(l.Links), len(l.Sessions))
	}
	if n := raised(w.log, alarmLinks, linksUnsaved); n != 1 {
		t.Fatalf("the alarm raised %d times within the hour", n)
	}
	testutil.Eventually(t, within, "the periodic pass fails too", func() bool { return w.log.count("links not saved") >= 1 })
	failing.Store(false)
	testutil.Eventually(t, within, "the pass saves the endings", func() bool {
		b, err := os.ReadFile(filepath.Join(w.blue.impl.cfg.State.Path(), linksFile))
		return err == nil && !strings.Contains(string(b), m1.ID) && !strings.Contains(string(b), m2.ID)
	})
	testutil.Eventually(t, within, "the recovery logged", func() bool { return w.log.count("links saved again") == 1 })
	if n := w.log.count("links not saved"); n != 1 {
		t.Fatalf("a failing periodic save logged %d times", n)
	}
}

// Proves SPEC §6: a periodic save that keeps failing is logged once, then
// again only after a save has succeeded or five minutes have passed; each
// failure raises the alarm, which its own rule raises at most once an hour.
func TestLinksSaveFailuresLogged(t *testing.T) {
	w := startLife(t, also(func(c *Config) { c.LinksEvery = time.Hour }))
	p := w.blue.impl
	var f linksSaveFailures
	for range 3 {
		f.note(p, errNotSaved)
	}
	if n := w.log.count("links not saved"); n != 1 {
		t.Fatalf("three failures logged %d times", n)
	}
	w.clock.Advance(linksFailLogEvery)
	f.note(p, errNotSaved)
	if n := w.log.count("links not saved"); n != 2 {
		t.Fatalf("after five minutes logged %d times; want 2", n)
	}
	f.note(p, nil)
	f.note(p, errNotSaved)
	if n := w.log.count("links not saved"); n != 3 {
		t.Fatalf("after a success logged %d times; want 3", n)
	}
	if n := raised(w.log, alarmLinks, linksUnsaved); n != 1 {
		t.Fatalf("the alarm raised %d times within the hour; want 1", n)
	}
}

// savedSessions reads the links file in dir and returns its sessions of
// host live at now.
func savedSessions(t *testing.T, dir string, host string, now time.Time) []link.Session {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, linksFile))
	if err != nil {
		t.Fatal(err)
	}
	s, err := link.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return s.List(mustName(t, host), now).Sessions
}

// Proves SPEC §6: a session's last activity is saved by the periodic pass,
// and a restart sees it even when the save at the stop fails.
func TestActivitySavedByThePass(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	svc := httptest.NewServer(newWSService())
	t.Cleanup(svc.Close)
	var failing atomic.Bool
	cfg := func(o *fixtureOpts) {
		failingLinks(&failing)(o)
		o.config = func(c *Config) {
			c.UID = func() uint32 { return selfUID }
			c.LinksEvery = 10 * time.Millisecond
		}
	}
	e := static(linkHost, grant.ModeLink, servicePort(t, svc))
	f := s.start(c, cfg)
	f.sendGrant(e)
	f.waitServing(linkHost)
	_, token := f.makeLink(t, linkHost, link.DefaultOptions())
	cookie := f.confirm(t, linkHost, token)
	c.Advance(90 * time.Minute)
	touched := c.Now()
	if st := f.statusWith(t, linkHost, "/", cookie); st != http.StatusOK {
		t.Fatalf("with the session: %d", st)
	}
	testutil.Eventually(t, within, "the activity saved", func() bool {
		ss := savedSessions(t, s.dir.Path(), linkHost, touched)
		return len(ss) == 1 && ss[0].Last.Unix() == touched.Unix()
	})
	failing.Store(true)
	f.stop()
	failing.Store(false)

	g := s.start(c, cfg)
	g.serial = f.serial
	testutil.Eventually(t, within, "the stored grant served again", func() bool { return g.servingIs(linkHost) })
	// Idle for 1h50m since the activity saved, 3h20m since the session was
	// made: live only if the restart counts idleness from the saved Last.
	c.Advance(110 * time.Minute)
	if st := g.statusWith(t, linkHost, "/", cookie); st != http.StatusOK {
		t.Fatalf("after the restart: %d", st)
	}
}

// Proves SPEC §6: a clean stop saves the sessions' last activity.
func TestActivitySavedAtStop(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	svc := httptest.NewServer(newWSService())
	t.Cleanup(svc.Close)
	cfg := func(o *fixtureOpts) {
		o.config = func(c *Config) {
			c.UID = func() uint32 { return selfUID }
			c.LinksEvery = time.Hour
		}
	}
	f := s.start(c, cfg)
	f.sendGrant(static(linkHost, grant.ModeLink, servicePort(t, svc)))
	f.waitServing(linkHost)
	_, token := f.makeLink(t, linkHost, link.DefaultOptions())
	cookie := f.confirm(t, linkHost, token)
	made := c.Now()
	c.Advance(time.Hour)
	if st := f.statusWith(t, linkHost, "/", cookie); st != http.StatusOK {
		t.Fatalf("with the session: %d", st)
	}
	if ss := savedSessions(t, s.dir.Path(), linkHost, c.Now()); len(ss) != 1 || ss[0].Last.Unix() != made.Unix() {
		t.Fatal("the activity was saved before the stop, by something else")
	}
	f.stop()
	if ss := savedSessions(t, s.dir.Path(), linkHost, c.Now()); len(ss) != 1 || ss[0].Last.Unix() != c.Now().Unix() {
		t.Fatal("a clean stop did not save the activity")
	}
}

// Proves SPEC §6: links and sessions that are no longer live are removed
// from the links file by the periodic pass.
func TestPrunedGoneFromFile(t *testing.T) {
	w := startLife(t, nil)
	short := link.DefaultOptions()
	short.TTL, short.Session, short.Idle = time.Minute, time.Minute, time.Minute
	unused, _ := w.makeLink(t, linkHost, short)
	used, token := w.makeLink(t, linkHost, short)
	w.confirm(t, linkHost, token)
	l, _ := w.blue.Links(selfUID, mustName(t, linkHost))
	if len(l.Sessions) != 1 {
		t.Fatal("no session")
	}
	sid := string(l.Sessions[0].ID)
	path := filepath.Join(w.blue.impl.cfg.State.Path(), linksFile)
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), unused.ID) || !strings.Contains(string(b), sid) {
		t.Fatal("the file lacks the link or the session")
	}
	w.clock.Advance(2 * time.Minute)
	testutil.Eventually(t, within, "the pruned links and session gone from the file", func() bool {
		b, err := os.ReadFile(path)
		return err == nil && !strings.Contains(string(b), unused.ID) && !strings.Contains(string(b), used.ID) && !strings.Contains(string(b), sid)
	})
}

// Proves SPEC §6 ("Before phase B is built", item 5): links and sessions
// outlive a restart of blue, and idleness is counted from the last activity
// saved, not from the restart; the connections they held do not outlive it.
func TestSessionsSurviveRestart(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	ws := newWSService()
	svc := httptest.NewServer(ws)
	t.Cleanup(svc.Close)
	cfg := func(o *fixtureOpts) {
		o.config = func(c *Config) {
			c.UID = func() uint32 { return selfUID }
			c.LinksEvery = time.Hour
		}
	}
	e := static(linkHost, grant.ModeLink, servicePort(t, svc))
	f := s.start(c, cfg)
	f.sendGrant(e)
	f.waitServing(linkHost)
	_, token := f.makeLink(t, linkHost, link.DefaultOptions())
	_, later := f.makeLink(t, linkHost, link.DefaultOptions())
	cookie := f.confirm(t, linkHost, token)
	wsBefore := f.openWSWith(t, linkHost, cookie)
	c.Advance(90 * time.Minute)
	if st := f.statusWith(t, linkHost, "/", cookie); st != http.StatusOK {
		t.Fatalf("before the restart: %d", st)
	}
	f.stop()
	wsClosed(t, wsBefore)

	restart := func(prev *fixture) *fixture {
		g := s.start(c, cfg)
		g.serial = prev.serial
		testutil.Eventually(t, within, "the stored grant served again", func() bool { return g.servingIs(linkHost) })
		return g
	}
	g := restart(f)
	// Proves SPEC §6: a link made before a restart confirms after it.
	if second := g.confirm(t, linkHost, later); second == "" {
		t.Fatal("no session from a link made before the restart")
	}
	// Proves SPEC §6: a session made before a restart is live after it, its idleness counted from the saved activity (1h50m ago), not from when it was made (3h20m ago).
	c.Advance(110 * time.Minute)
	if st := g.statusWith(t, linkHost, "/", cookie); st != http.StatusOK {
		t.Fatalf("after the restart: %d", st)
	}
	g.stop()
	h := restart(g)
	// Proves SPEC §6: a restart does not make an idle session young again.
	c.Advance(link.DefaultIdle)
	if st := h.statusWith(t, linkHost, "/", cookie); st != http.StatusUnauthorized {
		t.Fatalf("idle across a restart: %d", st)
	}
}

// Proves SPEC §9 ("Blue's alarm, exactly", the links kind): a links file
// that cannot be read at start raises "links unread".
func TestAlarmLinksUnread(t *testing.T) {
	s := newSameRed(t)
	if err := s.dir.Write(linksFile, []byte("not a store")); err != nil {
		t.Fatal(err)
	}
	sink := newSink(false)
	f := s.start(testutil.NewClock(time.Now()), func(o *fixtureOpts) { o.config = withAlarm(sink) })
	testutil.Eventually(t, within, "the alarm program told", func() bool { return sink.count("portal-blue alarm: links unread") == 1 })
	if raised(f.log, alarmLinks, linksUnread) != 1 {
		t.Fatal("the alarm is not logged")
	}
}

// Proves SPEC §6 ("Before phase B is built", item 3) and §9: a name's
// account whose number has moved is refused every link request, as anyone
// else is; the alarm "links account <name>" is raised once for the name,
// however often it asks, until a new grant is accepted.
func TestAlarmLinksAccount(t *testing.T) {
	w := startLife(t, nil)
	app := mustName(t, linkHost)
	m, _ := w.makeLink(t, linkHost, link.DefaultOptions())
	moved := "root:x:0:0::/:/bin/sh\nnewcomer:x:1001:1001::/:/bin/sh\nother:x:1002:1002::/:/bin/sh\n"
	w.accounts.Store(&moved)
	ask := func() {
		t.Helper()
		if _, err := w.blue.NewLink(ownerUID, app, link.DefaultOptions()); !errors.Is(err, ErrLinkNotAllowed) {
			t.Fatalf("new: %v", err)
		}
		if _, err := w.blue.Links(ownerUID, app); !errors.Is(err, ErrLinkNotAllowed) {
			t.Fatalf("list: %v", err)
		}
		if _, err := w.blue.RevokeLink(ownerUID, app, link.ID(m.ID)); !errors.Is(err, ErrLinkNotAllowed) {
			t.Fatalf("revoke: %v", err)
		}
		if _, err := w.blue.RevokeLinks(ownerUID, app); !errors.Is(err, ErrLinkNotAllowed) {
			t.Fatalf("revoke all: %v", err)
		}
	}
	const detail = linksAccount + " " + linkHost
	ask()
	if n := raised(w.log, alarmLinks, detail); n != 1 {
		t.Fatalf("raised %d times; want 1", n)
	}
	testutil.Eventually(t, within, "the alarm program told", func() bool { return w.sink.count("portal-blue alarm: links account app.example.test") == 1 })
	// Hours later, still the same grant: not again.
	w.clock.Advance(2 * time.Hour)
	ask()
	if n := raised(w.log, alarmLinks, detail); n != 1 {
		t.Fatalf("raised %d times under one grant; want 1", n)
	}
	// A new grant: raised again when the account asks.
	w.sendGrant(w.entries...)
	testutil.Eventually(t, within, "the new grant accepted", func() bool {
		g := w.blue.Overview().Grant
		return g != nil && g.Serial == w.serial
	})
	ask()
	if n := raised(w.log, alarmLinks, detail); n != 2 {
		t.Fatalf("raised %d times after a new grant; want 2", n)
	}
	// The other name's owner, whose account holds, is not alarmed.
	if _, err := w.blue.Links(otherUID, mustName(t, linkHostB)); err != nil {
		t.Fatal(err)
	}
	if n := raised(w.log, alarmLinks, linksAccount+" "+linkHostB); n != 0 {
		t.Fatal("an account that holds was alarmed")
	}
	if !logged(w.log, "link refused", "name="+linkHost, "account=svc", "uid=1001") {
		t.Fatal("the refusal is not logged")
	}
}

// Proves SPEC §6: a connection that carries the requests of more sessions
// than a browser would is closed.
func TestTooManySessionsOnOneConnection(t *testing.T) {
	w := startLife(t, nil)
	var cookies []string
	for range maxConnSessions + 1 {
		o := link.DefaultOptions()
		_, token := w.makeLink(t, linkHost, o)
		cookies = append(cookies, w.confirm(t, linkHost, token))
	}
	rc := w.rawTo(t, linkHost)
	for _, c := range cookies[:maxConnSessions] {
		rc.write(request("GET", linkHost, "/", "", c))
		if resp, _ := rc.response("GET"); resp.StatusCode != http.StatusOK {
			t.Fatalf("a session on the shared connection: %d", resp.StatusCode)
		}
	}
	rc.write(request("GET", linkHost, "/", "", cookies[maxConnSessions]))
	rc.closed()
	if !logged(w.log, "connection closed", "rule=too many sessions on one connection") {
		t.Fatal("the closing is not logged")
	}
}

// Proves SPEC §6: while a name's grant has expired, its account, root and
// blue's own account can still list and revoke its links under the grant
// last accepted, which a fresh grant with the same entry would bring back;
// no link can be made until a grant is in force again.
func TestManageLinksUnderExpiredGrant(t *testing.T) {
	w := startLife(t, nil)
	w.sendAccepted(t, w.entries, func(g *grant.Grant) { g.Expires = g.Signed + 3600 })
	app := mustName(t, linkHost)
	o := link.DefaultOptions()
	o.TTL = link.MaxTTL
	first, err := w.blue.NewLink(ownerUID, app, o)
	if err != nil {
		t.Fatal(err)
	}
	second, err := w.blue.NewLink(ownerUID, app, o)
	if err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(2 * time.Hour)
	testutil.Eventually(t, within, "the grant expired", func() bool { return w.blue.impl.inForce() == nil })
	l, err := w.blue.Links(ownerUID, app)
	if err != nil || len(l.Links) != 2 {
		t.Fatalf("the owner's listing under an expired grant: %d links, %v", len(l.Links), err)
	}
	if _, err := w.blue.RevokeLink(ownerUID, app, link.ID(first.ID)); err != nil {
		t.Fatalf("the owner's revocation under an expired grant: %v", err)
	}
	if _, err := w.blue.RevokeLinks(selfUID, app); err != nil {
		t.Fatalf("blue's own revocation of all under an expired grant: %v", err)
	}
	if l, err := w.blue.Links(0, app); err != nil || len(l.Links) != 0 {
		t.Fatalf("root's listing after the revocations: %d links (%s), %v", len(l.Links), second.ID, err)
	}
	if _, err := w.blue.RevokeLink(otherUID, app, link.ID(first.ID)); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("a bystander's revocation: %v", err)
	}
	if _, err := w.blue.NewLink(ownerUID, app, o); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("the owner made a link under an expired grant: %v", err)
	}
	if _, err := w.blue.NewLink(selfUID, app, o); !errors.Is(err, ErrNotLinkName) {
		t.Fatalf("blue's own account made a link under an expired grant: %v", err)
	}
}

// Proves SPEC §6: the request that brings a ninth session to one
// connection gets no answer at all: the handler aborts, as it does wherever
// there is nobody to answer, and writes nothing on the closed connection.
func TestNinthSessionAborts(t *testing.T) {
	w := startLife(t, nil)
	reg := newBrowserConns()
	c := pipeConn(t)
	p := w.blue.impl
	if !reg.add(c, mustName(t, linkHost), p.currentView) {
		t.Fatal("the connection was not recorded")
	}
	for i := range maxConnSessions {
		if reg.see(c, link.ID(strings.Repeat(strconv.Itoa(i), 32))) != seenRecorded {
			t.Fatal("a session was not recorded")
		}
	}
	_, token := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, token)
	h := testHandler(w.fixture, time.Now, reg)
	rec, aborted := serve(h, handlerRequest("GET", linkHost, "/", "", c, cookieLine(cookie)))
	if !aborted {
		t.Fatalf("the ninth session's request was not aborted; it was answered %d", rec.Code)
	}
	if rec.Body.Len() != 0 || rec.Flushed {
		t.Fatal("something was written for the ninth session's request")
	}
}

// Proves SPEC §6: the registry records the sessions each connection has
// carried, closes the connections of an ended session whichever others they
// carried, spares the one it is told to (forgetting the ended sessions on
// it), leaves every other connection alone, and refuses a ninth session on
// one connection.
func TestRegistrySessions(t *testing.T) {
	reg := newBrowserConns()
	conn := func() (*tls.Conn, net.Conn) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		c := tls.Client(a, &tls.Config{})
		reg.conns[c] = connRecord{name: mustName(t, linkHost)}
		return c, b
	}
	// open reports whether the far end of a pipe is still open: a write to
	// a pipe whose other end is closed fails at once, and one to an open
	// pipe nobody reads waits until its deadline.
	open := func(peer net.Conn) bool {
		_ = peer.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
		_, err := peer.Write([]byte{0})
		return isTimeout(err)
	}
	const sA, sB, sC = link.ID("a"), link.ID("b"), link.ID("c")
	onlyA, peerOnlyA := conn()
	both, peerBoth := conn()
	spared, peerSpared := conn()
	elsewhere, peerElsewhere := conn()
	for _, s := range []struct {
		c  *tls.Conn
		id link.ID
	}{{onlyA, sA}, {both, sB}, {both, sA}, {both, sA}, {spared, sA}, {spared, sC}, {elsewhere, sC}} {
		if got := reg.see(s.c, s.id); got != seenRecorded {
			t.Fatalf("see: %v", got)
		}
	}
	if n := reg.closeSessions(map[link.ID]bool{sA: true}, spared, slog.New(slog.DiscardHandler)); n != 2 {
		t.Fatalf("%d connections closed; want 2", n)
	}
	for _, c := range []struct {
		what string
		peer net.Conn
		open bool
	}{
		// Proves SPEC §6: a connection that carried the ended session alone is closed.
		{"only the session", peerOnlyA, false},
		// Proves SPEC §6: a connection that carried the ended session and another is closed.
		{"two sessions", peerBoth, false},
		// Proves SPEC §6: the connection to be spared stays open.
		{"spared", peerSpared, true},
		// Proves SPEC §6: a connection of another session stays open.
		{"another session", peerElsewhere, true},
	} {
		if got := open(c.peer); got != c.open {
			t.Errorf("%s: open %v; want %v", c.what, got, c.open)
		}
	}
	if r := reg.conns[spared]; len(r.sessions) != 1 || r.sessions[0] != sC {
		t.Fatalf("the spared connection's sessions: %v", r.sessions)
	}
	if _, ok := reg.conns[onlyA]; ok {
		t.Fatal("a closed connection is still recorded")
	}
	// Proves SPEC §6: a connection may carry at most eight sessions; the ninth closes it.
	many, _ := conn()
	for i := range maxConnSessions {
		if got := reg.see(many, link.ID(strconv.Itoa(i))); got != seenRecorded {
			t.Fatalf("session %d: %v", i+1, got)
		}
	}
	if got := reg.see(many, link.ID("ninth")); got != seenTooMany {
		t.Fatalf("the ninth session: %v", got)
	}
	if _, ok := reg.conns[many]; ok {
		t.Fatal("a connection with too many sessions is still recorded")
	}
	// Proves SPEC §6: a connection the registry no longer holds records nothing.
	if got := reg.see(onlyA, sB); got != seenGone {
		t.Fatalf("a forgotten connection: %v", got)
	}
}
