package blue

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/testutil"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestAccountNamed(t *testing.T) {
	for _, tc := range []struct {
		what   string
		passwd string
		uid    uint32
		want   string
	}{
		// Proves SPEC §6: a number carried by exactly one entry is that entry's name.
		{"one entry", passwdSample, 1001, "svc"},
		// Proves SPEC §6: a number with no entry has no name.
		{"no entry", passwdSample, 1500, ""},
		// Proves SPEC §6: a number carried by two entries has no name.
		{"two entries", passwdSample + "twin:x:1001:1001::/:/bin/sh\n", 1001, ""},
		// Proves SPEC §6: an entry whose name appears twice has no name.
		{"name twice", passwdSample + "svc:x:1009:1009::/:/bin/sh\n", 1001, ""},
		// Proves SPEC §6: a malformed line carrying the number does not count.
		{"malformed line", passwdSample + "bad:x:+1001\n", 1001, "svc"},
		// Proves SPEC §6: an empty file names nobody.
		{"empty", "", 1001, ""},
	} {
		got, ok := accountNamed([]byte(tc.passwd), tc.uid)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: %q, %v", tc.what, got, ok)
		}
	}
}

func TestRequestable(t *testing.T) {
	tun := mustName(t, testTunnel)
	svc := grant.Account{Name: "svc", UID: ownerUID}
	other := grant.Account{Name: "other", UID: otherUID}
	g := &grant.Grant{Wildcard: "w", WildcardAccount: &svc, Entries: []grant.Entry{static(linkHost, grant.ModeLink, 8080), fixedEntry("f.w.example.test", 8080),
		{Kind: grant.KindRandom, Names: []string{"aaaaaaaaaaaaaaa2.w.example.test"}, FirstPort: 9000, LastPort: 9009}}}
	for _, tc := range []struct {
		what  string
		name  string
		g     *grant.Grant
		asker grant.Account
		want  bool
	}{
		// Proves SPEC §8: the wildcard's account may ask for a fixed name under its portal's wildcard.
		{"under wildcard", "new.w.example.test", g, svc, true},
		// Proves SPEC §8: only the wildcard's account may ask for a fixed name under it.
		{"under wildcard, another account", "new.w.example.test", g, other, false},
		// Proves SPEC §8: the wildcard's account is matched by name as well as number.
		{"under wildcard, number alone", "new.w.example.test", g, grant.Account{Name: "svc2", UID: ownerUID}, false},
		// Proves SPEC §8: a fixed name the grant holds may not be asked for again.
		{"fixed held", "f.w.example.test", g, svc, false},
		// Proves SPEC §8: a random name of the grant may not be asked for as a fixed name.
		{"random held", "aaaaaaaaaaaaaaa2.w.example.test", g, svc, false},
		// Proves SPEC §5: a name deeper than one label under the wildcard may not.
		{"deeper under wildcard", "x.new.w.example.test", g, svc, false},
		// Proves SPEC §5: a name under another label than the wildcard's may not.
		{"under another label", "new.v.example.test", g, svc, false},
		// Proves SPEC §5: the reserved label may not be asked for under the wildcard either.
		{"reserved under wildcard", "tunnel.w.example.test", g, svc, false},
		// Proves SPEC §8: with no grant there is no wildcard to ask under.
		{"under wildcard, no grant", "new.w.example.test", nil, svc, false},
		// Proves SPEC §6: a name directly under the zone stays as it is for the wildcard's account.
		{"wildcard's account, under the zone", "a.example.test", g, svc, true},
		// Proves SPEC §6: one label directly under the zone may be asked for.
		{"one label", "a.example.test", g, other, true},
		// Proves SPEC §6: with no grant, one label under the zone may be asked for.
		{"no grant", "a.example.test", nil, other, true},
		// Proves SPEC §6: a name under another zone may not.
		{"other zone", "a.other.test", g, other, false},
		// Proves SPEC §6: a deeper name may not.
		{"two labels", "x.a.example.test", g, other, false},
		// Proves SPEC §6: the zone itself may not.
		{"the zone", "example.test", g, other, false},
		// Proves SPEC §6: the reserved label may not.
		{"reserved", "tunnel.example.test", g, other, false},
		// Proves SPEC §6: a name the grant serves may not.
		{"served", linkHost, g, other, false},
		// Proves SPEC §6: the grant's wildcard label may not.
		{"wildcard label", "w.example.test", g, other, false},
	} {
		if got := requestable(mustName(t, tc.name), tun, tc.g, tc.asker); got != tc.want {
			t.Errorf("%s: %v; want %v", tc.what, got, tc.want)
		}
	}
}

// The accounts of the request tests: svc (1001) and other (1002) as in
// passwdSample; 1600 carried by two entries; twin, a name on two entries;
// Bad, a name outside the pattern; and 13 more accounts u1 to u13 for the
// limit of the portal.
const (
	twoEntries = 1600
	twinUID    = 1700
	badUID     = 1800
	nobodyUID  = 65534
)

func requestPasswd() string {
	s := passwdSample + "nobody:x:65534:65534::/:/bin/false\n" +
		"one:x:1600:1600::/:/bin/sh\ntwo:x:1600:1600::/:/bin/sh\n" +
		"twin:x:1700:1700::/:/bin/sh\ntwin:x:1701:1701::/:/bin/sh\n" +
		"Bad:x:1800:1800::/:/bin/sh\n" +
		"blue:x:900:900::/:/bin/sh\n"
	for i := 1; i <= 13; i++ {
		s += "u" + itoa(i) + ":x:" + itoa(2000+i) + ":1::/:/bin/sh\n"
	}
	return s
}

func itoa(i int) string { return strconv.Itoa(i) }

// requestWorld is a blue portal with the request tests' accounts, whose
// listening sockets the test sets, serving app.example.test. The test
// plays the kernel: a connection blue makes to 127.0.0.1 on a port, to
// judge a register or a map, is taken by the listener there (on 127.0.0.1,
// else 0.0.0.0, else ::) and accepted by that listener's owner; a real
// connection blue forwards on is accepted by the owner of the listener the
// test plays on its port. The first `unaccepted` questions about each
// connection show it not accepted yet (no inode).
type requestWorld struct {
	*fixture
	socks atomic.Pointer[[]playedSocket] // the listening sockets
	fail  atomic.Bool                    // the kernel cannot be asked
	sink  *alarmSink
	// unaccepted is how many questions about each connection show it not
	// accepted yet.
	unaccepted atomic.Int64

	mu    sync.Mutex
	conns map[int]uint32 // blue's open played connections by its own port: the account that accepted them
	asked map[int]int64  // questions asked about each connection, by blue's own port
	next  int            // blue's next own port
	dials int            // connections blue has made
}

// playedSocket is a socket listening on Addr:Port that the test plays,
// owned by UID.
type playedSocket struct {
	Addr netip.Addr
	Port int
	UID  uint32
}

// taker returns the listener of socks that takes a connection to
// 127.0.0.1:port, as the kernel chooses it.
func taker(socks []playedSocket, port int) (playedSocket, bool) {
	for _, want := range []netip.Addr{addr("127.0.0.1"), addr("0.0.0.0"), addr("::")} {
		for _, s := range socks {
			if s.Port == port && s.Addr == want {
				return s, true
			}
		}
	}
	return playedSocket{}, false
}

// playedConn is blue's end of a connection the test plays: LocalAddr is
// blue's own end, and Close takes the other end away.
type playedConn struct {
	net.Conn
	local *net.TCPAddr
	done  func()
}

func (c *playedConn) LocalAddr() net.Addr { return c.local }
func (c *playedConn) Close() error {
	c.done()
	return c.Conn.Close()
}

func (w *requestWorld) dial(_ context.Context, port int) (net.Conn, error) {
	l, ok := taker(*w.socks.Load(), port)
	if !ok {
		return nil, syscall.ECONNREFUSED
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dials++
	w.next++
	near := 40000 + w.next%20000
	w.conns[near] = l.UID
	a, b := net.Pipe()
	b.Close()
	return &playedConn{Conn: a, local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: near}, done: func() {
		w.mu.Lock()
		delete(w.conns, near)
		delete(w.asked, near)
		w.mu.Unlock()
	}}, nil
}

// peerOf plays the kernel's answer about the other end of blue's
// connection from local to remote.
func (w *requestWorld) peerOf(local, remote netip.AddrPort) (Peer, error) {
	if w.fail.Load() {
		return Peer{}, errPeerAsk
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	uid, ok := w.conns[int(local.Port())]
	if !ok {
		l, found := taker(*w.socks.Load(), int(remote.Port()))
		if !found {
			return Peer{}, errPeerGone
		}
		uid = l.UID
	}
	w.asked[int(local.Port())]++
	if w.asked[int(local.Port())] <= w.unaccepted.Load() {
		return Peer{State: TCPEstablished, Src: remote, Dst: local}, nil
	}
	return Peer{State: TCPEstablished, UID: uid, Inode: 1, Src: remote, Dst: local}, nil
}

// open is how many played connections blue holds open.
func (w *requestWorld) open() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.conns)
}

func requestConfig(w *requestWorld) func(*Config) {
	w.conns = map[int]uint32{}
	w.asked = map[int]int64{}
	return func(c *Config) {
		c.UID = func() uint32 { return selfUID }
		c.AccountFile = func() ([]byte, error) { return []byte(requestPasswd()), nil }
		c.PeerOf = w.peerOf
		c.DialPort = w.dial
		withAlarm(w.sink)(c)
		c.ReportSoon = 10 * time.Millisecond
		c.LinksEvery = 10 * time.Millisecond
	}
}

func startRequests(t *testing.T, more func(*fixtureOpts)) *requestWorld {
	t.Helper()
	w := &requestWorld{sink: newSink(false)}
	w.socks.Store(&[]playedSocket{})
	o := fixtureOpts{config: requestConfig(w)}
	if more != nil {
		more(&o)
	}
	w.fixture = startFixture(t, o)
	w.sendGrant(static(linkHost, grant.ModeLink, 8080))
	w.waitServing(linkHost)
	return w
}

// listen makes uid the only account listening on port, on 127.0.0.1,
// beside whatever else listens on other ports.
func (w *requestWorld) listen(port int, uid uint32) {
	var out []playedSocket
	for _, s := range *w.socks.Load() {
		if s.Port != port {
			out = append(out, s)
		}
	}
	out = append(out, listening("127.0.0.1", port, uid))
	w.socks.Store(&out)
}

// listening is a socket listening on a:port, owned by uid.
func listening(a string, port int, uid uint32) playedSocket {
	return playedSocket{Addr: addr(a), Port: port, UID: uid}
}

func (w *requestWorld) pending() []grant.Request { return w.blue.impl.requestList() }

// lastHas waits until the last report red has received holds exactly the
// requests named, in any order.
func (w *requestWorld) lastHas(what string, want ...string) {
	w.t.Helper()
	testutil.Eventually(w.t, within, what, func() bool {
		rs := w.reports()
		if len(rs) == 0 {
			return false
		}
		var got []string
		for _, q := range rs[len(rs)-1].Requests {
			got = append(got, q.Name)
		}
		slices.Sort(got)
		slices.Sort(want)
		return slices.Equal(got, want)
	})
}

func TestRegisterRefusals(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	w.listen(9000, nobodyUID)
	w.listen(9001, twoEntries)
	w.listen(9002, twinUID)
	w.listen(9003, badUID)
	w.listen(9004, 0)
	w.listen(9005, selfUID)
	w.listen(9006, 1500)
	w.listen(80, ownerUID)
	w.listen(1023, ownerUID)
	both := append(append([]playedSocket{}, *w.socks.Load()...),
		listening("127.0.0.1", 9100, ownerUID), listening("0.0.0.0", 9100, otherUID),
		listening("::", 9101, otherUID),
		// 9102: the asker's socket takes the connection; another account listens on other addresses.
		listening("127.0.0.1", 9102, ownerUID), listening("127.0.0.2", 9102, otherUID), listening("::1", 9102, otherUID))
	w.socks.Store(&both)
	for _, tc := range []struct {
		what   string
		caller uint32
		name   string
		port   int
		mode   grant.Mode
		want   error
	}{
		// Proves SPEC §6: root cannot ask for a name: it cannot be a name's account.
		{"root", 0, "a.example.test", 9004, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: blue's own account cannot ask for a name.
		{"self", selfUID, "a.example.test", 9005, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: the nobody account cannot ask for a name.
		{"nobody", nobodyUID, "a.example.test", 9000, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6 (Proposed item 3): a caller whose number has no entry in the account file cannot ask.
		{"no entry", 1500, "a.example.test", 9006, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: a caller whose number has two entries in the account file cannot ask.
		{"two entries", twoEntries, "a.example.test", 9001, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: a caller whose entry's name appears twice cannot ask.
		{"name twice", twinUID, "a.example.test", 9002, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: a caller whose name is outside the pattern of an account's name cannot ask.
		{"bad name", badUID, "a.example.test", 9003, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: a mode other than open or link is refused.
		{"mode", ownerUID, "a.example.test", 8080, "static", ErrRequestMode},
		// Proves SPEC §6: a name under another zone is refused.
		{"other zone", ownerUID, "a.other.test", 8080, grant.ModeLink, ErrRequestName},
		// Proves SPEC §6: a name two labels under the zone is refused.
		{"deeper", ownerUID, "x.a.example.test", 8080, grant.ModeLink, ErrRequestName},
		// Proves SPEC §6: the reserved label is refused.
		{"reserved", ownerUID, "tunnel.example.test", 8080, grant.ModeLink, ErrRequestName},
		// Proves SPEC §6: a name the grant already serves is refused.
		{"served", ownerUID, linkHost, 8080, grant.ModeLink, ErrRequestName},
		// Proves SPEC §6: a privileged port is refused.
		{"port 80", ownerUID, "a.example.test", 80, grant.ModeLink, ErrRequestPort},
		// Proves SPEC §6: port 1023 is privileged and refused.
		{"port 1023", ownerUID, "a.example.test", 1023, grant.ModeLink, ErrRequestPort},
		// Proves SPEC §6: a port nobody listens on is refused.
		{"nobody listens", ownerUID, "a.example.test", 8081, grant.ModeLink, ErrPortNotYours},
		// Proves SPEC §6: a port another account listens on is refused.
		{"another's port", otherUID, "a.example.test", 8080, grant.ModeLink, ErrPortNotYours},
		// Proves SPEC §6 (review of phase B): a port where only another account's socket takes the connection to 127.0.0.1 is refused, whoever else listens.
		{"taken by another", ownerUID, "a.example.test", 9101, grant.ModeLink, ErrPortNotYours},
	} {
		id, err := w.blue.Register(tc.caller, mustName(t, tc.name), tc.port, tc.mode)
		if err != tc.want || id != "" {
			t.Errorf("%s: %q, %v; want %v", tc.what, id, err, tc.want)
		}
	}
	// Proves SPEC §6: the asker passes the check of the port when the socket that takes blue's own connection to 127.0.0.1 on that port is the asker's: a bystander listening on another address of the port (127.0.0.2, ::1, or 0.0.0.0 beside the asker's 127.0.0.1) does not refuse the request.
	for _, port := range []int{9100, 9102} {
		if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), port, grant.ModeLink); err != nil {
			t.Fatalf("port %d with a bystander on another address: %v", port, err)
		}
		if err := w.blue.CancelRequest(ownerUID, mustName(t, "a.example.test")); err != nil {
			t.Fatal(err)
		}
	}
	// Proves SPEC §8 ("Proposed: the owner is checked at every connection"): when the kernel cannot be asked, a request is refused and the log says why.
	w.fail.Store(true)
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != ErrPortNotYours {
		t.Fatalf("the kernel unasked: %v", err)
	}
	if !slices.ContainsFunc(w.log.all(), func(l string) bool {
		return strings.Contains(l, "request refused") && strings.Contains(l, ownedReasonUnasked)
	}) {
		t.Fatal("the log does not say why")
	}
	w.fail.Store(false)
	if len(w.pending()) != 0 {
		t.Fatalf("a refused request was kept: %v", w.pending())
	}
	// Proves SPEC §6 (review of phase B): blue closes every connection it made to judge a port.
	if n := w.open(); n != 0 {
		t.Fatalf("%d connections left open", n)
	}
	// Proves AGENTS.md rule 2: nothing the log holds of a refusal is beyond the parsed name, the port and the number.
	for _, l := range w.log.all() {
		if strings.Contains(l, "static") {
			t.Fatalf("the log repeats the mode sent: %q", l)
		}
	}
}

// Proves SPEC §6: a request by the account listening on the port is made,
// with the asker's name from the account file and number from the kernel,
// and the report that follows at once carries it; a second request for the
// same name is refused, whoever asks.
func TestRegisterMade(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	w.listen(8081, otherUID)
	before := w.blue.impl.timeNow().Unix()
	id, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink)
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(id) {
		t.Fatalf("%q, %v", id, err)
	}
	q := w.waitReport("the request in a report", func(r *grant.Report) bool { return len(r.Requests) == 1 }).Requests[0]
	want := grant.Request{ID: id, Name: "a.example.test", Port: 8080, Mode: grant.ModeLink, Account: grant.Account{Name: "svc", UID: ownerUID}, Made: q.Made}
	if q != want || q.Made < before {
		t.Fatalf("reported %+v; want %+v", q, want)
	}
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeOpen); err != ErrNameAskedFor {
		t.Fatalf("the same name again: %v", err)
	}
	if _, err := w.blue.Register(otherUID, mustName(t, "a.example.test"), 8081, grant.ModeOpen); err != ErrNameAskedFor {
		t.Fatalf("the same name by another: %v", err)
	}
	// Proves SPEC §6: an open request is made as a link one is.
	if _, err := w.blue.Register(otherUID, mustName(t, "b2.example.test"), 8081, grant.ModeOpen); err != nil {
		t.Fatal(err)
	}
	if n := len(w.pending()); n != 2 {
		t.Fatalf("%d pending", n)
	}
}

// Proves SPEC §6: the fifth request of an account is refused, and the
// seventeenth of the portal.
func TestRegisterLimits(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	for i := 1; i <= 4; i++ {
		if _, err := w.blue.Register(ownerUID, mustName(t, "s"+itoa(i)+".example.test"), 8080, grant.ModeLink); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.blue.Register(ownerUID, mustName(t, "s5.example.test"), 8080, grant.ModeLink); err != ErrTooManyRequests {
		t.Fatalf("the fifth: %v", err)
	}
	// Twelve more from three accounts make sixteen.
	for a := 1; a <= 3; a++ {
		uid := uint32(2000 + a)
		w.listen(3000+a, uid)
		for i := 1; i <= 4; i++ {
			if _, err := w.blue.Register(uid, mustName(t, "u"+itoa(a)+"n"+itoa(i)+".example.test"), 3000+a, grant.ModeOpen); err != nil {
				t.Fatal(err)
			}
		}
	}
	w.listen(3004, 2004)
	if _, err := w.blue.Register(2004, mustName(t, "late.example.test"), 3004, grant.ModeOpen); err != ErrTooManyRequests {
		t.Fatalf("the seventeenth: %v", err)
	}
	if n := len(w.pending()); n != 16 {
		t.Fatalf("%d pending", n)
	}
	w.waitReport("sixteen requests in a report", func(r *grant.Report) bool { return len(r.Requests) == 16 })
}

// Proves SPEC §6: a request lapses at exactly seven days by blue's time,
// and the report that follows no longer holds it.
func TestRequestLapses(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != nil {
		t.Fatal(err)
	}
	made := w.pending()[0].Made
	w.waitReport("the request in a report", func(r *grant.Report) bool { return len(r.Requests) == 1 })
	// The clock to one second before seven days after the request was made.
	w.clock.SetWall(time.Unix(made, 0).Add(7*24*time.Hour - time.Second))
	w.blue.impl.requestsPass()
	if len(w.pending()) != 1 {
		t.Fatal("the request lapsed before seven days")
	}
	w.clock.Advance(time.Second)
	testutil.Eventually(t, within, "the request to lapse", func() bool { return len(w.pending()) == 0 })
	w.lastHas("a report without the request")
	if w.log.count("request lapsed") != 1 {
		t.Fatal("the lapse was not logged")
	}
}

// Proves SPEC §6 ("Asking for a name, on the private machine": a request
// lapses seven days after it was made, by blue's time) and "Before phase B
// is built", item 6: with the wall clock set back below blue's time floor
// the request gains no life; it lapses seven days after it was made, by
// the floor.
func TestRequestLapseWithClockSetBack(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != nil {
		t.Fatal(err)
	}
	made := w.pending()[0].Made
	w.clock.SetWall(time.Unix(made, 0).Add(-30 * 24 * time.Hour))
	if now := w.blue.impl.timeNow().Unix(); now < made {
		t.Fatalf("blue's time %d went back below the request's %d", now, made)
	}
	w.clock.Advance(7*24*time.Hour - time.Second)
	w.blue.impl.requestsPass()
	if len(w.pending()) != 1 {
		t.Fatal("the request lapsed before seven days")
	}
	w.clock.Advance(time.Second)
	testutil.Eventually(t, within, "the request to lapse though the clock was set back", func() bool { return len(w.pending()) == 0 })
}

// Proves SPEC §6 ("Asking for a name, on the private machine": when a
// grant is accepted, blue drops the request for every name the grant
// holds), as `requestable` refuses them: a pending request for the label
// that a grant then takes as its wildcard is dropped, though blue serves
// no name of that spelling.
func TestGrantDropsRequestForWildcardLabel(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	for _, n := range []string{"w.example.test", "keep.example.test"} {
		if _, err := w.blue.Register(ownerUID, mustName(t, n), 8080, grant.ModeLink); err != nil {
			t.Fatal(err)
		}
	}
	w.sendAccepted(t, []grant.Entry{static(linkHost, grant.ModeLink, 8080), fixedEntry("f.w.example.test", 8080)},
		func(g *grant.Grant) { g.Wildcard = "w" })
	// Blue reports the grant's serial a moment before it drops the requests.
	testutil.Eventually(t, within, "the request for the wildcard's label to be dropped", func() bool {
		l := w.pending()
		return len(l) == 1 && l[0].Name == "keep.example.test"
	})
	if _, err := w.blue.Register(ownerUID, mustName(t, "w.example.test"), 8080, grant.ModeLink); err != ErrRequestName {
		t.Fatalf("the wildcard label asked for again: %v", err)
	}
}

// Proves SPEC §6: the asker can withdraw its request; a bystander cannot,
// and is told there is no such request; root can withdraw anyone's, and
// blue's own account too. The report follows.
func TestCancelRequest(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	a, b, c := mustName(t, "a.example.test"), mustName(t, "b2.example.test"), mustName(t, "c.example.test")
	for _, n := range []names.Name{a, b, c} {
		if _, err := w.blue.Register(ownerUID, n, 8080, grant.ModeLink); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.blue.CancelRequest(otherUID, a); err != ErrNoSuchRequest {
		t.Fatalf("a bystander's withdrawal: %v", err)
	}
	if err := w.blue.CancelRequest(ownerUID, mustName(t, "none.example.test")); err != ErrNoSuchRequest {
		t.Fatalf("a withdrawal of nothing: %v", err)
	}
	if len(w.pending()) != 3 {
		t.Fatal("a refused withdrawal withdrew")
	}
	if err := w.blue.CancelRequest(ownerUID, a); err != nil {
		t.Fatalf("the asker's withdrawal: %v", err)
	}
	if err := w.blue.CancelRequest(0, b); err != nil {
		t.Fatalf("root's withdrawal: %v", err)
	}
	if err := w.blue.CancelRequest(selfUID, c); err != nil {
		t.Fatalf("blue's own account's withdrawal: %v", err)
	}
	if err := w.blue.CancelRequest(ownerUID, a); err != ErrNoSuchRequest {
		t.Fatalf("a second withdrawal: %v", err)
	}
	w.lastHas("a report without the withdrawn requests")
	if len(w.pending()) != 0 {
		t.Fatal("requests left")
	}
}

// failingRequests makes every write of the requests file fail while failing
// is set.
func failingRequests(failing *atomic.Bool) func(*fixtureOpts) {
	return func(o *fixtureOpts) {
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				if name == requestsFile && failing.Load() {
					return errTestWrite
				}
				return orig(name, data)
			}
		}
	}
}

// Proves SPEC §6 ("Before phase B is built", item 9): a request that
// cannot be saved is not made, and a withdrawal that cannot be saved is
// refused and leaves the request.
func TestRequestNotSaved(t *testing.T) {
	var failing atomic.Bool
	w := startRequests(t, failingRequests(&failing))
	w.listen(8080, ownerUID)
	failing.Store(true)
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != ErrRequestNotSaved {
		t.Fatalf("an unsaved request: %v", err)
	}
	if len(w.pending()) != 0 {
		t.Fatal("an unsaved request was made")
	}
	failing.Store(false)
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != nil {
		t.Fatal(err)
	}
	failing.Store(true)
	if err := w.blue.CancelRequest(ownerUID, mustName(t, "a.example.test")); err != ErrRequestNotSaved {
		t.Fatalf("an unsaved withdrawal: %v", err)
	}
	if len(w.pending()) != 1 {
		t.Fatal("an unsaved withdrawal withdrew")
	}
}

// Proves SPEC §6: pending requests outlive a restart of blue, and are
// reported after it.
func TestRequestsAcrossRestart(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := &requestWorld{sink: newSink(false)}
	w.socks.Store(&[]playedSocket{listening("0.0.0.0", 8080, ownerUID)})
	cfg := func(o *fixtureOpts) { o.config = requestConfig(w) }
	f := s.start(c, cfg)
	id, err := f.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeOpen)
	if err != nil {
		t.Fatal(err)
	}
	f.stop()
	g := s.start(c, cfg)
	if l := g.blue.impl.requestList(); len(l) != 1 || l[0].ID != id {
		t.Fatalf("after the restart: %v", l)
	}
	g.waitReport("the request reported after the restart", func(r *grant.Report) bool { return len(r.Requests) == 1 && r.Requests[0].ID == id })
}

// Proves SPEC §6: a requests file that cannot be read at start is logged,
// the alarm is raised as "requests unread", and blue starts with none.
func TestRequestsUnread(t *testing.T) {
	dir := newState(t)
	if err := os.WriteFile(filepath.Join(dir.Path(), requestsFile), []byte("not a requests file"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := startRequests(t, func(o *fixtureOpts) { o.state = dir })
	if len(w.pending()) != 0 {
		t.Fatal("requests from a file that does not decode")
	}
	if raised(w.log, alarmRequests, requestsUnread) != 1 {
		t.Fatalf("the alarm: %q", w.log.all())
	}
	testutil.Eventually(t, within, "the alarm delivered", func() bool { return w.sink.count("portal-blue alarm: requests unread") == 1 })
	if w.log.count("the requests file is not valid; starting with no requests") != 1 {
		t.Fatal("not logged")
	}
}

// Proves SPEC §6 (Arriving): a grant that holds the name, whoever's account
// its entry names, drops the request; the report that follows no longer
// holds it, and a request for another name stays.
func TestGrantDropsRequest(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	for _, n := range []string{"a.example.test", "keep.example.test"} {
		if _, err := w.blue.Register(ownerUID, mustName(t, n), 8080, grant.ModeLink); err != nil {
			t.Fatal(err)
		}
	}
	w.waitReport("two requests reported", func(r *grant.Report) bool { return len(r.Requests) == 2 })
	e := static("a.example.test", grant.ModeLink, 8080)
	e.Account = &grant.Account{Name: "other", UID: otherUID}
	w.sendAccepted(t, []grant.Entry{static(linkHost, grant.ModeLink, 8080), e}, nil)
	// The grant is visible in the status a step before the request is
	// dropped (accept: remember, then dropGranted), so the drop, which is
	// logged once it is done, is waited for.
	testutil.Eventually(t, within, "the request dropped", func() bool { return w.log.count("request dropped: the grant holds the name") >= 1 })
	if l := w.pending(); len(l) != 1 || l[0].Name != "keep.example.test" {
		t.Fatalf("after the grant: %v", l)
	}
	w.lastHas("a report without the arrived request", "keep.example.test")
	if w.log.count("request dropped: the grant holds the name") != 1 {
		t.Fatal("the arrival was not logged")
	}
	// And the name, now served, cannot be asked for again.
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != ErrRequestName {
		t.Fatalf("a served name asked for: %v", err)
	}
}
