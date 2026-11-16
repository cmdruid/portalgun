package blue

import (
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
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

// ownerPasswd is the account file of the owner tests: svc (1001) and other
// (1002) as in passwdSample; nobody; accounts whose numbers or names appear
// twice or are outside the pattern; blue itself (900); and 13 more.
func ownerPasswd() string {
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

// ownerWorld is a blue with the owner tests' accounts, whose
// listening sockets the test sets, serving app.example.test. The test
// plays the kernel: a connection blue forwards on is taken by the listener
// played on its port (on 127.0.0.1, else 0.0.0.0, else ::) and accepted by
// that listener's owner. The first `unaccepted` questions about each
// connection show it not accepted yet (no inode).
type ownerWorld struct {
	*fixture
	socks atomic.Pointer[[]playedSocket] // the listening sockets
	fail  atomic.Bool                    // the kernel cannot be asked
	sink  *alarmSink
	// unaccepted is how many questions about each connection show it not
	// accepted yet.
	unaccepted atomic.Int64

	mu    sync.Mutex
	asked map[int]int64 // questions asked about each connection, by blue's own port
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

// peerOf plays the kernel's answer about the other end of blue's
// connection from local to remote.
func (w *ownerWorld) peerOf(local, remote netip.AddrPort) (Peer, error) {
	if w.fail.Load() {
		return Peer{}, errPeerAsk
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	l, found := taker(*w.socks.Load(), int(remote.Port()))
	if !found {
		return Peer{}, errPeerGone
	}
	uid := l.UID
	w.asked[int(local.Port())]++
	if w.asked[int(local.Port())] <= w.unaccepted.Load() {
		return Peer{State: TCPEstablished, Src: remote, Dst: local}, nil
	}
	return Peer{State: TCPEstablished, UID: uid, Inode: 1, Src: remote, Dst: local}, nil
}

func ownerConfig(w *ownerWorld) func(*Config) {
	w.asked = map[int]int64{}
	return func(c *Config) {
		c.UID = func() uint32 { return selfUID }
		c.AccountFile = func() ([]byte, error) { return []byte(ownerPasswd()), nil }
		c.PeerOf = w.peerOf
		withAlarm(w.sink)(c)
		c.ReportSoon = 10 * time.Millisecond
		c.LinksEvery = 10 * time.Millisecond
	}
}

func startOwners(t *testing.T, more func(*fixtureOpts)) *ownerWorld {
	t.Helper()
	w := &ownerWorld{sink: newSink(false)}
	w.socks.Store(&[]playedSocket{})
	o := fixtureOpts{config: ownerConfig(w)}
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
func (w *ownerWorld) listen(port int, uid uint32) {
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
