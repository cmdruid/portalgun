package blue

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// sockWorld is a blue with the real directory of sockets of this test's
// account (testSockets).
type sockWorld struct {
	*fixture
	socks *testSockets
}

// startSockWorld starts the world with blue as this test's account, whose
// directory of sockets then passes.
func startSockWorld(t *testing.T) *sockWorld {
	t.Helper()
	w := &sockWorld{socks: newTestSockets(t)}
	w.fixture = startFixture(t, fixtureOpts{config: func(c *Config) {
		w.socks.config(c)
		c.AccountsEvery = time.Hour
		c.ReportSoon = 10 * time.Millisecond
	}})
	testutil.Eventually(t, within, "the directory of sockets judged", func() bool {
		d := w.blue.impl.sockDir.Load()
		return d != nil && d.ok
	})
	return w
}

// firstConnection reports whether the next connection ln accepts is the
// test's own: none was made before it (blue's would be queued first).
func firstConnection(t *testing.T, s *testSockets, ln *net.UnixListener, name string) bool {
	t.Helper()
	got := acceptOne(ln)
	c, err := net.Dial("unix", s.path(name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("mark")); err != nil {
		t.Fatal(err)
	}
	c.Close()
	return string(<-got) == "mark"
}

// socketYours opens the serving path's connection to the socket name of
// blue's directory, with owner as the account that must serve it, and closes
// it at once. It returns true, or false and the reason the serving path
// logs.
func socketYours(p *portal, name string, owner uint32) (bool, string) {
	c, why := p.socketDialer().open(context.Background(), name, owner, true)
	if c == nil {
		return false, why
	}
	c.Close()
	return true, ""
}

// Proves SPEC §6 ("Proposed for phase M"): the serving path's check of a
// socket with an account as its owner. A socket of the account's passes with
// nothing written; every other case is refused with the serving path's own
// reason: the file another account's, a link, the directory failing its
// check, nothing listening, the wrong mode.
func TestSocketYours(t *testing.T) {
	w := startSockWorld(t)
	me := w.socks.me
	p := w.blue.impl
	ln := w.socks.listen(t, "svc", 0o660)

	// Proves SPEC §6 ("Proposed for phase M"): the account's socket passes, and nothing is written on the connection.
	got := acceptOne(ln)
	if ok, why := socketYours(p, "svc", me); !ok {
		t.Fatalf("refused: %s", why)
	}
	if b := <-got; len(b) != 0 {
		t.Fatalf("blue wrote %d bytes", len(b))
	}
	// Refused before any connection: the file is judged first.
	// Proves SPEC §6 ("Proposed for phase M"): a socket file of another account's is refused.
	if ok, why := socketYours(p, "svc", 65000); ok || why != sockReasonNotYours {
		t.Errorf("another's file: %v, %q", ok, why)
	}
	// Proves SPEC §6 ("Proposed for phase M"): a symbolic link is refused.
	if err := os.Symlink(w.socks.path("svc"), w.socks.path("svc-link")); err != nil {
		t.Fatal(err)
	}
	if ok, why := socketYours(p, "svc-link", me); ok || why != sockReasonNotSocket {
		t.Errorf("a link: %v, %q", ok, why)
	}
	// Proves SPEC §6 ("Proposed for phase M"): a socket open to others, or closed to blue's group, is refused.
	w.socks.listen(t, "svc-open", 0o666)
	w.socks.listen(t, "svc-closed", 0o600)
	if ok, why := socketYours(p, "svc-open", me); ok || why != sockReasonOpenToOthers {
		t.Errorf("mode 0666: %v, %q", ok, why)
	}
	if ok, why := socketYours(p, "svc-closed", me); ok || why != sockReasonClosedToBlue {
		t.Errorf("mode 0600: %v, %q", ok, why)
	}
	// Proves SPEC §6 ("Proposed for phase M"): no socket of the name is refused.
	if ok, why := socketYours(p, "svc-absent", me); ok || why != sockReasonMissing {
		t.Errorf("absent: %v, %q", ok, why)
	}
	// Proves SPEC §6 ("Proposed for phase M"): the directory of sockets failing its check refuses every socket.
	passed := p.sockDir.Load()
	p.sockDir.Store(&socketDir{reason: "x"})
	if ok, why := socketYours(p, "svc", me); ok || why != sockReasonDir {
		t.Errorf("directory: %v, %q", ok, why)
	}
	p.sockDir.Store(passed)
	if !firstConnection(t, w.socks, ln, "svc") {
		t.Error("blue connected to a socket it refused at its file")
	}
	// Proves SPEC §6 ("Proposed for phase M"): a socket file with nothing listening is refused.
	quiet := w.socks.listen(t, "svc-quiet", 0o660)
	quiet.SetUnlinkOnClose(false)
	quiet.Close()
	if ok, why := socketYours(p, "svc-quiet", me); ok || why != reasonNoTaker {
		t.Errorf("nothing listening: %v, %q", ok, why)
	}
	// Proves SPEC §6 ("Proposed for phase M"): a socket whose group is not the directory's is refused.
	var otherGID uint32
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if uint32(g) != w.socks.gid {
			otherGID = uint32(g)
			break
		}
	}
	if otherGID == 0 {
		t.Skip("this account has no second group to give a socket")
	}
	w.socks.listen(t, "svc-group", 0o660)
	if err := os.Chown(w.socks.path("svc-group"), -1, int(otherGID)); err != nil {
		t.Fatal(err)
	}
	if ok, why := socketYours(p, "svc-group", me); ok || why != sockReasonGroup {
		t.Errorf("another group: %v, %q", ok, why)
	}
}
