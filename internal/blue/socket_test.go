package blue

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/sockpath"
)

// testSockets is a directory of sockets as the installation makes it, made
// by and for this test's account: owned by it, of mode 3733, its group the
// account's own (the account files are played so that the group has no
// member but "pblue", blue's account, which is this test's account).
type testSockets struct {
	dir    string
	gid    uint32
	me     uint32
	passwd string
	group  string
}

func newTestSockets(t *testing.T) *testSockets {
	t.Helper()
	// Short, so that a socket's path fits the kernel's 107 bytes.
	dir, err := os.MkdirTemp("", "pgs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, sockpath.DirMode|os.ModeSetgid|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	f, err := sockpath.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if f.Perm != sockpath.DirMode {
		t.Skipf("the directory's mode cannot be set to 3733 here (%o)", f.Perm)
	}
	me := uint32(os.Getuid())
	other := f.GID + 1
	s := &testSockets{dir: dir, gid: f.GID, me: me}
	s.passwd = "root:x:0:0:root:/root:/bin/sh\n" +
		"pblue:x:" + strconv.Itoa(int(me)) + ":" + strconv.Itoa(int(other)) + "::/:/bin/false\n" +
		"svc:x:1001:1001::/home/svc:/bin/sh\n"
	s.group = "root:x:0:\n" +
		"pblue-sock:x:" + strconv.Itoa(int(f.GID)) + ":\n" +
		"pblue:x:" + strconv.Itoa(int(other)) + ":\n"
	if d := socketDirOf(f, nil, []byte(s.passwd), true, []byte(s.group), true, []byte("1\n"), true, me); !d.ok {
		t.Fatalf("the test's directory of sockets does not pass: %s", d.reason)
	}
	return s
}

// path is the file of the socket name.
func (s *testSockets) path(name string) string { return filepath.Join(s.dir, name+".sock") }

// listen makes the socket name in the directory, of mode perm, and returns
// its listener, which accepts nothing until the test does.
func (s *testSockets) listen(t *testing.T, name string, perm os.FileMode) *net.UnixListener {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.path(name), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := os.Chmod(s.path(name), perm); err != nil {
		t.Fatal(err)
	}
	return ln
}

// config plays the account files and points blue at the directory.
func (s *testSockets) config(c *Config) {
	c.UID = func() uint32 { return s.me }
	c.AccountFile = func() ([]byte, error) { return []byte(s.passwd), nil }
	c.GroupFile = func() ([]byte, error) { return []byte(s.group), nil }
	c.ProtectedSymlinks = func() ([]byte, error) { return []byte("1\n"), nil }
	c.SocketDir = s.dir
}

// dialer is the forwarder's socketDialer for the directory, with the real
// lstat, connection and kernel, unless ask replaces the kernel.
func (s *testSockets) dialer(ask func(uint32, time.Duration) (UnixSocket, error)) socketDialer {
	if ask == nil {
		ask = kernelUnixPeer(time.Now)
	}
	d := &socketDir{ok: true, gid: s.gid}
	return socketDialer{
		path: s.dir, dir: func() *socketDir { return d }, lstat: sockpath.Lstat, dial: dialUnix,
		inode: unixInode, unixPeerOf: ask, now: time.Now, after: machineAfter,
	}
}

// acceptOne accepts one connection on ln, in the background, and returns
// what it read from it before it was closed.
func acceptOne(ln *net.UnixListener) <-chan []byte {
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		got <- b
	}()
	return got
}

// Proves SPEC §6 ("Proposed for phase K"): the directory of sockets passes
// only as blue's, of mode 3733, with account files that were read, blue's
// account named, and a group with no member but blue's account; each
// refusal has its fixed reason.
func TestSocketDirOf(t *testing.T) {
	const self, gid = 900, 950
	dir := sockpath.Facts{Type: sockpath.Dir, UID: self, GID: gid, Perm: sockpath.DirMode}
	passwd := "pblue:x:900:900::/:/bin/false\nsvc:x:1001:1001::/:/bin/sh\n"
	group := "pblue-sock:x:950:\npblue:x:900:\n"
	with := func(f func(*sockpath.Facts)) sockpath.Facts { d := dir; f(&d); return d }
	for _, tc := range []struct {
		what           string
		dir            sockpath.Facts
		lerr           error
		passwd, group  string
		pok, gok       bool
		ok             bool
		reason         string
		gidWhenPassing uint32
	}{
		// Proves SPEC §6 ("Proposed for phase K"): the directory as installed passes, with its group.
		{"as installed", dir, nil, passwd, group, true, true, true, "", gid},
		// Proves SPEC §6 ("Proposed for phase K"): [standing rule 8] a directory that cannot be looked at refuses.
		{"no directory", sockpath.Facts{}, os.ErrNotExist, passwd, group, true, true, false, "the directory of sockets cannot be looked at", 0},
		// Proves SPEC §6 ("Proposed for phase K"): [standing rule 8] account files that cannot be read refuse.
		{"no passwd", dir, nil, passwd, group, false, true, false, "the account files cannot be read", 0},
		{"no group file", dir, nil, passwd, group, true, false, false, "the account files cannot be read", 0},
		// Proves SPEC §6 ("Proposed for phase K"): a directory that is not blue's, or of another mode, or a link, refuses.
		{"another's", with(func(d *sockpath.Facts) { d.UID = 1001 }), nil, passwd, group, true, true, false, sockpath.ErrDirOwner.Error(), 0},
		{"mode 1777", with(func(d *sockpath.Facts) { d.Perm = 0o1777 }), nil, passwd, group, true, true, false, sockpath.ErrDirMode.Error(), 0},
		{"a link", with(func(d *sockpath.Facts) { d.Type = sockpath.Symlink }), nil, passwd, group, true, true, false, sockpath.ErrDirNotDir.Error(), 0},
		// Proves SPEC §6 ("Proposed for phase K"): [standing rule 8] blue's account that cannot be named refuses.
		{"blue unnamed", dir, nil, "svc:x:1001:1001::/:/bin/sh\n", group, true, true, false, "blue's account cannot be named", 0},
		// Proves SPEC §6 ("Proposed for phase K"): a group with another member, by the group file or by an account's own group, refuses.
		{"another member", dir, nil, passwd, "pblue-sock:x:950:svc\n", true, true, false, sockpath.ErrGroupMembers.Error(), 0},
		{"another's own group", dir, nil, passwd + "eve:x:1002:950::/:/bin/sh\n", group, true, true, false, sockpath.ErrGroupMembers.Error(), 0},
	} {
		got := socketDirOf(tc.dir, tc.lerr, []byte(tc.passwd), tc.pok, []byte(tc.group), tc.gok, []byte("1\n"), true, self)
		want := socketDir{ok: tc.ok, gid: tc.gidWhenPassing, reason: tc.reason}
		if got != want {
			t.Errorf("%s: %+v; want %+v", tc.what, got, want)
		}
	}
	unprotected := sockpath.ErrSymlinks.Error()
	for _, tc := range []struct {
		what   string
		b      string
		ok     bool
		reason string
	}{
		// Proves SPEC §6 ("Proposed for phase M"): the directory of sockets passes with fs.protected_symlinks at 1.
		{"1", "1\n", true, ""},
		// Proves SPEC §6 ("Proposed for phase M"): the directory of sockets fails while fs.protected_symlinks is 0, cannot be read, or is anything but 1.
		{"0", "0\n", true, unprotected},
		{"missing", "", false, unprotected},
		{"garbage", "on\n", true, unprotected},
	} {
		got := socketDirOf(dir, nil, []byte(passwd), true, []byte(group), true, []byte(tc.b), tc.ok, self)
		want := socketDir{reason: tc.reason}
		if tc.reason == "" {
			want = socketDir{ok: true, gid: gid}
		}
		if got != want {
			t.Errorf("protected_symlinks %s: %+v; want %+v", tc.what, got, want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): blue reads fs.protected_symlinks
// through Config.ProtectedSymlinks at each look at the directory of
// sockets; while it is not 1 the directory does not pass, with the fixed
// reason, and no socket is connected to, served or asked for; once it is 1
// the directory passes again.
func TestSocketDirProtectedSymlinks(t *testing.T) {
	s := newTestSockets(t)
	type answer struct {
		b   []byte
		err error
	}
	var now atomic.Pointer[answer]
	now.Store(&answer{b: []byte("0\n")})
	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		s.config(c)
		c.AccountsEvery = time.Hour
		c.ProtectedSymlinks = func() ([]byte, error) { a := now.Load(); return a.b, a.err }
	}})
	p := f.blue.impl
	look := func() *socketDir {
		passwd, ok := p.readAccounts()
		p.socketsLook(passwd, ok)
		return p.sockDir.Load()
	}
	ln := s.listen(t, "svc", 0o660)
	for _, tc := range []struct {
		what string
		a    answer
	}{
		{"0", answer{b: []byte("0\n")}},
		{"missing", answer{err: os.ErrNotExist}},
		{"garbage", answer{b: []byte("\x00\xff")}},
	} {
		now.Store(&tc.a)
		if d := look(); d == nil || d.ok || d.reason != sockpath.ErrSymlinks.Error() {
			t.Errorf("%s: %+v", tc.what, d)
		}
		// Proves SPEC §6 ("Proposed for phase M"): a socket is neither asked for nor served while the setting is not 1.
		if ok, why := p.socketYours("svc", s.me); ok || why != sockReasonDir {
			t.Errorf("%s: socketYours %v, %q", tc.what, ok, why)
		}
		if c, why := p.socketDialer(time.Now, machineAfter).open(context.Background(), "svc", s.me, true); c != nil || why != sockReasonDir {
			t.Errorf("%s: open %v, %q", tc.what, c != nil, why)
		}
	}
	if !firstConnection(t, s, ln, "svc") {
		t.Error("blue connected to a socket while the directory did not pass")
	}
	now.Store(&answer{b: []byte("1\n")})
	if d := look(); d == nil || !d.ok {
		t.Errorf("at 1: %+v", d)
	}
}

// Proves SPEC §6 ("Proposed for phase K"), against the kernel of this
// machine: a connection to a socket of the name's account, accepted by its
// process, is returned with nothing sent; the file of another account,
// open to others, or of another group than the directory's, is refused
// before any connection; so is every socket while the directory has not
// passed, a name without an owner, a file that is not there or not a
// socket.
func TestSocketDialerFile(t *testing.T) {
	s := newTestSockets(t)
	if _, err := kernelUnixPeer(time.Now)(1, peerAskLimit); errors.Is(err, errPeerAsk) {
		t.Skipf("the kernel cannot be asked here: %v", err)
	}
	ctx := context.Background()
	ln := s.listen(t, "svc", 0o660)

	// Proves SPEC §6 ("Proposed for phase K"): accepted by a process of the name's account, the connection is returned unwritten.
	got := acceptOne(ln)
	c, why := s.dialer(nil).open(ctx, "svc", s.me, true)
	if c == nil {
		t.Fatalf("refused: %s", why)
	}
	c.Close()
	if b := <-got; len(b) != 0 {
		t.Fatalf("blue wrote %d bytes", len(b))
	}

	// Proves SPEC §6 ("Proposed for phase K"): the socket of another account than the name's is refused at its file.
	if c, why := s.dialer(nil).open(ctx, "svc", 65000, true); c != nil || why != sockReasonNotYours {
		t.Errorf("for account 65000: %v, %q", c != nil, why)
	}
	// Proves SPEC §6 ("Proposed for phase K"): root's or nobody's name never owns a socket.
	for _, owner := range []uint32{0, 65534} {
		if c, why := s.dialer(nil).open(ctx, "svc", owner, true); c != nil || why != sockReasonNotYours {
			t.Errorf("for account %d: %v, %q", owner, c != nil, why)
		}
	}
	// Proves SPEC §6 ("Proposed for phase K"): a socket open to others is refused.
	s.listen(t, "open", 0o666)
	if c, why := s.dialer(nil).open(ctx, "open", s.me, true); c != nil || why != sockReasonOpenToOthers {
		t.Errorf("mode 0666: %v, %q", c != nil, why)
	}
	// Proves SPEC §6 ("Proposed for phase K"): a socket closed to blue's group is refused.
	s.listen(t, "closed", 0o600)
	if c, why := s.dialer(nil).open(ctx, "closed", s.me, true); c != nil || why != sockReasonClosedToBlue {
		t.Errorf("mode 0600: %v, %q", c != nil, why)
	}
	// Proves SPEC §6 ("Proposed for phase K"): a file that is not a socket, a link among them, is refused.
	if err := os.WriteFile(s.path("plain"), nil, 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.path("svc"), s.path("link")); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"plain", "link"} {
		if c, why := s.dialer(nil).open(ctx, n, s.me, true); c != nil || why != sockReasonNotSocket {
			t.Errorf("%s: %v, %q", n, c != nil, why)
		}
	}
	// Proves SPEC §6 ("Proposed for phase K"): no file of the name is no such socket.
	if c, why := s.dialer(nil).open(ctx, "absent", s.me, true); c != nil || why != sockReasonMissing {
		t.Errorf("absent: %v, %q", c != nil, why)
	}
	// Proves SPEC §6 ("Proposed for phase K"): [K-52] a name whose owner cannot be named is refused.
	if c, why := s.dialer(nil).open(ctx, "svc", 0, false); c != nil || why != sockReasonNoOwner {
		t.Errorf("no owner: %v, %q", c != nil, why)
	}
	// Proves SPEC §6 ("Proposed for phase K"): [standing rule 8] while the directory has not passed, every socket is refused.
	for _, d := range []*socketDir{nil, {reason: "x"}} {
		sd := s.dialer(nil)
		sd.dir = func() *socketDir { return d }
		if c, why := sd.open(ctx, "svc", s.me, true); c != nil || why != sockReasonDir {
			t.Errorf("directory %+v: %v, %q", d, c != nil, why)
		}
	}
	var zero socketDialer
	if c, why := zero.open(ctx, "svc", s.me, true); c != nil || why != sockReasonDir {
		t.Errorf("no dialer: %v, %q", c != nil, why)
	}

	// Proves SPEC §6 ("Proposed for phase K"): a socket whose group is not the directory's is refused.
	var otherGID uint32
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if uint32(g) != s.gid {
			otherGID = uint32(g)
			break
		}
	}
	if otherGID == 0 {
		t.Skip("this account has no second group to give a socket")
	}
	s.listen(t, "group", 0o660)
	if err := os.Chown(s.path("group"), -1, int(otherGID)); err != nil {
		t.Fatal(err)
	}
	if c, why := s.dialer(nil).open(ctx, "group", s.me, true); c != nil || why != sockReasonGroup {
		t.Errorf("another group: %v, %q", c != nil, why)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-49, K-50] against the kernel
// of this machine, a service that listens but does not accept is waited
// for, within the port's wait, and then refused with nothing written on
// the connection; the kernel's word that another account accepted, or that
// the accepted socket is the peer of another, refuses.
func TestSocketDialerKernel(t *testing.T) {
	s := newTestSockets(t)
	if _, err := kernelUnixPeer(time.Now)(1, peerAskLimit); errors.Is(err, errPeerAsk) {
		t.Skipf("the kernel cannot be asked here: %v", err)
	}
	ctx := context.Background()
	ln := s.listen(t, "svc", 0o660)

	// Proves SPEC §6 ("Proposed for phase K"): not accepted, refused within the wait and nothing written.
	start := time.Now()
	c, why := s.dialer(nil).open(ctx, "svc", s.me, true)
	took := time.Since(start)
	if c != nil || why != ownedReasonUnaccepted {
		t.Fatalf("unaccepted: %v, %q", c != nil, why)
	}
	if took > peerAcceptWait+defaultConnectWait {
		t.Errorf("the wait took %v", took)
	}
	if b := <-acceptOne(ln); len(b) != 0 {
		t.Fatalf("blue wrote %d bytes on a connection it refused", len(b))
	}

	// The kernel played: the peer's owner, or its peer, changed.
	real := kernelUnixPeer(time.Now)
	played := func(edit func(*UnixSocket)) func(uint32, time.Duration) (UnixSocket, error) {
		var mine uint32
		return func(ino uint32, limit time.Duration) (UnixSocket, error) {
			u, err := real(ino, limit)
			if mine == 0 {
				mine = ino
				return u, err
			}
			if err == nil && ino != mine {
				edit(&u)
			}
			return u, err
		}
	}
	for _, tc := range []struct {
		what string
		edit func(*UnixSocket)
		why  string
	}{
		// Proves SPEC §6 ("Proposed for phase K"): accepted by another account, refused.
		{"another account", func(u *UnixSocket) { u.UID = 65000 }, ownedReasonNotYours},
		// Proves SPEC §6 ("Proposed for phase K"): accepted by root, refused.
		{"root", func(u *UnixSocket) { u.UID = 0 }, ownedReasonNotYours},
		// Proves SPEC §6 ("Proposed for phase K"): a peer whose own peer is not blue's end, refused.
		{"peer of another", func(u *UnixSocket) { u.Peer++ }, ownedReasonOtherSocket},
	} {
		got := acceptOne(ln)
		c, why := s.dialer(played(tc.edit)).open(ctx, "svc", s.me, true)
		if c != nil || why != tc.why {
			t.Errorf("%s: %v, %q; want %q", tc.what, c != nil, why, tc.why)
		}
		if b := <-got; len(b) != 0 {
			t.Errorf("%s: blue wrote %d bytes", tc.what, len(b))
		}
	}
	// Proves SPEC §6 ("Proposed for phase K"): [standing rule 8] a kernel that cannot be asked refuses.
	got := acceptOne(ln)
	c, why = s.dialer(func(uint32, time.Duration) (UnixSocket, error) { return UnixSocket{}, errPeerAsk }).open(ctx, "svc", s.me, true)
	if c != nil || why != ownedReasonUnasked {
		t.Errorf("no kernel: %v, %q", c != nil, why)
	}
	<-got
}
