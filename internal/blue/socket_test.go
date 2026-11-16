package blue

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/sockpath"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// testSockets is a directory of sockets of this test's account, outside
// /tmp, under ancestors that are all root's or this account's and writable
// by neither group nor others: a socket in it passes the rule of a socket's
// path (SPEC §6, "Proposed for phase N") for a blue whose own account is
// another one (selfUID). The account file is played so that "pblue" is
// this test's account, the owner of the sockets.
type testSockets struct {
	dir    string
	me     uint32
	passwd string
}

func newTestSockets(t *testing.T) *testSockets {
	t.Helper()
	me := uint32(os.Geteuid())
	if me == selfUID {
		t.Skip("this test's account has the number the tests give blue's own")
	}
	dir := filepath.Join(sockBase(t), "svc")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	s := &testSockets{dir: dir, me: me}
	s.passwd = "root:x:0:0:root:/root:/bin/sh\n" +
		"pblue:x:" + strconv.Itoa(int(me)) + ":" + strconv.Itoa(int(me)) + "::/:/bin/false\n" +
		"svc:x:1001:1001::/home/svc:/bin/sh\n"
	return s
}

// sockBase is a directory of this test's own, outside /tmp, whose every
// ancestor is root's or this account's and writable by neither group nor
// others: the module's, the home or the cache directory, the first that
// passes. The test is skipped, with the reason, where there is none.
func sockBase(t *testing.T) string {
	t.Helper()
	me := uint32(os.Geteuid())
	if me == 0 {
		t.Skip("running as root: every socket this test makes is root's, which the rule refuses")
	}
	var cands []string
	if wd, err := os.Getwd(); err == nil {
		for d := wd; d != "/"; d = filepath.Dir(d) {
			if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
				cands = append(cands, d)
				break
			}
		}
	}
	if h, err := os.UserHomeDir(); err == nil {
		cands = append(cands, h)
	}
	if c, err := os.UserCacheDir(); err == nil {
		cands = append(cands, c)
	}
	for _, c := range cands {
		if c == "/tmp" || strings.HasPrefix(c, "/tmp/") || !ancestorsPass(c, me) {
			continue
		}
		d, err := os.MkdirTemp(c, ".pgsock")
		if err != nil {
			continue
		}
		t.Cleanup(func() { os.RemoveAll(d) })
		return d
	}
	t.Skip("no directory outside /tmp (the module's, the home or the cache directory) has ancestors that are all root's or this account's and writable by neither group nor others")
	return ""
}

// ancestorsPass reports whether d and every directory above it is root's
// or me's, not a link, and writable by neither group nor others.
func ancestorsPass(d string, me uint32) bool {
	for {
		var st unix.Stat_t
		if unix.Lstat(d, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR ||
			(st.Uid != 0 && st.Uid != me) || st.Mode&0o022 != 0 {
			return false
		}
		if d == "/" {
			return true
		}
		d = filepath.Dir(d)
	}
}

// path is the socket name's path in the directory.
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

// config makes blue another account than the sockets' owner and plays the
// account files.
func (s *testSockets) config(c *Config) {
	c.OwnUID = selfUID
	c.AccountFile = func() ([]byte, error) { return []byte(s.passwd), nil }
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

// Proves SPEC §6 ("Proposed for phase N"): the serving path's connection to
// a socket: one of another account's, in a directory that passes, is
// connected to with nothing written; each refusal gives its word, is
// recorded with it, and connects to nothing.
func TestSocketDialer(t *testing.T) {
	s := newTestSockets(t)
	ln := s.listen(t, "svc", 0o660)
	var seen []string
	dial := func(own uint32, name string) (net.Conn, string) {
		d := socketDialer{own: &sockpath.Own{UID: own}, record: func(path, word string) {
			if path != s.path(name) {
				t.Errorf("recorded under another path")
			}
			seen = append(seen, word)
		}}
		return d.open(context.Background(), s.path(name))
	}

	// Proves SPEC §6 ("Proposed for phase N"): a socket of another account than blue's, under directories that pass, is connected to, and nothing is written on the connection.
	got := acceptOne(ln)
	c, w := dial(selfUID, "svc")
	if c == nil || w != grant.WordOK {
		t.Fatalf("refused: %q", w)
	}
	c.Close()
	if b := <-got; len(b) != 0 {
		t.Fatalf("blue wrote %d bytes", len(b))
	}

	// Proves SPEC §6 ("Proposed for phase N"): a socket owned by blue's own account is refused.
	if c, w := dial(s.me, "svc"); c != nil || w != grant.WordOwnedByBlue {
		t.Errorf("blue's own: %v, %q", c != nil, w)
	}
	// Proves SPEC §6 ("Proposed for phase N"): a symbolic link to the socket is refused.
	if err := os.Symlink(s.path("svc"), s.path("svc-link")); err != nil {
		t.Fatal(err)
	}
	if c, w := dial(selfUID, "svc-link"); c != nil || w != grant.WordSymlink {
		t.Errorf("a link: %v, %q", c != nil, w)
	}
	// Proves SPEC §6 ("Proposed for phase N"): no file at the path is missing.
	if c, w := dial(selfUID, "svc-absent"); c != nil || w != grant.WordMissing {
		t.Errorf("absent: %v, %q", c != nil, w)
	}
	if !firstConnection(t, s, ln, "svc") {
		t.Error("blue connected to a socket it refused")
	}
	// Proves SPEC §6 ("Proposed for phase N"): a socket file with nothing listening is "nothing listening".
	quiet := s.listen(t, "svc-quiet", 0o660)
	quiet.SetUnlinkOnClose(false)
	quiet.Close()
	if c, w := dial(selfUID, "svc-quiet"); c != nil || w != grant.WordNothingListening {
		t.Errorf("nothing listening: %v, %q", c != nil, w)
	}
	// Proves SPEC §6 ("Proposed for phase N"): a dialer without blue's facts refuses every connection.
	if c, w := (socketDialer{}).open(context.Background(), s.path("svc")); c != nil || w != grant.WordFailed {
		t.Errorf("no facts: %v, %q", c != nil, w)
	}
	want := []string{grant.WordOK, grant.WordOwnedByBlue, grant.WordSymlink, grant.WordMissing, grant.WordNothingListening}
	if strings.Join(seen, "|") != strings.Join(want, "|") {
		t.Errorf("recorded %q", seen)
	}
}

// socketService serves "on a socket" on a listener of s, and counts the
// requests it received.
func socketService(t *testing.T, s *testSockets, name string) *counter {
	t.Helper()
	ln := s.listen(t, name, 0o660)
	n := &counter{}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.add()
		_, _ = io.WriteString(w, "on a socket")
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })
	return n
}

const sockName = "sock.example.test"

// socketEntry is an open static entry of name on the socket at path.
func socketEntry(name, path string) grant.Entry {
	e := static(name, grant.ModeOpen, 0)
	e.Port, e.Socket = 0, path
	return e
}

// Proves SPEC §6 ("Proposed for phase N"): a socket portal of another
// account than blue's, under directories that pass, is served; the report
// carries the walk's word and the last connection's.
func TestSocketServedAndReported(t *testing.T) {
	s := newTestSockets(t)
	svc := socketService(t, s, "svc")
	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		s.config(c)
		c.ReportSoon = 10 * time.Millisecond
	}})
	f.sendGrant(socketEntry(sockName, s.path("svc")))
	f.waitServing(sockName)
	f.waitReport("the walk's word", func(r *grant.Report) bool {
		return len(r.Served) == 1 && r.Served[0].To.Socket == s.path("svc") && r.Served[0].Path == grant.WordOK && r.Served[0].Connect == ""
	})
	resp, body := get(t, f.client(sockName, false), "https://"+sockName+"/", nil)
	if resp.StatusCode != http.StatusOK || body != "on a socket" || svc.get() != 1 {
		t.Fatalf("%d %q, %d requests", resp.StatusCode, body, svc.get())
	}
	f.waitReport("the connection's word", func(r *grant.Report) bool {
		return len(r.Served) == 1 && r.Served[0].Path == grant.WordOK && r.Served[0].Connect == grant.WordOK
	})
}

// Proves SPEC §6 ("Proposed for phase N"): a socket of blue's own account
// is refused at every request with 502, the service never contacted;
// "socket refused" is logged with the name and the word, never the path,
// at most once in busyLogEvery; no alarm is raised; the report says
// "owned by portal-blue" for the path and the last connection.
func TestSocketOwnedByBlueRefused(t *testing.T) {
	s := newTestSockets(t)
	svc := socketService(t, s, "svc")
	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		s.config(c)
		c.OwnUID = s.me
		c.ReportSoon = 10 * time.Millisecond
	}})
	f.sendGrant(socketEntry(sockName, s.path("svc")))
	f.waitServing(sockName)
	f.waitReport("the walk's word", func(r *grant.Report) bool {
		return len(r.Served) == 1 && r.Served[0].Path == grant.WordOwnedByBlue
	})
	for range 3 {
		resp, body := get(t, f.client(sockName, false), "https://"+sockName+"/", nil)
		if resp.StatusCode != http.StatusBadGateway || body != bodyBadGateway {
			t.Fatalf("%d %q", resp.StatusCode, body)
		}
	}
	if svc.get() != 0 {
		t.Fatal("the service was contacted")
	}
	f.waitReport("the connection's word", func(r *grant.Report) bool {
		return len(r.Served) == 1 && r.Served[0].Connect == grant.WordOwnedByBlue
	})
	if n := f.log.count("socket refused"); n != 1 {
		t.Fatalf("socket refused logged %d times", n)
	}
	if !logged(f.log, "socket refused", "name="+sockName, "word="+grant.WordOwnedByBlue) {
		t.Fatalf("the refusal's line: %q", f.log.all())
	}
	if !logged(f.log, "socket path refused", "name="+sockName, "word="+grant.WordOwnedByBlue) {
		t.Fatalf("the pass's line: %q", f.log.all())
	}
	for _, l := range f.log.all() {
		if strings.Contains(l, s.dir) {
			t.Fatalf("the log repeats the path: %q", l)
		}
		if strings.Contains(l, "alarm raised") {
			t.Fatalf("an alarm: %q", l)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): the pass walks every socket path
// every SocketsEvery, and the report follows the file: a socket that
// appears passes at the next pass, one replaced by a link is refused.
func TestSocketsPassFollowsTheFile(t *testing.T) {
	s := newTestSockets(t)
	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		s.config(c)
		c.SocketsEvery = 20 * time.Millisecond
		c.ReportSoon = 10 * time.Millisecond
	}})
	f.sendGrant(socketEntry(sockName, s.path("svc")))
	f.waitServing(sockName)
	f.waitReport("missing", func(r *grant.Report) bool { return len(r.Served) == 1 && r.Served[0].Path == grant.WordMissing })
	ln := s.listen(t, "svc", 0o660)
	f.waitReport("ok", func(r *grant.Report) bool { return len(r.Served) == 1 && r.Served[0].Path == grant.WordOK })
	ln.Close()
	testutil.Eventually(t, within, "the socket removed", func() bool {
		_, err := os.Lstat(s.path("svc"))
		return os.IsNotExist(err)
	})
	s.listen(t, "other", 0o660)
	if err := os.Symlink(s.path("other"), s.path("svc")); err != nil {
		t.Fatal(err)
	}
	f.waitReport("symbolic link", func(r *grant.Report) bool {
		return len(r.Served) == 1 && r.Served[0].Path == grant.WordSymlink
	})
}
