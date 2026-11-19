package sockpath

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cmdruid/portalgun/internal/grant"
)

// The pure rule's facts: a path of three components under "/", each
// directory root's or the socket owner's, none writable by others.
const (
	blueUID  = 900
	svcUID   = 1001
	thirdUID = 1002
)

var stateID = FileID{Dev: 1, Ino: 77}

func ownForJudge() Own {
	return Own{UID: blueUID, Dirs: []string{"/var/lib/portal-blue", RuntimeDir}, IDs: []FileID{stateID}}
}

func dir(uid, perm uint32, ino uint64) Step {
	return Step{Type: Dir, UID: uid, Perm: perm, ID: FileID{Dev: 1, Ino: ino}}
}

// passing is what the walk of /run/svc/svc.sock finds when it passes.
func passing() []Step {
	return []Step{
		dir(0, 0o755, 2),      // "/"
		dir(0, 0o755, 3),      // run
		dir(svcUID, 0o750, 4), // svc
		{Type: Socket, UID: svcUID, Perm: 0o660, ID: FileID{Dev: 1, Ino: 5}}, // svc.sock
	}
}

const sockPath = "/run/svc/svc.sock"

// Proves SPEC §6 ("Proposed for phase N"): the rule of a socket's path, one
// row for each word it gives (N-25).
func TestJudge(t *testing.T) {
	with := func(f func(s []Step) []Step) []Step { return f(passing()) }
	rows := []struct {
		name  string
		path  string
		steps []Step
		want  string
	}{
		// Proves SPEC §6 ("Proposed for phase N"): a socket whose directories are root's or its owner's, none writable by others, owned by neither root nor blue, passes.
		{"passes", sockPath, passing(), grant.WordOK},
		// Proves SPEC §6 ("Proposed for phase N"): a directory owned by root alone, or by the socket's owner alone, passes.
		{"directories all root's", sockPath, with(func(s []Step) []Step { s[2].UID = 0; return s }), grant.WordOK},

		// Proves SPEC §6 ("Proposed for phase N"): a path that is not plain is refused before any walk: relative.
		{"relative", "run/svc/svc.sock", passing(), grant.WordFailed},
		// Proves SPEC §6 ("Proposed for phase N"): a path with ".." is refused.
		{"dot dot", "/run/../svc.sock", passing(), grant.WordFailed},
		// Proves SPEC §6 ("Proposed for phase N"): a path with a trailing "/" is refused.
		{"trailing slash", "/run/svc/", passing(), grant.WordFailed},
		// Proves SPEC §6 ("Proposed for phase N"): a path of more than 256 bytes is refused.
		{"over-long", "/" + strings.Repeat("a/", 127) + "ab", passing(), grant.WordFailed},
		// Proves SPEC §6 ("Proposed for phase N"): a path with a NUL is refused.
		{"NUL", "/run/svc/s\x00.sock", passing(), grant.WordFailed},

		// Proves SPEC §6 ("Proposed for phase N"): a socket under blue's state directory is refused.
		{"under state", "/var/lib/portal-blue/x.sock", passing(), grant.WordOwnDirectory},
		// Proves SPEC §6 ("Proposed for phase N"): blue's state directory itself is refused.
		{"state itself", "/var/lib/portal-blue", passing(), grant.WordOwnDirectory},
		// Proves SPEC §6 ("Proposed for phase N"): a socket under /run/portal-blue is refused.
		{"under runtime", "/run/portal-blue/control.sock", passing(), grant.WordOwnDirectory},
		// Proves SPEC §6 ("Proposed for phase N"): a directory of blue's by identity (a bind mount or another name of it) is refused.
		{"state by identity", sockPath, with(func(s []Step) []Step { s[2].ID = stateID; return s }), grant.WordOwnDirectory},

		// Proves SPEC §6 ("Proposed for phase N"): a component that does not exist is missing.
		{"missing", sockPath, []Step{dir(0, 0o755, 2), dir(0, 0o755, 3), {Errno: unix.ENOENT}}, grant.WordMissing},
		// Proves SPEC §6 ("Proposed for phase P"): a component missing in a directory that has been removed (link count 0) is directory replaced (D-9).
		{"directory replaced", sockPath, []Step{dir(0, 0o755, 2), dir(0, 0o755, 3), {Type: Dir, UID: svcUID, Perm: 0o750, ID: FileID{Dev: 1, Ino: 4}, Removed: true}, {Errno: unix.ENOENT}}, grant.WordDirectoryReplaced},
		// Proves SPEC §6 ("Proposed for phase P"): a component missing in a directory that has not been removed is still missing (D-9).
		{"missing in a live directory", sockPath, []Step{dir(0, 0o755, 2), dir(0, 0o755, 3), dir(svcUID, 0o750, 4), {Errno: unix.ENOENT}}, grant.WordMissing},
		// Proves SPEC §6 ("Proposed for phase P"): a removed directory changes no other refusal: a component blue may not search for in it is not reachable (D-9).
		{"not reachable in a removed directory", sockPath, []Step{dir(0, 0o755, 2), dir(0, 0o755, 3), {Type: Dir, UID: svcUID, Perm: 0o750, Removed: true}, {Errno: unix.EACCES}}, grant.WordNotReachable},
		// Proves SPEC §6 ("Proposed for phase N"): a component blue may not search for is not reachable.
		{"not reachable", sockPath, []Step{dir(0, 0o755, 2), dir(0, 0o755, 3), {Errno: unix.EACCES}}, grant.WordNotReachable},
		// Proves SPEC §6 ("Proposed for phase N"): any other error of a step is failed.
		{"other error", sockPath, []Step{dir(0, 0o755, 2), {Errno: unix.EIO}}, grant.WordFailed},
		// Proves SPEC §6 ("Proposed for phase N"): an ELOOP is taken for a symbolic link.
		{"eloop", sockPath, []Step{dir(0, 0o755, 2), {Errno: unix.ELOOP}}, grant.WordSymlink},
		// Proves SPEC §6 ("Proposed for phase N"): an ENOTDIR is not a directory.
		{"enotdir", sockPath, []Step{dir(0, 0o755, 2), {Errno: unix.ENOTDIR}}, grant.WordNotDirectory},
		// Proves SPEC §6 ("Proposed for phase N"): a symbolic link as a middle component is refused.
		{"link in the middle", sockPath, []Step{dir(0, 0o755, 2), dir(0, 0o755, 3), {Type: Symlink, UID: svcUID}}, grant.WordSymlink},
		// Proves SPEC §6 ("Proposed for phase N"): a symbolic link as the first component is refused.
		{"link first", sockPath, []Step{dir(0, 0o755, 2), {Type: Symlink}}, grant.WordSymlink},
		// Proves SPEC §6 ("Proposed for phase N"): a symbolic link as the last component is refused.
		{"link last", sockPath, with(func(s []Step) []Step { s[3].Type = Symlink; return s }), grant.WordSymlink},
		// Proves SPEC §6 ("Proposed for phase N"): an inner component that is not a directory is refused.
		{"inner not a directory", sockPath, []Step{dir(0, 0o755, 2), dir(0, 0o755, 3), {Type: Other, UID: svcUID}}, grant.WordNotDirectory},
		// Proves SPEC §6 ("Proposed for phase N"): the last component a regular file, a FIFO or anything else is not a socket.
		{"last not a socket", sockPath, with(func(s []Step) []Step { s[3].Type = Other; return s }), grant.WordNotSocket},
		// Proves SPEC §6 ("Proposed for phase N"): the last component a directory is not a socket.
		{"last a directory", sockPath, with(func(s []Step) []Step { s[3].Type = Dir; return s }), grant.WordNotSocket},
		// Proves SPEC §6 ("Proposed for phase N"): a socket owned by root is refused.
		{"owned by root", sockPath, with(func(s []Step) []Step { s[3].UID = 0; return s }), grant.WordOwnedByRoot},
		// Proves SPEC §6 ("Proposed for phase N"): a socket owned by blue's own account is refused.
		{"owned by blue", sockPath, with(func(s []Step) []Step { s[2].UID, s[3].UID = blueUID, blueUID; return s }), grant.WordOwnedByBlue},
		// Proves SPEC §6 ("Proposed for phase N"): a directory owned by a third account is refused.
		{"directory of a third account", sockPath, with(func(s []Step) []Step { s[2].UID = thirdUID; return s }), grant.WordDirectoryOwner},
		// Proves SPEC §6 ("Proposed for phase N"): "/" owned by another than root or the socket's owner is refused.
		{"root directory of another", sockPath, with(func(s []Step) []Step { s[0].UID = thirdUID; return s }), grant.WordDirectoryOwner},
		// Proves SPEC §6 ("Proposed for phase N"): a directory writable by its group is refused.
		{"directory writable by group", sockPath, with(func(s []Step) []Step { s[2].Perm = 0o770; return s }), grant.WordDirectoryWritable},
		// Proves SPEC §6 ("Proposed for phase N"): a directory writable by others is refused.
		{"directory writable by others", sockPath, with(func(s []Step) []Step { s[1].Perm = 0o757; return s }), grant.WordDirectoryWritable},
		// Proves SPEC §6 ("Proposed for phase N"): a sticky world-writable directory (/tmp's kind) is refused.
		{"sticky world-writable", sockPath, with(func(s []Step) []Step { s[1].Perm = 0o1777; return s }), grant.WordDirectoryWritable},

		// Proves SPEC §6 ("Proposed for phase N"): facts that do not cover the path, with no step failing, are failed.
		{"no steps", sockPath, nil, grant.WordFailed},
		{"too few steps", sockPath, passing()[:3], grant.WordFailed},
		{"too many steps", sockPath, append(passing(), dir(0, 0o755, 9)), grant.WordFailed},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			if got := Judge(row.path, ownForJudge(), row.steps); got != row.want {
				t.Fatalf("Judge = %q, want %q", got, row.want)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a directory beside blue's own
// whose name merely begins with its name is not blue's.
func TestJudgeOwnDirectoryByPrefixOnly(t *testing.T) {
	steps := []Step{dir(0, 0o755, 2), dir(0, 0o755, 3), dir(svcUID, 0o750, 4), {Type: Socket, UID: svcUID}}
	if got := Judge("/run/portal-blue-x/s.sock", ownForJudge(), steps); got != grant.WordOK {
		t.Fatalf("Judge = %q", got)
	}
}

// ---- the walk, against real directories ----

// base is a directory of this test's own, outside /tmp, whose every
// ancestor is root's or this account's and writable by neither group nor
// others, so that a socket in it can pass the rule with blue as another
// account. The test is skipped, with the reason, where there is none.
func base(t *testing.T) string {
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

// own is the rule's Own for the walk tests: blue is another account than
// this test's, with no directory of its own on the way.
func own() Own { return Own{UID: uint32(os.Geteuid()) + 1} }

// listen makes a socket at path and returns its listener.
func listen(t *testing.T, path string) *net.UnixListener {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// serviceDir makes dir/svc of mode 0750 and returns it.
func serviceDir(t *testing.T, base string) string {
	t.Helper()
	d := filepath.Join(base, "svc")
	if err := os.Mkdir(d, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o750); err != nil {
		t.Fatal(err)
	}
	return d
}

// openFDs is how many descriptors the process has open.
func openFDs(t *testing.T) int {
	t.Helper()
	es, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("/proc/self/fd cannot be read here")
	}
	return len(es)
}

// accepted accepts one connection on ln, in the background, and returns
// what it read from it until it was closed.
func accepted(ln *net.UnixListener) <-chan string {
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- "<none>"
			return
		}
		b, _ := io.ReadAll(c)
		// Closed before the answer is sent, so that a test that counts
		// open descriptors after it does not count this one.
		c.Close()
		got <- string(b)
	}()
	return got
}

// nextIsMine reports whether the next connection ln accepts is one this
// test makes now, to path: none was made before it (it would be queued
// first).
func nextIsMine(t *testing.T, ln *net.UnixListener, path string) bool {
	t.Helper()
	got := accepted(ln)
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("mine")); err != nil {
		t.Fatal(err)
	}
	c.Close()
	return <-got == "mine"
}

// connect opens path and connects to what it opened, closing the walk.
func connect(path string, o Own) (net.Conn, string) {
	op, w := Open(path, o)
	if op == nil {
		return nil, w
	}
	defer op.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return op.Connect(ctx)
}

// Proves SPEC §6 ("Proposed for phase N"): a socket in a directory of its
// owner's, under ancestors that pass, owned by another account than blue's,
// passes; the connection reaches it, nothing is written on it, and every
// descriptor of the walk is closed.
func TestOpenPasses(t *testing.T) {
	sock := filepath.Join(serviceDir(t, base(t)), "s.sock")
	ln := listen(t, sock)
	before := openFDs(t)
	got := accepted(ln)
	c, w := connect(sock, own())
	if c == nil || w != grant.WordOK {
		t.Fatalf("refused: %q", w)
	}
	c.Close()
	if b := <-got; b != "" {
		t.Fatalf("something was written: %q", b)
	}
	if n := openFDs(t); n != before {
		t.Fatalf("%d descriptors open after, %d before", n, before)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): the walk opens "/" and one
// descriptor for each component, and stops at the first that is not a
// directory.
func TestWalkSteps(t *testing.T) {
	d := serviceDir(t, base(t))
	sock := filepath.Join(d, "s.sock")
	listen(t, sock)
	steps, fds := walk(sock)
	for _, fd := range fds {
		unix.Close(fd)
	}
	if want := strings.Count(sock, "/") + 1; len(steps) != want || len(fds) != want {
		t.Fatalf("%d steps and %d descriptors, want %d", len(steps), len(fds), want)
	}
	if steps[len(steps)-1].Type != Socket || steps[len(steps)-1].UID != uint32(os.Geteuid()) {
		t.Fatalf("last step %+v", steps[len(steps)-1])
	}
	// A regular file in the middle ends the walk at it.
	f := filepath.Join(d, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	steps, fds = walk(f + "/beyond")
	for _, fd := range fds {
		unix.Close(fd)
	}
	if want := strings.Count(f, "/") + 1; len(steps) != want || steps[len(steps)-1].Type != Other {
		t.Fatalf("%d steps, want %d ending at the file", len(steps), want)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): each refusal of the walk on real
// files gives its word, connects to nothing, and leaves no descriptor open.
func TestOpenRefusals(t *testing.T) {
	b := base(t)
	d := serviceDir(t, b)
	sock := filepath.Join(d, "s.sock")
	ln := listen(t, sock)
	me := uint32(os.Geteuid())

	mk := func(name string, perm os.FileMode) string {
		p := filepath.Join(b, name)
		if err := os.Mkdir(p, perm); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, perm); err != nil {
			t.Fatal(err)
		}
		return p
	}
	groupW := mk("groupw", 0o770)
	listen(t, filepath.Join(groupW, "s.sock"))
	otherW := mk("otherw", 0o757)
	listen(t, filepath.Join(otherW, "s.sock"))
	sticky := mk("sticky", os.ModeSticky|0o777)
	listen(t, filepath.Join(sticky, "s.sock"))
	closed := mk("closed", 0o750)
	listen(t, filepath.Join(closed, "s.sock"))
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(closed, 0o700) })

	if err := os.Symlink(sock, filepath.Join(d, "last-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(d, filepath.Join(b, "middle-link")); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(d, "regular")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(d, "adir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(d, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}

	rows := []struct {
		name, path string
		own        Own
		want       string
	}{
		// Proves SPEC §6 ("Proposed for phase N"): a symbolic link as the last component is refused, not followed.
		{"link last", filepath.Join(d, "last-link"), own(), grant.WordSymlink},
		// Proves SPEC §6 ("Proposed for phase N"): a symbolic link as a middle component is refused, not followed.
		{"link in the middle", filepath.Join(b, "middle-link", "s.sock"), own(), grant.WordSymlink},
		// Proves SPEC §6 ("Proposed for phase N"): a directory writable by its group is refused.
		{"group-writable", filepath.Join(groupW, "s.sock"), own(), grant.WordDirectoryWritable},
		// Proves SPEC §6 ("Proposed for phase N"): a directory writable by others is refused.
		{"other-writable", filepath.Join(otherW, "s.sock"), own(), grant.WordDirectoryWritable},
		// Proves SPEC §6 ("Proposed for phase N"): a sticky world-writable directory is refused.
		{"sticky world-writable", filepath.Join(sticky, "s.sock"), own(), grant.WordDirectoryWritable},
		// Proves SPEC §6 ("Proposed for phase N"): a directory blue may not search is not reachable.
		{"not searchable", filepath.Join(closed, "s.sock"), own(), grant.WordNotReachable},
		// Proves SPEC §6 ("Proposed for phase N"): a regular file is not a socket.
		{"regular file", regular, own(), grant.WordNotSocket},
		// Proves SPEC §6 ("Proposed for phase N"): a directory is not a socket.
		{"directory", filepath.Join(d, "adir"), own(), grant.WordNotSocket},
		// Proves SPEC §6 ("Proposed for phase N"): a FIFO is not a socket.
		{"fifo", filepath.Join(d, "fifo"), own(), grant.WordNotSocket},
		// Proves SPEC §6 ("Proposed for phase N"): a socket owned by blue's own account is refused.
		{"owned by blue", sock, Own{UID: me}, grant.WordOwnedByBlue},
		// Proves SPEC §6 ("Proposed for phase N"): a path that does not exist is missing.
		{"missing", filepath.Join(d, "none.sock"), own(), grant.WordMissing},
		// Proves SPEC §6 ("Proposed for phase N"): an inner component that is a file is not a directory.
		{"file in the middle", regular + "/s.sock", own(), grant.WordNotDirectory},
		// Proves SPEC §6 ("Proposed for phase N"): a socket under blue's state directory is refused before any walk.
		{"under state", sock, Own{UID: me + 1, Dirs: []string{b}}, grant.WordOwnDirectory},
		// Proves SPEC §6 ("Proposed for phase N"): a directory of blue's is refused by its identity, whatever path leads to it (a bind mount needs root; here the path differs from every one blue knows by name).
		{"state by identity", sock, Own{UID: me + 1, Dirs: []string{"/elsewhere"}, IDs: []FileID{idOf(t, d)}}, grant.WordOwnDirectory},
		// Proves SPEC §6 ("Proposed for phase N"): a relative path is refused.
		{"relative", "svc/s.sock", own(), grant.WordFailed},
		// Proves SPEC §6 ("Proposed for phase N"): a path with ".." is refused.
		{"dot dot", d + "/../svc/s.sock", own(), grant.WordFailed},
		// Proves SPEC §6 ("Proposed for phase N"): a path with a trailing "/" is refused.
		{"trailing slash", d + "/", own(), grant.WordFailed},
		// Proves SPEC §6 ("Proposed for phase N"): a path over 256 bytes is refused.
		{"over-long", "/" + strings.Repeat("a/", 127) + "ab", own(), grant.WordFailed},
		// Proves SPEC §6 ("Proposed for phase N"): a path with a NUL is refused.
		{"NUL", sock + "\x00", own(), grant.WordFailed},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			before := openFDs(t)
			c, w := connect(row.path, row.own)
			if c != nil {
				c.Close()
				t.Fatalf("connected")
			}
			if w != row.want {
				t.Fatalf("word %q, want %q", w, row.want)
			}
			if n := openFDs(t); n != before {
				t.Fatalf("%d descriptors open after, %d before", n, before)
			}
		})
	}
	// Proves SPEC §6 ("Proposed for phase N"): no refusal reached the socket: the next connection it takes is this test's.
	if !nextIsMine(t, ln, sock) {
		t.Fatal("a refused walk connected to the socket")
	}
}

func idOf(t *testing.T, p string) FileID {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	return FileID{Dev: st.Dev, Ino: st.Ino}
}

// Proves SPEC §6 ("Proposed for phase N"): a socket file with nothing
// listening on it gives "nothing listening".
func TestConnectNothingListening(t *testing.T) {
	sock := filepath.Join(serviceDir(t, base(t)), "s.sock")
	ln := listen(t, sock)
	ln.SetUnlinkOnClose(false)
	ln.Close()
	if c, w := connect(sock, own()); c != nil || w != grant.WordNothingListening {
		t.Fatalf("%v %q", c != nil, w)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a socket replaced by another
// between the walk and the connection: the connection reaches the file the
// walk opened, never the new one.
func TestConnectReachesTheFileJudged(t *testing.T) {
	sock := filepath.Join(serviceDir(t, base(t)), "s.sock")
	first := listen(t, sock)
	first.SetUnlinkOnClose(false)
	op, w := Open(sock, own())
	if op == nil {
		t.Fatalf("refused: %q", w)
	}
	defer op.Close()
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	second := listen(t, sock)
	gotFirst := accepted(first)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, w := op.Connect(ctx)
	if c == nil {
		// Neither is acceptable too; the second never is (checked below).
		t.Logf("no connection: %q", w)
	} else {
		if _, err := c.Write([]byte("blue")); err != nil {
			t.Fatal(err)
		}
		c.Close()
		if b := <-gotFirst; b != "blue" {
			t.Fatalf("the first socket received %q", b)
		}
	}
	if !nextIsMine(t, second, sock) {
		t.Fatal("the connection reached the socket bound after the walk")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): the socket's last component
// replaced by a symbolic link after the walk: the connection reaches the
// file the walk opened, not the link's target, and a new walk refuses the
// link.
func TestConnectDoesNotFollowALinkPutAfter(t *testing.T) {
	d := serviceDir(t, base(t))
	sock := filepath.Join(d, "s.sock")
	judged := listen(t, sock)
	judged.SetUnlinkOnClose(false)
	elsewhere := listen(t, filepath.Join(d, "other.sock"))
	op, w := Open(sock, own())
	if op == nil {
		t.Fatalf("refused: %q", w)
	}
	defer op.Close()
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(d, "other.sock"), sock); err != nil {
		t.Fatal(err)
	}
	got := accepted(judged)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, w := op.Connect(ctx)
	if c == nil {
		t.Fatalf("no connection to the file judged: %q", w)
	}
	if _, err := c.Write([]byte("blue")); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if b := <-got; b != "blue" {
		t.Fatalf("the judged socket received %q", b)
	}
	if !nextIsMine(t, elsewhere, filepath.Join(d, "other.sock")) {
		t.Fatal("the connection followed the link")
	}
	if c, w := connect(sock, own()); c != nil || w != grant.WordSymlink {
		t.Fatalf("a new walk: %v %q", c != nil, w)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): when /proc/self/fd cannot be
// used, the connection fails with "failed", ProcUsable says so, and nothing
// is connected to by path.
func TestConnectWithoutProc(t *testing.T) {
	sock := filepath.Join(serviceDir(t, base(t)), "s.sock")
	ln := listen(t, sock)
	if !ProcUsable() {
		t.Skip("/proc/self/fd is not usable on this machine")
	}
	was := procFD
	procFD = "/nonexistent/fd/"
	t.Cleanup(func() { procFD = was })
	if ProcUsable() {
		t.Fatal("ProcUsable with no /proc/self/fd")
	}
	if c, w := connect(sock, own()); c != nil || w != grant.WordFailed {
		t.Fatalf("%v %q", c != nil, w)
	}
	if !nextIsMine(t, ln, sock) {
		t.Fatal("blue connected by path")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a socket blue may not write is
// "not reachable" at the connection.
func TestConnectNotWritable(t *testing.T) {
	sock := filepath.Join(serviceDir(t, base(t)), "s.sock")
	listen(t, sock)
	if err := os.Chmod(sock, 0o500); err != nil {
		t.Fatal(err)
	}
	if c, w := connect(sock, own()); c != nil || w != grant.WordNotReachable {
		t.Fatalf("%v %q", c != nil, w)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): Own holds blue's state directory
// and /run/portal-blue by path, and the state directory by identity.
func TestNewOwn(t *testing.T) {
	st := t.TempDir()
	o := NewOwn(4321, st)
	if o.UID != 4321 || len(o.Dirs) != 2 || o.Dirs[0] != st || o.Dirs[1] != RuntimeDir {
		t.Fatalf("%+v", o)
	}
	if len(o.IDs) == 0 || o.IDs[0] != idOf(t, st) {
		t.Fatalf("no identity of the state directory: %+v", o.IDs)
	}
	if o := NewOwn(1, "relative"); len(o.Dirs) != 1 || o.Dirs[0] != RuntimeDir {
		t.Fatalf("%+v", o)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): the walk reports directory
// replaced when the directory it reaches has been removed while something
// holds it, as a bind mount holds the directory it bound when its original
// is made again (D-9). A real directory is held open by the walk's own
// descriptor, removed, looked at again with fstat, and the walk goes on
// into it: the kernel gives link count 0 and ENOENT, and the rule names it.
func TestWalkDirectoryReplaced(t *testing.T) {
	top := t.TempDir()
	d := filepath.Join(top, "svc")
	if err := os.Mkdir(d, 0o750); err != nil {
		t.Fatal(err)
	}
	steps, fds := walk(d)
	defer func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}()
	if len(fds) == 0 || steps[len(steps)-1].Type != Dir || steps[len(steps)-1].Removed {
		t.Fatalf("the directory was not reached alive: %+v", steps)
	}
	if err := os.Remove(d); err != nil {
		t.Fatal(err)
	}
	// The held descriptor still reaches the directory, now removed.
	steps[len(steps)-1] = stepOf(fds[len(fds)-1])
	if !steps[len(steps)-1].Removed {
		t.Fatalf("a removed directory held open is not seen as removed: %+v", steps[len(steps)-1])
	}
	steps, fds = walkOn(steps, fds, []string{"svc.sock"})
	path := filepath.Join(d, "svc.sock")
	if got := Judge(path, Own{UID: blueUID}, steps); got != grant.WordDirectoryReplaced {
		t.Fatalf("Judge = %q, want %q", got, grant.WordDirectoryReplaced)
	}
	// The same path walked from "/" now: the directory is gone by name, and
	// the word is missing, not directory replaced.
	if _, w := Open(path, Own{UID: blueUID}); w != grant.WordMissing {
		t.Fatalf("Open = %q, want %q", w, grant.WordMissing)
	}
}
