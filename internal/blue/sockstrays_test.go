package blue

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/sockpath"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §6 ("Proposed for phase K"): [review: strays in the directory
// of sockets] only a valid socket name and ".sock" names a socket; any
// other file is a stray, never looked at.
func TestSockFileName(t *testing.T) {
	for _, tc := range []struct {
		file, name string
		ok         bool
	}{
		{"svc.sock", "svc", true},
		{"a-b9.sock", "a-b9", true},
		{"svc", "", false},
		{".sock", "", false},
		{"Svc.sock", "", false},
		{"-svc.sock", "", false},
		{"svc.sock.sock", "", false},
		{"svc.socket", "", false},
		{"../svc.sock", "", false},
		{strings.Repeat("a", 64) + ".sock", "", false},
		{strings.Repeat("a", 251) + ".sock", "", false},
	} {
		name, ok := sockFileName(tc.file)
		if name != tc.name || ok != tc.ok {
			t.Errorf("%q: %q %v; want %q %v", tc.file, name, ok, tc.name, tc.ok)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: strays in the directory
// of sockets] whatever name a hostile account gives a file, it names a
// socket only as exactly a valid socket name and ".sock".
func FuzzSockFileName(f *testing.F) {
	for _, s := range []string{"svc.sock", ".sock", "a.sock.sock", "", strayName, "x\x00.sock"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, file string) {
		name, ok := sockFileName(file)
		if ok != (sockpath.ValidName(name) && file == name+".sock") || (!ok && name != "") {
			t.Fatalf("%q: %q %v", file, name, ok)
		}
	})
}

// Proves SPEC §6 ("Proposed for phase K"): [review: strays in the directory
// of sockets] the file of a granted socket name is expected only as a
// socket of its owner's that passes the file rule; another account's
// socket is misplaced; the owner's of the wrong mode or group is not ours
// to fix; anything that is not a socket is a stray.
func TestSockClassOf(t *testing.T) {
	const gid, owner = 4000, 1001
	sock := func(uid, g, perm uint32) sockpath.Facts {
		return sockpath.Facts{Type: sockpath.Socket, UID: uid, GID: g, Perm: perm}
	}
	for _, tc := range []struct {
		what   string
		f      sockpath.Facts
		owners []uint32
		want   sockClass
	}{
		{"the owner's", sock(owner, gid, 0o660), []uint32{owner}, sockExpected},
		{"one of two owners'", sock(owner, gid, 0o660), []uint32{7, owner}, sockExpected},
		{"another account's", sock(65000, gid, 0o660), []uint32{owner}, sockMisplaced},
		{"root's", sock(0, gid, 0o660), []uint32{owner}, sockMisplaced},
		{"no owner", sock(owner, gid, 0o660), nil, sockMisplaced},
		{"the owner's, open to others", sock(owner, gid, 0o666), []uint32{owner}, sockNotYours},
		{"the owner's, closed to blue", sock(owner, gid, 0o600), []uint32{owner}, sockNotYours},
		{"the owner's, another group", sock(owner, gid+1, 0o660), []uint32{owner}, sockNotYours},
		{"the owner's, set-id", sock(owner, gid, 0o4660), []uint32{owner}, sockNotYours},
		{"a regular file", sockpath.Facts{Type: sockpath.Regular, UID: owner, GID: gid, Perm: 0o660}, []uint32{owner}, sockStray},
		{"a directory", sockpath.Facts{Type: sockpath.Dir, UID: owner, GID: gid, Perm: 0o770}, []uint32{owner}, sockStray},
		{"a link", sockpath.Facts{Type: sockpath.Symlink, UID: owner, GID: gid, Perm: 0o777}, []uint32{owner}, sockStray},
		{"another kind", sockpath.Facts{Type: sockpath.Other, UID: owner, GID: gid, Perm: 0o660}, []uint32{owner}, sockStray},
	} {
		if got := sockClassOf(tc.f, tc.owners, gid); got != tc.want {
			t.Errorf("%s: %d; want %d", tc.what, got, tc.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: strays in the directory
// of sockets] the alarm's cause is a misplaced socket, more than sixteen
// strays, or a listing cut short; the owner's own mistakes are not.
func TestStrayAlarm(t *testing.T) {
	for _, tc := range []struct {
		what string
		l    sockLook
		want bool
	}{
		{"nothing", sockLook{}, false},
		{"expected only", sockLook{expected: 3}, false},
		{"the owner's mistakes", sockLook{notYours: 40}, false},
		{"sixteen strays", sockLook{strays: strayAllowance}, false},
		{"seventeen strays", sockLook{strays: strayAllowance + 1}, true},
		{"one misplaced", sockLook{misplaced: []sockMisplacement{{"svc", 65000}}}, true},
		{"cut short", sockLook{cut: true}, true},
	} {
		if got := strayAlarm(tc.l); got != tc.want {
			t.Errorf("%s: %v; want %v", tc.what, got, tc.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: strays in the directory
// of sockets] each entry is grouped by sockOwners, and an entry with no
// account grants no one a socket.
func TestSockOwners(t *testing.T) {
	a, b := grant.Account{Name: "a", UID: 1001}, grant.Account{Name: "b", UID: 1002}
	g := &grant.Grant{Entries: []grant.Entry{
		{Name: "p.example.test", Kind: grant.KindStatic, Port: 80, Account: &a},
		{Name: "s.example.test", Kind: grant.KindStatic, Socket: "svc", Account: &a},
		{Name: "t.example.test", Kind: grant.KindStatic, Socket: "svc", Account: &b},
		{Name: "u.example.test", Kind: grant.KindStatic, Socket: "svc", Account: &a},
		{Name: "v.example.test", Kind: grant.KindStatic, Socket: "lone"},
	}}
	got := sockOwners(g)
	if len(got) != 1 || len(got["svc"]) != 2 || got["svc"][0] != 1001 || got["svc"][1] != 1002 {
		t.Fatalf("%v", got)
	}
	if len(sockOwners(nil)) != 0 {
		t.Fatal("no grant has owners")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: strays in the directory
// of sockets] a fixed name's socket belongs to the wildcard's account, so
// its owner's file is expected and another account's is misplaced.
func TestSockOwnersFixed(t *testing.T) {
	w := grant.Account{Name: "w", UID: 1001}
	g := &grant.Grant{WildcardAccount: &w, Entries: []grant.Entry{
		{Name: "door.example.test", Kind: grant.KindFixed, Socket: "door"},
	}}
	owners := sockOwners(g)["door"]
	if len(owners) != 1 || owners[0] != 1001 {
		t.Fatalf("owners of door: %v; want [1001]", owners)
	}
	const gid = 4000
	sock := func(uid uint32) sockpath.Facts {
		return sockpath.Facts{Type: sockpath.Socket, UID: uid, GID: gid, Perm: 0o660}
	}
	if got := sockClassOf(sock(1001), owners, gid); got != sockExpected {
		t.Errorf("the owner's door.sock: %d; want expected", got)
	}
	if got := sockClassOf(sock(1002), owners, gid); got != sockMisplaced {
		t.Errorf("another account's door.sock: %d; want misplaced", got)
	}
}

// sockTestDir is a directory for real sockets: t.TempDir, or a shorter one
// if a socket's path there would not fit the kernel's 107 bytes.
func sockTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if len(dir) > 80 {
		d, err := os.MkdirTemp("", "pgs")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(d) })
		dir = d
	}
	return dir
}

// sockAt makes a socket at path, of mode perm, that lasts the test.
func sockAt(t *testing.T, path string, perm os.FileMode) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
}

// strayName is a stray's name a hostile account chose; it must never
// reach the log.
const strayName = "HOSTILE-stray-name-7f3a"

// Proves SPEC §6 ("Proposed for phase K"): [review: strays in the directory
// of sockets] against real files, the listing classifies a granted name's
// socket, another account's socket of a granted name, the owner's socket of
// the wrong mode, and as strays a regular file, a directory, a link and a
// socket of a name no entry has, and a name that is no socket name; it
// follows no link and removes nothing; more names than it reads is cut
// short.
func TestLookSockDir(t *testing.T) {
	me := uint32(os.Getuid())
	if me == 0 {
		t.Skip("run as root, every socket is root's")
	}
	dir := sockTestDir(t)
	sockAt(t, filepath.Join(dir, "svc.sock"), 0o660)
	sockAt(t, filepath.Join(dir, "taken.sock"), 0o660)
	sockAt(t, filepath.Join(dir, "bad.sock"), 0o666)
	sockAt(t, filepath.Join(dir, "other.sock"), 0o660)
	if err := os.WriteFile(filepath.Join(dir, "plain.sock"), []byte("x"), 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, strayName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "dir.sock"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "svc.sock"), filepath.Join(dir, "link.sock")); err != nil {
		t.Fatal(err)
	}
	f, err := sockpath.Lstat(filepath.Join(dir, "svc.sock"))
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string][]uint32{
		"svc": {me}, "taken": {me + 1}, "bad": {me}, "plain": {me}, "dir": {me}, "link": {me},
	}
	l, err := lookSockDir(dir, owners, f.GID)
	if err != nil {
		t.Fatal(err)
	}
	want := sockLook{expected: 1, notYours: 1, strays: 5, misplaced: []sockMisplacement{{"taken", me}}}
	if l.expected != want.expected || l.notYours != want.notYours || l.strays != want.strays || l.cut ||
		!l.troubleEqual(want) {
		t.Fatalf("%+v; want %+v", l, want)
	}
	if !strayAlarm(l) {
		t.Fatal("a misplaced socket raises no alarm")
	}
	if _, err := os.Lstat(filepath.Join(dir, strayName)); err != nil {
		t.Fatalf("a stray was touched: %v", err)
	}

	// More names than one look reads.
	many := t.TempDir()
	for i := range maxSockDirNames + 1 {
		if err := os.WriteFile(filepath.Join(many, strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l, err = lookSockDir(many, owners, f.GID)
	if err != nil || !l.cut || l.strays != maxSockDirNames || !strayAlarm(l) {
		t.Fatalf("more than the bound: %+v, %v", l, err)
	}

	// A link to a directory is not listed.
	ln := filepath.Join(t.TempDir(), "ln")
	if err := os.Symlink(dir, ln); err != nil {
		t.Fatal(err)
	}
	if _, err := lookSockDir(ln, owners, f.GID); err == nil {
		t.Fatal("a link to the directory was followed")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [review: strays in the directory
// of sockets] at its look at the directory, blue raises "sockets strays"
// while more than sixteen strays or another account's socket of a granted
// name lie there, logs a summary only when it changes, with the misplaced
// socket's name and account but never a stray's name, and clears the alarm
// when the next look finds none; it removes nothing.
func TestSockStraysThroughBlue(t *testing.T) {
	w := startKeys(t)
	p := w.blue.impl
	alarmActive := func() bool {
		p.amu.Lock()
		defer p.amu.Unlock()
		return p.alarmStates[alarmSockets].state.active
	}
	const summary = "the directory of sockets holds files that are not granted sockets"

	// Clean: nothing said, nothing raised.
	p.accountsLook()
	if logged(w.log, summary) || alarmActive() {
		t.Fatalf("a clean directory: %q", w.log.all())
	}

	// Seventeen strays, one with a hostile name.
	if err := os.WriteFile(filepath.Join(w.socks.dir, strayName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range strayAllowance {
		if err := os.WriteFile(filepath.Join(w.socks.dir, "s"+strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p.accountsLook()
	p.accountsLook()
	if raised(w.log, alarmSockets, socketsStrays) != 1 || !alarmActive() {
		t.Fatalf("seventeen strays: %q", w.log.all())
	}
	if !logged(w.log, summary, "strays=17", "misplaced=0") {
		t.Fatalf("no summary: %q", w.log.all())
	}
	n := 0
	for _, l := range w.log.all() {
		if strings.Contains(l, summary) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the summary logged %d times for one finding", n)
	}

	// Removed (by root, as it were): the alarm clears.
	if err := os.Remove(filepath.Join(w.socks.dir, strayName)); err != nil {
		t.Fatal(err)
	}
	for i := range strayAllowance {
		os.Remove(filepath.Join(w.socks.dir, "s"+strconv.Itoa(i)))
	}
	p.accountsLook()
	if alarmActive() || !logged(w.log, "the directory of sockets holds only granted sockets") {
		t.Fatalf("cleaned: %q", w.log.all())
	}

	// The name's socket, now granted to another account: misplaced.
	w.sendGrant(w.entries(65000)...)
	testutil.Eventually(t, within, "the grant to another account accepted", func() bool {
		p.judge.Lock()
		defer p.judge.Unlock()
		so := sockOwners(p.accepted)["svc"]
		return len(so) == 1 && so[0] == 65000
	})
	p.accountsLook()
	if !alarmActive() || !logged(w.log, summary, "misplaced=1", "misplaced_sockets=svc "+strconv.Itoa(int(w.socks.me))) {
		t.Fatalf("misplaced: %q", w.log.all())
	}
	if _, err := os.Lstat(w.socks.path("svc")); err != nil {
		t.Fatalf("blue removed the socket: %v", err)
	}
	for _, l := range w.log.all() {
		if strings.Contains(l, strayName) {
			t.Fatalf("a stray's name reached the log: %q", l)
		}
	}
}
