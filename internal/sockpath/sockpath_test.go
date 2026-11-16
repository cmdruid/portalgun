package sockpath

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const G = 2000

func TestValidName(t *testing.T) {
	rows := []struct {
		s  string
		ok bool
	}{
		// Proves SPEC §6 ("Proposed for phase K"): a socket name is one label of lower-case letters, digits and hyphens.
		{"web", true}, {"a", true}, {"a-b", true}, {"0x", true},
		{strings.Repeat("a", 63), true},
		// Proves SPEC §6 ("Proposed for phase K"): a socket name is at most 63 bytes.
		{strings.Repeat("a", 64), false},
		// Proves SPEC §6 ("Proposed for phase K"): a socket name does not begin or end with a hyphen, and is not empty.
		{"", false}, {"-a", false}, {"a-", false}, {"-", false},
		// Proves SPEC §6 ("Proposed for phase K"): a socket name has no upper case, dot, slash or other byte.
		{"A", false}, {"a.b", false}, {"a/b", false}, {"../x", false}, {"a_b", false}, {"é", false}, {"a\x00", false},
	}
	for _, r := range rows {
		if got := ValidName(r.s); got != r.ok {
			t.Errorf("ValidName(%q) = %v", r.s, got)
		}
	}
}

func TestFile(t *testing.T) {
	long := "/" + strings.Repeat("d", 90)
	rows := []struct {
		dir, name, want string
	}{
		// Proves SPEC §6 ("Proposed for phase K"): a name stands for <name>.sock in the directory of sockets.
		{DefaultDir, "web", DefaultDir + "/web.sock"},
		{"/a/b", "x1", "/a/b/x1.sock"},
		// Proves SPEC §6 ("Proposed for phase K"): an invalid name has no file.
		{DefaultDir, "Web", ""}, {DefaultDir, "", ""},
		// Proves SPEC §6 ("Proposed for phase K"): the directory is absolute and plain.
		{"run/x", "web", ""}, {"", "web", ""}, {"/", "web", ""}, {"/a//b", "web", ""}, {"/a/", "web", ""},
		{"/a/./b", "web", ""}, {"/a/../b", "web", ""}, {"/a b", "web", ""}, {"/a\x7f", "web", ""}, {"/é", "web", ""},
		// Proves SPEC §6 ("Proposed for phase K"): a path longer than 107 bytes is refused.
		{long, "web", long + "/web.sock"},
		{long + "dddddddddd", "web", ""},
	}
	for _, r := range rows {
		got, ok := File(r.dir, r.name)
		if got != r.want || ok != (r.want != "") {
			t.Errorf("File(%q,%q) = %q, %v", r.dir, r.name, got, ok)
		}
	}
	if p, ok := File("/"+strings.Repeat("d", 107-len("//web.sock")), "web"); !ok || len(p) != 107 {
		t.Errorf("107 bytes exactly should pass: %d %v", len(p), ok)
	}
}

func TestCheckDir(t *testing.T) {
	good := Facts{Type: Dir, UID: 900, GID: G, Perm: 0o3733}
	with := func(f func(*Facts)) Facts { d := good; f(&d); return d }
	rows := []struct {
		name string
		d    Facts
		want error
	}{
		// Proves SPEC §6 ("Proposed for phase K"): the directory of sockets passes when owned by blue, in the socket group, mode 3733.
		{"good", good, nil},
		// Proves SPEC §6 ("Proposed for phase K"): the directory is a directory, not a link.
		{"symlink", with(func(d *Facts) { d.Type = Symlink }), ErrDirNotDir},
		{"regular", with(func(d *Facts) { d.Type = Regular }), ErrDirNotDir},
		// Proves SPEC §6 ("Proposed for phase K"): the directory belongs to blue's account.
		{"owner", with(func(d *Facts) { d.UID = 901 }), ErrDirOwner},
		// Proves SPEC §6 ("Proposed for phase K"): the directory is in the socket group.
		{"group", with(func(d *Facts) { d.GID = G + 1 }), ErrDirGroup},
		// Proves SPEC §6 ("Proposed for phase K"): the directory's mode is exactly 3733.
		{"1777", with(func(d *Facts) { d.Perm = 0o1777 }), ErrDirMode},
		{"0733", with(func(d *Facts) { d.Perm = 0o0733 }), ErrDirMode},
		{"3777", with(func(d *Facts) { d.Perm = 0o3777 }), ErrDirMode},
		{"3730", with(func(d *Facts) { d.Perm = 0o3730 }), ErrDirMode},
	}
	for _, r := range rows {
		if err := CheckDir(r.d, 900, G); err != r.want {
			t.Errorf("%s: %v", r.name, err)
		}
	}
}

func TestCheckProtectedSymlinks(t *testing.T) {
	rows := []struct {
		name string
		b    string
		ok   bool
		want error
	}{
		// Proves SPEC §6 ("Proposed for phase M"): the directory of sockets is used only while fs.protected_symlinks is 1.
		{"1", "1\n", true, nil},
		{"1 without newline", "1", true, nil},
		// Proves SPEC §6 ("Proposed for phase M"): fs.protected_symlinks at 0 refuses the directory of sockets.
		{"0", "0\n", true, ErrSymlinks},
		// Proves SPEC §6 ("Proposed for phase M"): a setting that cannot be read refuses the directory of sockets.
		{"missing", "", false, ErrSymlinks},
		{"empty", "", true, ErrSymlinks},
		// Proves SPEC §6 ("Proposed for phase M"): a setting that is not exactly 1 refuses the directory of sockets.
		{"2", "2\n", true, ErrSymlinks},
		{"garbage", "yes please\n", true, ErrSymlinks},
		{"11", "11\n", true, ErrSymlinks},
		{"spaces", " 1\n", true, ErrSymlinks},
		{"two lines", "1\n1\n", true, ErrSymlinks},
	}
	for _, r := range rows {
		if err := CheckProtectedSymlinks([]byte(r.b), r.ok); err != r.want {
			t.Errorf("%s: %v", r.name, err)
		}
	}
}

func TestCheckFile(t *testing.T) {
	good := Facts{Type: Socket, UID: 1001, GID: G, Perm: 0o660}
	with := func(f func(*Facts)) Facts { d := good; f(&d); return d }
	rows := []struct {
		name  string
		f     Facts
		owner uint32
		want  error
	}{
		// Proves SPEC §6 ("Proposed for phase K"): a socket of the name's account, in the socket group, mode 0660, passes.
		{"good", good, 1001, nil},
		// Proves SPEC §6 ("Proposed for phase K"): the file is a socket, not a link or anything else.
		{"symlink", with(func(f *Facts) { f.Type = Symlink }), 1001, ErrNotSocket},
		{"regular", with(func(f *Facts) { f.Type = Regular }), 1001, ErrNotSocket},
		{"dir", with(func(f *Facts) { f.Type = Dir }), 1001, ErrNotSocket},
		{"other", with(func(f *Facts) { f.Type = Other }), 1001, ErrNotSocket},
		// Proves SPEC §6 ("Proposed for phase K"): the socket belongs to the name's account.
		{"other account", good, 1002, ErrOwner},
		// Proves SPEC §6 ("Proposed for phase K"): a socket of root or of nobody is refused.
		{"root", with(func(f *Facts) { f.UID = 0 }), 0, ErrOwner},
		{"nobody", with(func(f *Facts) { f.UID = 65534 }), 65534, ErrOwner},
		// Proves SPEC §6 ("Proposed for phase K"): the socket's group is the directory's.
		{"group", with(func(f *Facts) { f.GID = G + 1 }), 1001, ErrGroup},
		// Proves SPEC §6 ("Proposed for phase K"): no permission for others.
		{"0666", with(func(f *Facts) { f.Perm = 0o666 }), 1001, ErrOpenToOthers},
		{"0661", with(func(f *Facts) { f.Perm = 0o661 }), 1001, ErrOpenToOthers},
		{"0664", with(func(f *Facts) { f.Perm = 0o664 }), 1001, ErrOpenToOthers},
		// Proves SPEC §6 ("Proposed for phase K"): the group can read and write, else blue cannot open it.
		{"0600", with(func(f *Facts) { f.Perm = 0o600 }), 1001, ErrClosedToBlue},
		{"0640", with(func(f *Facts) { f.Perm = 0o640 }), 1001, ErrClosedToBlue},
		{"0620", with(func(f *Facts) { f.Perm = 0o620 }), 1001, ErrClosedToBlue},
		// Proves SPEC §6 ("Proposed for phase K"): no set-user-ID, set-group-ID or sticky bit.
		{"setgid", with(func(f *Facts) { f.Perm = 0o2660 }), 1001, ErrSpecialBits},
		{"setuid", with(func(f *Facts) { f.Perm = 0o4660 }), 1001, ErrSpecialBits},
		{"sticky", with(func(f *Facts) { f.Perm = 0o1660 }), 1001, ErrSpecialBits},
	}
	for _, r := range rows {
		if err := CheckFile(r.f, r.owner, G); err != r.want {
			t.Errorf("%s: %v", r.name, err)
		}
	}
}

const (
	passwdGood = "root:x:0:0:root:/root:/bin/sh\nblue:x:900:900::/var/lib/blue:/usr/sbin/nologin\nsvc:x:1001:1001::/home/svc:/bin/sh\n"
	groupGood  = "root:x:0:\nsockets:x:2000:\nsvc:x:1001:\n"
)

func TestCheckGroup(t *testing.T) {
	rows := []struct {
		name, passwd, group string
		want                error
	}{
		// Proves SPEC §6 ("Proposed for phase K"): a socket group with no member passes.
		{"empty", passwdGood, groupGood, nil},
		// Proves SPEC §6 ("Proposed for phase K"): a socket group whose only member is blue's account passes.
		{"blue member", passwdGood, "sockets:x:2000:blue\n", nil},
		{"no final newline", strings.TrimSuffix(passwdGood, "\n"), "\n\nsockets:x:2000:blue", nil},
		// Proves SPEC §6 ("Proposed for phase K"): a second member is refused.
		{"second member", passwdGood, "sockets:x:2000:blue,svc\n", ErrGroupMembers},
		{"other member", passwdGood, "sockets:x:2000:svc\n", ErrGroupMembers},
		// Proves SPEC §6 ("Proposed for phase K"): an account with the socket group as primary group is refused.
		{"primary", passwdGood + "evil:x:1002:2000::/h:/bin/sh\n", groupGood, ErrGroupMembers},
		// Proves SPEC §6 ("Proposed for phase K"): exactly one group entry has the number.
		{"two entries", passwdGood, groupGood + "dup:x:2000:\n", ErrAccountFiles},
		{"no entry", passwdGood, "root:x:0:\n", ErrAccountFiles},
		// Proves SPEC §6 ("Proposed for phase K"): blue's name has blue's number, once, and the number is not shared.
		{"name other number", strings.Replace(passwdGood, ":900:", ":901:", 1), groupGood, ErrAccountFiles},
		{"two names", passwdGood + "blue:x:900:900::/h:/bin/sh\n", groupGood, ErrAccountFiles},
		{"shared number", passwdGood + "twin:x:900:900::/h:/bin/sh\n", groupGood, ErrAccountFiles},
		{"no blue", "root:x:0:0:root:/root:/bin/sh\n", groupGood, ErrAccountFiles},
		// Proves SPEC §6 ("Proposed for phase K"): when in doubt, refuse (K-88): malformed lines.
		{"passwd short line", passwdGood + "junk\n", groupGood, ErrAccountFiles},
		{"passwd bad number", passwdGood + "x:x:abc:1::/h:/s\n", groupGood, ErrAccountFiles},
		{"passwd big number", passwdGood + "x:x:4294967296:1::/h:/s\n", groupGood, ErrAccountFiles},
		{"passwd sign", passwdGood + "x:x:+5:1::/h:/s\n", groupGood, ErrAccountFiles},
		{"group short line", passwdGood, groupGood + "junk\n", ErrAccountFiles},
		{"group bad number", passwdGood, groupGood + "x:x:-1:\n", ErrAccountFiles},
		{"group extra field", passwdGood, groupGood + "x:x:5::\n", ErrAccountFiles},
		// Proves SPEC §6 ("Proposed for phase K"): an account file over 1 MiB is refused.
		{"passwd too big", passwdGood + strings.Repeat("\n", MaxAccountFile), groupGood, ErrAccountFiles},
		{"group too big", passwdGood, groupGood + strings.Repeat("\n", MaxAccountFile), ErrAccountFiles},
	}
	for _, r := range rows {
		if err := CheckGroup([]byte(r.passwd), []byte(r.group), G, "blue", 900); err != r.want {
			t.Errorf("%s: %v", r.name, err)
		}
	}
	if err := CheckGroup([]byte(passwdGood), []byte(groupGood), G, "", 900); err != ErrAccountFiles {
		t.Errorf("empty blue name: %v", err)
	}
}

func TestErrorsNameNothing(t *testing.T) {
	// Proves SPEC §6 ("Proposed for phase K"): an error never repeats the input.
	err := CheckGroup([]byte("secretname:x:1:1::/h:/s\n"), []byte("g:x:2000:secretname\n"), G, "blue", 900)
	if err == nil || strings.Contains(err.Error(), "secretname") {
		t.Errorf("%v", err)
	}
}

func TestLstat(t *testing.T) {
	// Proves SPEC §6 ("Proposed for phase K"): the facts come from lstat and never follow a link.
	dir := t.TempDir()
	sock := filepath.Join(dir, "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	link := filepath.Join(dir, "link.sock")
	reg := filepath.Join(dir, "reg")
	sub := filepath.Join(dir, "sub")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{sock: 0o660, reg: 0o640, sub: 0o750} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	rows := []struct {
		path string
		typ  FileType
		perm uint32 // 0 when not checked
	}{{sock, Socket, 0o660}, {link, Symlink, 0}, {reg, Regular, 0o640}, {sub, Dir, 0o750}}
	for _, r := range rows {
		f, err := Lstat(r.path)
		if err != nil {
			t.Fatal(err)
		}
		if f.Type != r.typ || (r.perm != 0 && f.Perm != r.perm) {
			t.Errorf("%s: %+v", filepath.Base(r.path), f)
		}
		if f.UID != uint32(os.Getuid()) {
			t.Errorf("%s: owner %d", filepath.Base(r.path), f.UID)
		}
	}
	if _, err := Lstat(filepath.Join(dir, "absent")); err == nil {
		t.Error("absent file")
	}
}

func FuzzFile(f *testing.F) {
	f.Add("/run/x", "web")
	f.Add("/a/../b", "a-b")
	f.Fuzz(func(t *testing.T, dir, name string) {
		path, ok := File(dir, name)
		if !ok {
			if path != "" {
				t.Fatal("path with !ok")
			}
			return
		}
		if len(path) > 107 || !ValidName(name) || path != dir+"/"+name+".sock" || !strings.HasPrefix(dir, "/") {
			t.Fatalf("bad accept %q", path)
		}
		for _, seg := range strings.Split(dir[1:], "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("bad segment in %q", dir)
			}
		}
	})
}

func FuzzCheckGroup(f *testing.F) {
	f.Add([]byte(passwdGood), []byte(groupGood))
	f.Add([]byte(passwdGood), []byte("sockets:x:2000:blue\n"))
	f.Add([]byte("blue:x:900:2000::/h:/s"), []byte("g:x:2000:"))
	f.Fuzz(func(t *testing.T, passwd, group []byte) {
		err := CheckGroup(passwd, group, G, "blue", 900)
		if err != nil {
			if err != ErrGroupMembers && err != ErrAccountFiles {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		// A simple re-check of the stated conditions.
		gEntries, nameN, uidN := 0, 0, 0
		for _, l := range strings.Split(string(group), "\n") {
			if l == "" {
				continue
			}
			fs := strings.Split(l, ":")
			if len(fs) != 4 {
				t.Fatalf("accepted group line with %d fields", len(fs))
			}
			if isNum(fs[2], 2000) {
				gEntries++
				if fs[3] != "" && fs[3] != "blue" {
					t.Fatal("accepted a member")
				}
			}
		}
		if gEntries != 1 {
			t.Fatalf("group entries %d", gEntries)
		}
		for _, l := range strings.Split(string(passwd), "\n") {
			if l == "" {
				continue
			}
			fs := strings.Split(l, ":")
			if len(fs) != 7 {
				t.Fatalf("accepted passwd line with %d fields", len(fs))
			}
			if isNum(fs[3], 2000) {
				t.Fatal("accepted a primary-group account")
			}
			if fs[0] == "blue" {
				nameN++
				if !isNum(fs[2], 900) {
					t.Fatal("blue with another number")
				}
			}
			if isNum(fs[2], 900) {
				uidN++
			}
		}
		if nameN != 1 || uidN != 1 {
			t.Fatalf("name %d uid %d", nameN, uidN)
		}
		if len(passwd) > MaxAccountFile || len(group) > MaxAccountFile {
			t.Fatal("accepted too big")
		}
	})
}

func isNum(s string, n uint64) bool {
	v, err := strconv.ParseUint(s, 10, 32)
	return err == nil && v == n
}
