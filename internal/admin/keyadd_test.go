package admin

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/registry"
)

// appKey is a key an application made: 34 visible ASCII bytes.
const appKey = "tok_7Hq2Lr9Zw4Xc8Vb1Nm6Kp3Jd5Fg0Sa"

// fakeTerminal stands in for standard input being a terminal: it gives
// line, or fails with err, and counts its reads.
type fakeTerminal struct {
	line  string
	err   error
	reads int
	// visible counts the reads with echo on (ReadLine); reads counts those
	// with it off (ReadHidden).
	visible int
}

func (t *fakeTerminal) ReadLine(_ context.Context, limit int) ([]byte, error) {
	t.visible++
	if t.err != nil {
		return nil, t.err
	}
	b := []byte(t.line)
	return b[:min(len(b), limit)], nil
}

func (t *fakeTerminal) ReadHidden(_ context.Context, limit int) ([]byte, error) {
	t.reads++
	if t.err != nil {
		return nil, t.err
	}
	b := []byte(t.line)
	return b[:min(len(b), limit)], nil
}

// keyFile writes text to a new file of mode mode and returns its path.
func keyFile(t *testing.T, text string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// addedKey is the one key the grant pushed lists under k.example.test.
func (f *fixture) addedKey() grant.Key {
	f.t.Helper()
	ks := f.pushedEntry("k.example.test").Keys
	if len(ks) != 1 {
		f.t.Fatalf("%+v", ks)
	}
	return ks[0]
}

// Proves SPEC §6 ("Proposed for phase O"): `key add` reads the key from standard input when that is not a terminal, prints the identifier alone on standard output and on standard error the push's verdict, the expiry and that a key must be random; the grant lists the key as added (not minted), with the tagged hash of its bytes and no expiry unless --ttl gives one; `key list` says added; one line ending, \n or \r\n, is removed and none is needed.
func TestKeyAddFromStandardInput(t *testing.T) {
	f := credFixture(t)
	r := f.runIn(appKey+"\n", "key", "add", "k.example.test")
	if r.code != exitOK || r.out != "8d47b2bb10fa354c3a330ff85b5c4495\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if r.err != "gateway r1: accepted\n"+
		"key 8d47b2bb10fa354c3a330ff85b5c4495 of k.example.test expires never\n"+
		"A key must be random: the grant lists its hash and passes through the gateway, which can test guesses against it offline. Give one of at least 80 random bits; 32 characters are a floor, not a measure of strength.\n" {
		t.Fatalf("stderr %q", r.err)
	}
	k := f.addedKey()
	if k.ID != "8d47b2bb10fa354c3a330ff85b5c4495" || k.Minted || k.Expires != 0 || k.Hash != taggedHash("portalgun/key\x00", appKey) {
		t.Fatalf("%+v", k)
	}
	if l := f.must(0, "key", "list", "k.example.test"); l.out != "8d47b2bb10fa354c3a330ff85b5c4495 made 2027-01-15T08:01:03Z expires never added\n" {
		t.Fatalf("%q", l.out)
	}
	if cs := f.creds("b1"); len(cs) != 1 || cs[0].Minted {
		t.Fatalf("%+v", cs)
	}
	f.withReg(func(reg *registry.Registry) {
		acts, err := reg.Actions(1)
		if err != nil || acts[0].Text != "key add k.example.test 8d47b2bb10fa354c3a330ff85b5c4495" {
			t.Fatalf("%+v %v", acts, err)
		}
	})
	for _, in := range []string{appKey + "x\r\n", appKey + "y"} {
		f.must(0, "key", "revoke", "k.example.test", "--all")
		r := f.runIn(in, "key", "add", "k.example.test", "--ttl", "10d")
		if r.code != exitOK {
			t.Fatalf("%q: %d %q", in, r.code, r.err)
		}
		k := f.addedKey()
		if k.Hash != taggedHash("portalgun/key\x00", strings.TrimSuffix(in, "\r\n")) || k.Expires != f.creds("b1")[0].Made+10*86400 || k.Minted {
			t.Fatalf("%q: %+v", in, k)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): `key add --file` reads the key from a regular file of the running account with no group or other bits, in preference to standard input.
func TestKeyAddFromFile(t *testing.T) {
	f := credFixture(t)
	for i, mode := range []os.FileMode{0o600, 0o400} {
		if i > 0 {
			f.must(0, "key", "revoke", "k.example.test", "--all")
		}
		p := keyFile(t, appKey+"\n", mode)
		r := f.runIn("ignored-"+appKey+"\n", "key", "add", "k.example.test", "--file", p)
		if r.code != exitOK || len(r.out) != 33 || strings.Contains(r.all(), appKey) {
			t.Fatalf("%o: %d %q %q", mode, r.code, r.out, r.err)
		}
		if k := f.addedKey(); k.Hash != taggedHash("portalgun/key\x00", appKey) || k.ID+"\n" != r.out {
			t.Fatalf("%o: %+v", mode, k)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): when standard input is a terminal (through the command's seam, which a test stands in for), `key add` prompts on standard error and reads one line with echo turned off; a failed read, as an interrupt makes, is refused and keeps nothing. That echo is turned off and put back on a real terminal is TestTerminalEcho's.
func TestKeyAddFromPrompt(t *testing.T) {
	f := credFixture(t)
	term := &fakeTerminal{line: appKey + "\n"}
	f.term = term
	r := f.runIn("not-this-"+appKey+"\n", "key", "add", "k.example.test")
	if r.code != exitOK || term.reads != 1 || r.out != "8d47b2bb10fa354c3a330ff85b5c4495\n" ||
		!strings.HasPrefix(r.err, msgKeyPrompt+"\ngateway r1: accepted\n") || strings.Contains(r.err, appKey) {
		t.Fatalf("%d %d %q %q", r.code, term.reads, r.out, r.err)
	}
	if k := f.addedKey(); k.Hash != taggedHash("portalgun/key\x00", appKey) {
		t.Fatalf("%+v", k)
	}
	// --file wins over the terminal.
	f.must(0, "key", "revoke", "k.example.test", "--all")
	if r := f.run("key", "add", "k.example.test", "--file", keyFile(t, appKey, 0o600)); r.code != exitOK || term.reads != 1 {
		t.Fatalf("%d %d %q", r.code, term.reads, r.err)
	}
	f.must(0, "key", "revoke", "k.example.test", "--all")
	term.err = context.Canceled
	before := f.red.pushedBytes()
	if r := f.run("key", "add", "k.example.test"); r.code != exitFail || r.out != "" || r.err != msgKeyPrompt+"\nportalgun: "+msgKeyUnread+"\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if cs := f.creds("b1"); len(cs) != 0 || !bytes.Equal(f.red.pushedBytes(), before) {
		t.Fatalf("%+v", cs)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a key is 32 to 512 bytes, each from 0x21 to 0x7E, on one line: exactly one line ending (\n or \r\n) is removed, anything after the first line ending is refused, more than 4096 bytes of input are refused; each refusal is a fixed text that gives the bounds and never the input, and nothing is kept or pushed.
func TestKeyAddInputRules(t *testing.T) {
	f := credFixture(t)
	long := strings.Repeat("k", maxKeyInput+1)
	for _, row := range []struct {
		name, in, want string
	}{
		{"empty", "", msgKeyForm},
		{"only a line ending", "\n", msgKeyForm},
		{"31 bytes", strings.Repeat("k", 31) + "\n", msgKeyForm},
		{"513 bytes", strings.Repeat("k", 513) + "\n", msgKeyForm},
		{"a space", appKey[:10] + " " + appKey[10:] + "\n", msgKeyForm},
		{"a tab", appKey + "\t\n", msgKeyForm},
		{"0x7F", appKey + "\x7f\n", msgKeyForm},
		{"0x80", appKey + "\x80\n", msgKeyForm},
		{"a lone carriage return", appKey + "\r", msgKeyForm},
		{"two carriage returns", appKey + "\r\r\n", msgKeyForm},
		{"two lines", appKey + "\n" + appKey + "\n", msgKeyLines},
		{"a second line ending", appKey + "\n\n", msgKeyLines},
		{"a second line ending, CRLF", appKey + "\r\n\r\n", msgKeyLines},
		{"a line after, unended", appKey + "\nx", msgKeyLines},
		{"4097 bytes", long, msgKeyForm},
		{"4097 bytes, a line after", long[:100] + "\n" + long[101:], msgKeyForm},
		{"far more", strings.Repeat("k", 1<<20), msgKeyForm},
	} {
		r := f.runIn(row.in, "key", "add", "k.example.test")
		if r.code != exitFail || r.out != "" || r.err != "portalgun: "+row.want+"\n" {
			t.Errorf("%s: %d %q %q", row.name, r.code, r.out, r.err)
		}
	}
	if cs := f.creds("b1"); len(cs) != 0 {
		t.Fatalf("%+v", cs)
	}
	if !strings.Contains(msgKeyForm, "32 to 512 bytes, each from 0x21 to 0x7E") {
		t.Fatal(msgKeyForm)
	}
	// The bounds themselves are taken.
	for i, in := range []string{strings.Repeat("a", 32), strings.Repeat("~", 512) + "\r\n", "!" + strings.Repeat("b", 31) + "\n"} {
		if r := f.runIn(in, "key", "add", "k.example.test"); r.code != exitOK {
			t.Fatalf("%d: %d %q", i, r.code, r.err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): keyOfInput, the pure judge of a key's input: one line ending is removed, \n or \r\n, anything after the first is refused, and more than 4096 bytes are refused.
func TestKeyOfInput(t *testing.T) {
	for _, row := range []struct {
		in, key, why string
	}{
		{"abc", "abc", ""},
		{"abc\n", "abc", ""},
		{"abc\r\n", "abc", ""},
		{"abc\r\r\n", "abc\r", ""},
		{"abc\n\n", "", msgKeyLines},
		{"abc\nd", "", msgKeyLines},
		{"\n", "", ""},
		{strings.Repeat("a", maxKeyInput), strings.Repeat("a", maxKeyInput), ""},
		{strings.Repeat("a", maxKeyInput+1), "", msgKeyForm},
	} {
		key, why := keyOfInput([]byte(row.in))
		if string(key) != row.key || why != row.why {
			t.Errorf("%q: %q %q", row.in, key, why)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): --file is opened without following a symbolic link and without waiting on a FIFO, judged by the status of the open descriptor, and refused unless a regular file of the running account with no group or other bits; each refusal is a fixed text, and nothing is kept.
func TestKeyAddFileRefusals(t *testing.T) {
	f := credFixture(t)
	dir := t.TempDir()
	good := keyFile(t, appKey+"\n", 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name, path, want string
	}{
		{"a symbolic link", link, msgKeyFileLink},
		{"/dev/stdin", "/dev/stdin", msgKeyFileLink},
		{"a FIFO, which must not block", fifo, msgKeyFileKind},
		{"a directory", sub, msgKeyFileKind},
		{"a character device", "/dev/null", msgKeyFileKind},
		{"no such file", filepath.Join(dir, "none"), msgKeyFileOpen},
		{"readable by the group", keyFile(t, appKey, 0o640), msgKeyFileMode},
		{"writable by the group", keyFile(t, appKey, 0o620), msgKeyFileMode},
		{"readable by others", keyFile(t, appKey, 0o604), msgKeyFileMode},
		{"writable by others", keyFile(t, appKey, 0o602), msgKeyFileMode},
		{"executable by others", keyFile(t, appKey, 0o601), msgKeyFileMode},
		{"two lines", keyFile(t, appKey+"\n"+appKey, 0o600), msgKeyLines},
		{"empty", keyFile(t, "", 0o600), msgKeyForm},
	} {
		r := f.runIn(appKey+"\n", "key", "add", "k.example.test", "--file", row.path)
		if r.code != exitFail || r.out != "" || r.err != "portalgun: "+row.want+"\n" {
			t.Errorf("%s: %d %q %q", row.name, r.code, r.out, r.err)
		}
	}
	if cs := f.creds("b1"); len(cs) != 0 {
		t.Fatalf("%+v", cs)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): keyFileWhy, the pure judge of the open descriptor's status: a regular file, owned by the effective user, mode & 0o077 == 0. A file of another owner cannot be made without root, and is proved here.
func TestKeyFileWhy(t *testing.T) {
	const me = 1000
	for _, row := range []struct {
		mode uint32
		uid  uint32
		want string
	}{
		{unix.S_IFREG | 0o600, me, ""},
		{unix.S_IFREG | 0o400, me, ""},
		{unix.S_IFREG | 0o700, me, ""},
		{unix.S_IFREG | 0o600, 0, msgKeyFileOwner},
		{unix.S_IFREG | 0o600, me + 1, msgKeyFileOwner},
		{unix.S_IFREG | 0o640, me, msgKeyFileMode},
		{unix.S_IFREG | 0o610, me, msgKeyFileMode},
		{unix.S_IFREG | 0o604, me, msgKeyFileMode},
		{unix.S_IFREG | 0o602, me, msgKeyFileMode},
		{unix.S_IFIFO | 0o600, me, msgKeyFileKind},
		{unix.S_IFDIR | 0o700, me, msgKeyFileKind},
		{unix.S_IFLNK | 0o600, me, msgKeyFileKind},
		{unix.S_IFCHR | 0o600, me, msgKeyFileKind},
		{unix.S_IFSOCK | 0o600, me, msgKeyFileKind},
	} {
		if got := keyFileWhy(unix.Stat_t{Mode: row.mode, Uid: row.uid}, me); got != row.want {
			t.Errorf("mode %o uid %d: %q", row.mode, row.uid, got)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the key `key add` is given goes nowhere but into its hash: not the registry's files, the record of actions, standard output or standard error, from standard input, a file or the prompt; standard output holds the identifier alone.
func TestKeyAddPlaintextNowhere(t *testing.T) {
	f := credFixture(t)
	keys := []string{appKey + "-stdin", appKey + "-file", appKey + "-prompt"}
	var all []result
	all = append(all, f.runIn(keys[0]+"\n", "key", "add", "k.example.test"))
	all = append(all, f.run("key", "add", "k.example.test", "--file", keyFile(t, keys[1]+"\n", 0o600)))
	f.term = &fakeTerminal{line: keys[2] + "\n"}
	all = append(all, f.run("key", "add", "l.example.test"))
	f.term = nil
	for _, args := range [][]string{{"key", "list", "k.example.test"}, {"key", "list", "l.example.test"}, {"status"}, {"list"}, {"push"}} {
		all = append(all, f.run(args...))
	}
	for i, r := range all[:3] {
		if r.code != exitOK || len(r.out) != 33 || strings.Trim(r.out[:32], "0123456789abcdef") != "" {
			t.Fatalf("%d: %d %q %q", i, r.code, r.out, r.err)
		}
	}
	var stored [][]byte
	if err := filepath.WalkDir(f.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		stored = append(stored, b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	stored = append(stored, f.red.pushedBytes())
	var acts []string
	f.withReg(func(reg *registry.Registry) {
		as, err := reg.Actions(100)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range as {
			acts = append(acts, a.Text)
		}
	})
	for _, k := range keys {
		for _, r := range all {
			if strings.Contains(r.all(), k) {
				t.Errorf("printed: %q", r.all())
			}
		}
		for _, b := range stored {
			if bytes.Contains(b, []byte(k)) {
				t.Error("a file of the admin directory, or the pushed file, holds the key")
			}
		}
		if strings.Contains(strings.Join(acts, "\n"), k) {
			t.Error("the record of actions holds the key")
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a key already listed is refused, naming the identifier it has and its portal, whether it was added or generated, on the same portal or another of the machine; nothing is kept or pushed.
func TestKeyAddDuplicate(t *testing.T) {
	f := credFixture(t)
	first := f.runIn(appKey+"\n", "key", "add", "k.example.test")
	if first.code != exitOK {
		t.Fatalf("%q", first.err)
	}
	id := strings.TrimSpace(first.out)
	before := f.red.pushedBytes()
	for _, portal := range []string{"k.example.test", "l.example.test"} {
		r := f.runIn(appKey+"\r\n", "key", "add", portal)
		if r.code != exitFail || r.out != "" || r.err != "portalgun: refused: this key is listed already, as key "+id+" of k.example.test\n" {
			t.Fatalf("%s: %d %q %q", portal, r.code, r.out, r.err)
		}
	}
	if !bytes.Equal(f.red.pushedBytes(), before) {
		t.Fatal("a refused key was pushed")
	}
	generated, _ := f.newKey()
	gid := f.creds("b1")[0].ID
	if gid == id {
		gid = f.creds("b1")[1].ID
	}
	before = f.red.pushedBytes()
	r := f.runIn(generated+"\n", "key", "add", "l.example.test")
	if r.code != exitFail || r.err != "portalgun: refused: this key is listed already, as key "+gid+" of k.example.test\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if cs := f.creds("b1"); len(cs) != 2 || !bytes.Equal(f.red.pushedBytes(), before) {
		t.Fatalf("%+v", cs)
	}
}

// Proves SPEC §6 ("Keys"): a key listed on a portal of one machine is never listed on a portal of another.
func TestKeyAddOtherMachine(t *testing.T) {
	f := credFixture(t)
	f.addBlue("b2")
	f.activeProtected("m.example.test", "b2", "8083")
	added := f.runIn(appKey+"\n", "key", "add", "k.example.test")
	if added.code != exitOK {
		t.Fatalf("%q", added.err)
	}
	generated, _ := f.newKey()
	const refusal = "portalgun: refused: this key is listed on a portal of another machine, which sees it in clear; give each machine keys of its own\n"
	rows := []struct {
		name, key string
	}{
		// Proves SPEC §6 ("Keys"): `key add` refuses a key an application made that a portal of another machine lists, with one fixed sentence; nothing is kept or pushed.
		{"added on another machine", appKey},
		// Proves SPEC §6 ("Keys"): `key add` refuses a key portalgun generated for a portal of another machine, with the same sentence.
		{"generated on another machine", generated},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			before := f.red.pushedBytes()
			r := f.runIn(row.key+"\n", "key", "add", "m.example.test")
			if r.code != exitFail || r.out != "" || r.err != refusal {
				t.Fatalf("%d %q %q", r.code, r.out, r.err)
			}
			if cs := f.creds("b2"); len(cs) != 0 || !bytes.Equal(f.red.pushedBytes(), before) {
				t.Fatalf("a refused key was kept or pushed: %+v", cs)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a machine's grant holds at most 2000 keys, with no smaller number for one portal and counted apart from its links (O-11): one more key, added or generated, is refused with a fixed text before the key is read, and a link is still made.
func TestKeyPoolCap(t *testing.T) {
	f := credFixture(t)
	now := f.clk.Now().Unix()
	f.withReg(func(r *registry.Registry) {
		for i := 0; i < grant.MaxKeys; i++ {
			id := strings.Repeat("0", 24) + hex8(i)
			if err := r.AddCredential(registry.Credential{ID: id, Name: "k.example.test", Kind: registry.CredentialKey,
				Hash: taggedHash("x", id), Made: now}); err != nil {
				t.Fatalf("%d: %v", i, err)
			}
		}
	})
	f.clk.Advance(time.Minute)
	f.must(0, "push")
	before := f.red.pushedBytes()
	for _, args := range [][]string{{"key", "generate", "k.example.test"}, {"key", "add", "l.example.test"}} {
		if r := f.runIn(appKey+"\n", args...); r.code != exitFail || r.out != "" || r.err != "portalgun: "+msgKeysPoolFull+"\n" {
			t.Fatalf("%v: %d %q %q", args, r.code, r.out, r.err)
		}
	}
	if cs := f.creds("b1"); len(cs) != grant.MaxKeys || !bytes.Equal(f.red.pushedBytes(), before) {
		t.Fatalf("%d kept", len(cs))
	}
	f.newLink()
}

// Proves SPEC §6 ("Proposed for phase O"): a wildcard takes no keys or links: every key and link command refuses it with a fixed text.
func TestCredentialsNotOnAWildcard(t *testing.T) {
	f := credFixture(t)
	f.must(0, "machine", "wildcard", "b1", "--label", "apps")
	for _, args := range [][]string{{"key", "add", wildName}, {"key", "generate", wildName}, {"link", "generate", wildName}, {"key", "list", wildName}} {
		if r := f.runIn(appKey+"\n", args...); r.code != exitFail || r.out != "" || r.err != "portalgun: "+msgCredWildcard+"\n" {
			t.Errorf("%v: %d %q %q", args, r.code, r.out, r.err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the removed commands and flags are unknown, with no alias: `key new`, `link new`, `--payload` and `--key` on keys, and `--file` on `key generate`; each is a usage error that keeps nothing.
func TestRemovedKeyWords(t *testing.T) {
	f := credFixture(t)
	for _, args := range [][]string{
		{"key", "new", "k.example.test"},
		{"link", "new", "l.example.test"},
		{"key", "generate", "k.example.test", "--payload", "p"},
		{"key", "add", "k.example.test", "--payload", "p"},
		{"key", "add", "k.example.test", "--key", appKey},
		{"key", "add", "k.example.test", appKey},
		{"key", "generate", "k.example.test", "--file", "/dev/null"},
		{"key", "generate", "k.example.test", "--key-max-ttl", "1h"},
	} {
		r := f.runIn(appKey+"\n", args...)
		if r.code != exitUsage || r.out != "" || !strings.HasPrefix(r.err, "usage: portalgun") || strings.Contains(r.err, appKey) {
			t.Errorf("%v: %d %q %q", args[:2], r.code, r.out, r.err)
		}
	}
	if cs := f.creds("b1"); len(cs) != 0 {
		t.Fatalf("%+v", cs)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a push whose file would exceed grant.MaxPushed is refused in fixed words that say the gateway's machines hold too many keys and links for one file (O-11); a file within it is built.
func TestPushedFileTooLarge(t *testing.T) {
	stmt := []byte(`{"payload":"x"}`)
	big := bytes.Repeat([]byte("a"), grant.MaxPushed/2)
	if file, why := pushedFile(stmt, [][]byte{big, big}); file != nil || why != msgPushedTooLarge {
		t.Fatalf("%d bytes, %q", len(file), why)
	}
	if !strings.Contains(msgPushedTooLarge, "the gateway's machines hold too many keys and links for one pushed file") {
		t.Fatal(msgPushedTooLarge)
	}
	if file, why := pushedFile(stmt, [][]byte{big}); file == nil || why != "" {
		t.Fatalf("%q", why)
	}
}
