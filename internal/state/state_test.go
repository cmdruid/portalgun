package state

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func newDir(t *testing.T) *Dir {
	t.Helper()
	d, err := Open(filepath.Join(t.TempDir(), "st"))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func noTemps(t *testing.T, d *Dir) {
	t.Helper()
	es, err := os.ReadDir(d.Path())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("leftover temporary file %s", e.Name())
		}
	}
}

// Proves SPEC §7: a state directory is made private (0700) and a private one is accepted.
func TestOpenCreatesPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a", "b")
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(d.Path())
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v err %v", fi.Mode(), err)
	}
	if !filepath.IsAbs(d.Path()) {
		t.Fatal("path not absolute")
	}
	if _, err := Open(p); err != nil {
		t.Fatalf("existing 0700: %v", err)
	}
}

// Proves SPEC §7: a directory open to others, a file, or a symbolic link is refused.
func TestOpenRefusesExposed(t *testing.T) {
	base := t.TempDir()
	for _, mode := range []os.FileMode{0o755, 0o750} {
		p := filepath.Join(base, fmt.Sprintf("d%o", mode))
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(p); !errors.Is(err, ErrExposed) {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	f := filepath.Join(base, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f); !errors.Is(err, ErrExposed) {
		t.Errorf("file: %v", err)
	}
	good := filepath.Join(base, "good")
	if err := os.Mkdir(good, 0o700); err != nil {
		t.Fatal(err)
	}
	ln := filepath.Join(base, "link")
	if err := os.Symlink(good, ln); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ln); !errors.Is(err, ErrExposed) {
		t.Errorf("symlink: %v", err)
	}
}

// Proves SPEC §7: Open removes temporary files left by an interrupted write and nothing else.
func TestOpenRemovesTemps(t *testing.T) {
	d := newDir(t)
	if err := d.Write("real", []byte("x")); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(d.Path(), ".tmp-real-abc")
	if err := os.WriteFile(tmp, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(d.Path()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("temp survived: %v", err)
	}
	if b, err := d.Read("real", 10); err != nil || string(b) != "x" {
		t.Errorf("real file: %q %v", b, err)
	}
}

// Proves SPEC §7: a file is replaced whole, is private to its account, and reads back.
func TestWriteRead(t *testing.T) {
	d := newDir(t)
	if err := d.Write("f", []byte("one")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(d.Path(), "f"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	if b, err := d.Read("f", 100); err != nil || string(b) != "one" {
		t.Fatalf("%q %v", b, err)
	}
	if err := d.Write("f", []byte("two")); err != nil {
		t.Fatal(err)
	}
	if b, err := d.Read("f", 100); err != nil || string(b) != "two" {
		t.Fatalf("%q %v", b, err)
	}
	noTemps(t, d)
}

// Proves SPEC §7: a write that fails part-way or before the rename leaves the old file intact and no temporary file.
func TestWriteFailureLeavesOld(t *testing.T) {
	boom := errors.New("boom")
	cases := map[string]func(d *Dir){
		"partial": func(d *Dir) {
			d.writeData = func(f *os.File, data []byte) error {
				_, _ = f.Write(data[:1])
				return boom
			}
		},
		"before rename": func(d *Dir) {
			d.beforeRename = func(*os.File) error { return boom }
		},
	}
	for name, inject := range cases {
		t.Run(name, func(t *testing.T) {
			d := newDir(t)
			if err := d.Write("f", []byte("old")); err != nil {
				t.Fatal(err)
			}
			inject(d)
			if err := d.Write("f", []byte("newer")); !errors.Is(err, boom) {
				t.Fatalf("err %v", err)
			}
			if b, err := d.Read("f", 100); err != nil || string(b) != "old" {
				t.Fatalf("%q %v", b, err)
			}
			noTemps(t, d)
			if err := d.WriteOnce("g", []byte("x")); !errors.Is(err, boom) {
				t.Fatalf("once: %v", err)
			}
			noTemps(t, d)
		})
	}
}

// Proves SPEC §7: a write into a directory that cannot be written fails and leaves the old file intact.
func TestWriteReadOnlyDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	d := newDir(t)
	if err := d.Write("f", []byte("old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d.Path(), 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(d.Path(), 0o700) }()
	if err := d.Write("f", []byte("new")); err == nil {
		t.Fatal("write succeeded")
	}
	if b, err := d.Read("f", 100); err != nil || string(b) != "old" {
		t.Fatalf("%q %v", b, err)
	}
}

// Proves SPEC §7: a file written once is never replaced.
func TestWriteOnce(t *testing.T) {
	d := newDir(t)
	if err := d.WriteOnce("k", []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteOnce("k", []byte("second")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("err %v", err)
	}
	if b, err := d.Read("k", 100); err != nil || string(b) != "first" {
		t.Fatalf("%q %v", b, err)
	}
	noTemps(t, d)
}

// Proves SPEC §12: a file written once is replaced only deliberately, by write-and-rename, and only if it is there.
func TestReplace(t *testing.T) {
	d := newDir(t)
	if err := d.Replace("k", []byte("new")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("replace of nothing: %v", err)
	}
	if _, err := d.Read("k", 100); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("replace of nothing made the file")
	}
	if err := d.WriteOnce("k", []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := d.Replace("k", []byte("second")); err != nil {
		t.Fatal(err)
	}
	if b, err := d.Read("k", 100); err != nil || string(b) != "second" {
		t.Fatalf("%q %v", b, err)
	}
	if st, err := os.Stat(filepath.Join(d.Path(), "k")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	// WriteOnce is unchanged by it: still never replaces.
	if err := d.WriteOnce("k", []byte("third")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("err %v", err)
	}
	if err := d.Replace("../k", nil); !errors.Is(err, ErrName) {
		t.Fatalf("bad name: %v", err)
	}
	noTemps(t, d)
}

// Proves SPEC §7: reads report a missing file, refuse oversize files, links and directories.
func TestRead(t *testing.T) {
	d := newDir(t)
	if _, err := d.Read("none", 10); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if err := d.Write("f", []byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read("f", 5); !errors.Is(err, ErrTooLarge) {
		t.Errorf("large: %v", err)
	}
	if b, err := d.Read("f", 10); err != nil || len(b) != 10 {
		t.Errorf("exact: %q %v", b, err)
	}
	if err := os.Symlink(filepath.Join(d.Path(), "f"), filepath.Join(d.Path(), "ln")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read("ln", 100); err == nil {
		t.Error("symlink read")
	}
	if err := os.Mkdir(filepath.Join(d.Path(), "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read("dir", 100); err == nil {
		t.Error("directory read")
	}
}

// Proves SPEC §7: removing a file, present or missing, succeeds.
func TestRemove(t *testing.T) {
	d := newDir(t)
	if err := d.Write("f", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := d.Remove("f"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read("f", 10); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("still there: %v", err)
	}
	if err := d.Remove("f"); err != nil {
		t.Fatalf("missing: %v", err)
	}
}

// Proves SPEC §7: only a single plain element is accepted as a file name.
func TestNames(t *testing.T) {
	d := newDir(t)
	bad := []string{"", ".", "..", "a/b", "a\x00b", ".hidden", "/abs", "sp ace", "ü", strings.Repeat("a", 101)}
	for _, n := range bad {
		if err := d.Write(n, nil); !errors.Is(err, ErrName) {
			t.Errorf("Write %q: %v", n, err)
		}
		if err := d.WriteOnce(n, nil); !errors.Is(err, ErrName) {
			t.Errorf("WriteOnce %q: %v", n, err)
		}
		if _, err := d.Read(n, 1); !errors.Is(err, ErrName) {
			t.Errorf("Read %q: %v", n, err)
		}
		if err := d.Remove(n); !errors.Is(err, ErrName) {
			t.Errorf("Remove %q: %v", n, err)
		}
		if _, err := d.Sub(n); !errors.Is(err, ErrName) {
			t.Errorf("Sub %q: %v", n, err)
		}
	}
	for _, n := range []string{"a", "A.b-c_d", "_x", "-x", strings.Repeat("a", 100)} {
		if err := d.Write(n, nil); err != nil {
			t.Errorf("Write %q: %v", n, err)
		}
	}
}

// Proves SPEC §7: a sub-directory is private and files written through it land inside it.
func TestSub(t *testing.T) {
	d := newDir(t)
	s, err := d.Sub("keys")
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(d.Path(), "keys"))
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%v %v", fi, err)
	}
	if err := s.Write("k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(d.Path(), "keys", "k")); err != nil || string(b) != "v" {
		t.Fatalf("%q %v", b, err)
	}
}

// Proves SPEC §7: concurrent writes of one name leave exactly one whole value.
func TestConcurrentWrites(t *testing.T) {
	d := newDir(t)
	const n = 32
	vals := make([][]byte, n)
	var wg sync.WaitGroup
	for i := range vals {
		vals[i] = bytes.Repeat([]byte{byte('a' + i%26)}, 1000+i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := d.Write("f", vals[i]); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	got, err := d.Read("f", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vals {
		if bytes.Equal(got, v) {
			noTemps(t, d)
			return
		}
	}
	t.Fatalf("contents match no written value (len %d)", len(got))
}
