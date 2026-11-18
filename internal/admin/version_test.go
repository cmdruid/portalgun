package admin

import (
	"database/sql"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cmdruid/portalgun/internal/registry"
)

// snapshotDir is everything in the tree under root, by path: each entry's
// mode, and a file's size and contents or a link's target.
func snapshotDir(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		v := fi.Mode().String()
		switch {
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			v += fmt.Sprintf(" %d %x", fi.Size(), b)
		case fi.Mode()&fs.ModeSymlink != 0:
			l, err := os.Readlink(p)
			if err != nil {
				return err
			}
			v += " -> " + l
		}
		out[p] = v
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// setSchema sets the schema version the registry file in dir records, as a
// registry of another build would hold.
func setSchema(t *testing.T, dir string, v int) {
	t.Helper()
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, registry.FileName)}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE meta SET value = ? WHERE key = 'schema_version'`, fmt.Sprint(v)); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a registry of another schema, or a file that is not a registry, is refused in one fixed sentence, and nothing in the admin directory is created, changed or removed: not the registry, its journal, the leftovers of an interrupted write, the keys, the known hosts or the lock file, whether there is one or not.
func TestOtherVersionChangesNothing(t *testing.T) {
	for _, c := range []struct {
		what   string
		damage func(t *testing.T, dir string)
		noLock bool
		// noJournal leaves the registry's own journal out: a file whose
		// version cannot be read is refused only when no journal lies beside
		// it (a journal that is not empty is the mid-write case, which Open
		// judges).
		noJournal bool
	}{
		{"schema 12", func(t *testing.T, dir string) { setSchema(t, dir, 12) }, false, false},
		{"schema 10, no lock file", func(t *testing.T, dir string) { setSchema(t, dir, 10) }, true, false},
		{"not a database", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, registry.FileName), []byte("this is not a SQLite file at all, but text of some length\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, false, true},
	} {
		t.Run(c.what, func(t *testing.T) {
			f := credFixture(t)
			c.damage(t, f.dir)
			for name, data := range map[string]string{
				".tmp-registry.db-left-by-another-build": "partial",
				".tmp-known_hosts-1234":                  "partial",
				registry.FileName + "-journal":           "a journal of another build",
				knownHostsFile:                           "[tunnel.example.test]:22 ssh-ed25519 AAAA\n",
			} {
				if c.noJournal && name == registry.FileName+"-journal" {
					continue
				}
				if err := os.WriteFile(filepath.Join(f.dir, name), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			keys := filepath.Join(f.dir, keysDir)
			for _, name := range []string{sshKeyFile, sshKeyFile + ".pub", ".tmp-ssh-5678"} {
				if err := os.WriteFile(filepath.Join(keys, name), []byte("key "+name), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Stat(filepath.Join(keys, grantKeyFile)); err != nil {
				t.Fatalf("the fixture has no signing key: %v", err)
			}
			if c.noLock {
				if err := os.Remove(filepath.Join(f.dir, lockFile)); err != nil {
					t.Fatal(err)
				}
			} else if _, err := os.Stat(filepath.Join(f.dir, lockFile)); err != nil {
				t.Fatalf("the fixture has no lock file: %v", err)
			}
			before := snapshotDir(t, f.dir)
			for _, args := range [][]string{
				{"list"},
				{"push"},
				{"open", "b1", "8090", "--name", "new"},
				{"key", "generate", "k.example.test"},
				{"key", "add", "k.example.test"},
				{"gateway", "list"},
			} {
				r := f.runIn(appKey+"\n", args...)
				if r.code != exitFail || r.out != "" || r.err != "portalgun: "+msgOtherVersion+"\n" {
					t.Fatalf("%v: %d %q %q", args, r.code, r.out, r.err)
				}
				if after := snapshotDir(t, f.dir); !maps.Equal(before, after) {
					t.Fatalf("%v changed the directory:\nbefore %v\nafter  %v", args, slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
				}
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a directory with no registry at all is a fresh one: the version check lets it through, and the command sets it up.
func TestNoRegistryIsFresh(t *testing.T) {
	f := newFixture(t)
	f.must(0, "list")
	if err := registry.CheckVersion(f.dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, registry.FileName)); err != nil {
		t.Fatal(err)
	}
}
