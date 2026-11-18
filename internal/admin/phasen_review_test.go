package admin

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cmdruid/portalgun/internal/registry"
)

// Proves SPEC §6 ("Proposed for phase N"): upgrade-registry refuses an empty admin directory and an already upgraded registry at once, before it says to copy and before it asks, and changes nothing.
func TestUpgradeRegistryRefusesBeforeAsking(t *testing.T) {
	f := newFixture(t)
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if r := f.upgradeRegistry("", "--yes"); r.code != exitFail || r.out != "" || r.err != "portalgun: "+msgUpgradeNone+"\n" {
		t.Fatalf("empty: %d %q %q", r.code, r.out, r.err)
	}
	if r := f.upgradeRegistry("y\n"); r.code != exitFail || r.out != "" || r.err != "portalgun: "+msgUpgradeNone+"\n" {
		t.Fatalf("empty, asked: %d %q %q", r.code, r.out, r.err)
	}
	if _, err := os.Lstat(filepath.Join(f.dir, registry.FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a registry was made: %v", err)
	}
	f.initRed(nil)
	was := f.registryBytes()
	for _, stdin := range []string{"", "y\n"} {
		if r := f.upgradeRegistry(stdin); r.code != exitFail || r.out != "" || r.err != "portalgun: "+msgUpgradeDone+"\n" {
			t.Fatalf("upgraded: %d %q %q", r.code, r.out, r.err)
		}
	}
	if !bytes.Equal(f.registryBytes(), was) {
		t.Fatal("the registry changed")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): an unlisted portal on a machine that is not registered gets the refusal for an unknown machine, not the one for a missing wildcard.
func TestOpenUnlistedUnknownMachine(t *testing.T) {
	f := keyFixture(t)
	r := f.run("open", "nope", "8080", "--link")
	if r.code != exitFail || r.err != "portalgun: refused: no such gateway, machine or portal is registered\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
}
