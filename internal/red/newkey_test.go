package red

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cmdruid/portalgun/internal/push"
	statedir "github.com/cmdruid/portalgun/internal/state"
)

// Proves SPEC §12: red init again with a new key replaces the tunnel key, keeps the zone and admin key, and removes the stored files and status records made for the old key.
func TestInitNewKey(t *testing.T) {
	dir, err := statedir.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	admin := newAdmin(t)
	z := mustName(t, zone)
	first, err := Init(dir, z, admin.Public())
	if err != nil {
		t.Fatal(err)
	}
	cfgBefore := mustRead(t, filepath.Join(dir.Path(), configFile))
	for _, name := range []string{pushedFile, pushedPrev} {
		if err := dir.Write(name, []byte("for the old key")); err != nil {
			t.Fatal(err)
		}
	}
	status, err := dir.Sub(statusDirName)
	if err != nil {
		t.Fatal(err)
	}
	if err := status.Write("record", []byte("for the old key")); err != nil {
		t.Fatal(err)
	}

	second, err := InitNewKey(dir, z, admin.Public())
	if err != nil {
		t.Fatal(err)
	}
	if second == first {
		t.Fatal("the tunnel key is the same")
	}
	keyFile := filepath.Join(dir.Path(), keysDir, tunnelKeyFile)
	if st, err := os.Stat(keyFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", st, err)
	}
	for _, name := range []string{pushedFile, pushedPrev} {
		if _, err := dir.Read(name, 1<<20); err == nil {
			t.Errorf("%s is left", name)
		}
	}
	if es, err := os.ReadDir(status.Path()); err != nil || len(es) != 0 {
		t.Errorf("status records left: %v %v", es, err)
	}
	if !bytes.Equal(cfgBefore, mustRead(t, filepath.Join(dir.Path(), configFile))) {
		t.Fatal("the config changed")
	}
	// A plain init afterwards keeps the new key.
	if again, err := Init(dir, z, admin.Public()); err != nil || again != second {
		t.Fatalf("plain init after: %v %v", err, again == second)
	}
	// Another zone or admin key is refused, and nothing changes.
	keyBefore := mustRead(t, keyFile)
	if _, err := InitNewKey(dir, mustName(t, "other.test"), admin.Public()); !errors.Is(err, ErrInitConflict) {
		t.Errorf("another zone: %v", err)
	}
	if _, err := InitNewKey(dir, z, newAdmin(t).Public()); !errors.Is(err, ErrInitConflict) {
		t.Errorf("another admin key: %v", err)
	}
	if !bytes.Equal(keyBefore, mustRead(t, keyFile)) {
		t.Fatal("a refused init replaced the key")
	}
}

// Proves SPEC §12: red init with a new key on a directory not yet initialised is a plain init.
func TestInitNewKeyFresh(t *testing.T) {
	dir, err := statedir.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	admin := newAdmin(t)
	z := mustName(t, zone)
	pub, err := InitNewKey(dir, z, admin.Public())
	if err != nil {
		t.Fatal(err)
	}
	if again, err := Init(dir, z, admin.Public()); err != nil || again != pub {
		t.Fatalf("plain init after: %v %v", err, again == pub)
	}
}

// Proves SPEC §12: a service started after red init with a new key holds no stored file and no statement: it takes a first file for its new key, whatever its serial.
func TestServiceAfterNewKey(t *testing.T) {
	h := newHost(t)
	h.run()
	p := newPortal(t, "alpha")
	if a := h.push(h.file(h.goodStatement(5), h.grantFor(p, 5, "a.example.test"))); a.Result != push.Accepted {
		t.Fatalf("answer %+v", a)
	}
	h.stopService()

	pub, err := InitNewKey(h.state, mustName(t, zone), h.admin.Public())
	if err != nil {
		t.Fatal(err)
	}
	if pub == h.redPub {
		t.Fatal("the tunnel key is the same")
	}
	old := h.redPub
	h.redPub = pub
	h.log = &syncBuffer{}
	h.run()
	if h.stored(pushedFile) != nil || h.stored(pushedPrev) != nil {
		t.Fatal("a stored file is left")
	}
	// A file for the old key is refused; one for the new key with a lower
	// serial than red held before is taken.
	if a := h.push(h.file(h.statement(6, old, h.admin), h.grantFor(p, 6, "a.example.test"))); a.Result != push.Refused || a.Reason != push.ReasonStatement {
		t.Fatalf("a file for the old key: %+v", a)
	}
	if a := h.push(h.file(h.goodStatement(1), h.grantFor(p, 1, "a.example.test"))); a.Result != push.Accepted {
		t.Fatalf("a file for the new key: %+v", a)
	}
	h.mustTunnel(p)
}
