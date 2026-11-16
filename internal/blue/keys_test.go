package blue

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Proves SPEC §4 "Pairing" and §5 "Certificates": init makes the machine key
// and one long-lived certificate key, each written once; a second Init
// changes nothing and gives the same public halves.
func TestInitWritesOnce(t *testing.T) {
	dir := newState(t)
	k1, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	if k1.Portal.IsZero() || k1.CertificateKeyFingerprint == "" {
		t.Fatalf("empty keys: %+v", k1)
	}
	keyDir := filepath.Join(dir.Path(), keysDir)
	before := map[string][]byte{}
	for _, name := range []string{portalKeyFile, certKeyFile} {
		b, err := os.ReadFile(filepath.Join(keyDir, name))
		if err != nil {
			t.Fatal(err)
		}
		before[name] = b
	}
	k2, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	if k1 != k2 {
		t.Fatalf("second Init gave other keys")
	}
	for name, b := range before {
		after, err := os.ReadFile(filepath.Join(keyDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(b) {
			t.Fatalf("%s changed on second Init", name)
		}
	}
	k3, err := LoadKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if k3 != k1 {
		t.Fatalf("LoadKeys gave other keys than Init")
	}
}

// Proves SPEC §7: keys are private to the machine's account, in a
// sub-directory apart from state that changes.
func TestKeyFilesArePrivate(t *testing.T) {
	dir := newState(t)
	if _, err := Init(dir); err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(dir.Path(), keysDir)
	fi, err := os.Stat(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("keys directory mode %v; want 0700", fi.Mode().Perm())
	}
	for _, name := range []string{portalKeyFile, certKeyFile} {
		fi, err := os.Stat(filepath.Join(keyDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v; want 0600", name, fi.Mode().Perm())
		}
	}
}

// Proves SPEC §5 "Certificates": the fingerprint registered at pairing is
// the SHA-256 of the certificate key's SubjectPublicKeyInfo.
func TestFingerprintIsOfCertificateKey(t *testing.T) {
	dir := newState(t)
	keys, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := loadPrivate(dir)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := fingerprint(&priv.cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if fp != keys.CertificateKeyFingerprint {
		t.Fatalf("fingerprint differs from the certificate key's")
	}
	if len(fp) != 43 {
		t.Fatalf("fingerprint is %d characters; want 43 (32 bytes, base64url)", len(fp))
	}
}

// Proves SPEC §4 "Pairing": a machine that was never initialised has no keys,
// and blue will not start without them.
func TestNoKeys(t *testing.T) {
	dir := newState(t)
	if _, err := LoadKeys(dir); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("LoadKeys: %v; want ErrNoKeys", err)
	}
	_, err := New(Config{
		State: dir, TunnelAddr: "tunnel.example.test:443", TunnelName: mustName(t, testTunnel),
		AdminKey: newAdmin(t).Public(), Authority: Authority{DirectoryURL: "https://127.0.0.1:1/dir"},
	})
	if !errors.Is(err, ErrNoKeys) {
		t.Fatalf("New: %v; want ErrNoKeys", err)
	}
}

// Proves SPEC §4 "Pairing": the machine key is never replaced quietly. If one
// of the two key files is gone, Init refuses rather than pair a new key with
// one the admin may already hold.
func TestInitRefusesHalfAPair(t *testing.T) {
	dir := newState(t)
	if _, err := Init(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir.Path(), keysDir, certKeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir); err == nil {
		t.Fatal("Init accepted half a pair")
	}
	if _, err := LoadKeys(dir); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("LoadKeys: %v; want ErrNoKeys", err)
	}
}
