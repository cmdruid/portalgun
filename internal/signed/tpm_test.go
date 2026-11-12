//go:build linux

package signed

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// tpmEnv names a TPM device to test against instead of a software TPM.
const tpmEnv = "PORTALGUN_TEST_TPM"

const tpmSkip = "TPM tests skipped: no software TPM (install swtpm) and " + tpmEnv +
	" is not set; run them with swtpm installed, or against a real TPM as root with `sudo make test-tpm GO=<path to go>`"

// softTPM is a software TPM run by a test, on its own state directory.
type softTPM struct {
	t     *testing.T
	state string
	sock  string
	cmd   *exec.Cmd
}

// startSoftTPM starts swtpm on state (made if missing) and waits for its
// socket. It is stopped when the test ends.
func startSoftTPM(t *testing.T, state string) *softTPM {
	t.Helper()
	bin, err := exec.LookPath("swtpm")
	if err != nil {
		t.Skip(tpmSkip)
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	// The sockets live beside the state, in a short path: a Unix socket's
	// path is limited to about a hundred bytes.
	run, err := os.MkdirTemp("", "swtpm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	s := &softTPM{t: t, state: state, sock: filepath.Join(run, "tpm.sock")}
	s.cmd = exec.Command(bin, "socket", "--tpm2",
		"--tpmstate", "dir="+state,
		"--server", "type=unixio,path="+s.sock,
		"--ctrl", "type=unixio,path="+filepath.Join(run, "ctrl.sock"),
		"--flags", "not-need-init,startup-clear")
	s.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.stop)
	testutil.Eventually(t, 10*time.Second, "the software TPM's socket", func() bool {
		fi, err := os.Stat(s.sock)
		return err == nil && fi.Mode()&os.ModeSocket != 0
	})
	return s
}

// stop ends the software TPM's process group and waits for it.
func (s *softTPM) stop() {
	if s.cmd == nil {
		return
	}
	_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGTERM)
	_ = s.cmd.Wait()
	s.cmd = nil
}

// testTPMPath returns the TPM to test against: the one named by tpmEnv, or a
// new software TPM.
func testTPMPath(t *testing.T) string {
	t.Helper()
	if p := os.Getenv(tpmEnv); p != "" {
		return p
	}
	return startSoftTPM(t, filepath.Join(t.TempDir(), "state")).sock
}

func openTestTPM(t *testing.T, path string) *TPM {
	t.Helper()
	m, err := OpenTPM(path)
	if err != nil {
		t.Fatalf("OpenTPM: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

func newTPMKey(t *testing.T, m *TPM) ([]byte, PublicKey, Signer) {
	t.Helper()
	blob, pub, err := m.CreateKey()
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	s, err := m.Signer(blob)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	if s.Public() != pub || pub.Algorithm() != ECDSAP256 {
		t.Fatal("the signer's key is not the created one")
	}
	return blob, pub, s
}

// checkCanonical fails unless sig is 64 bytes with s in the lower half and
// verifies over msg with pub.
func checkCanonical(t *testing.T, pub PublicKey, msg, sig []byte) {
	t.Helper()
	raw, _ := decodeOneSpelling(pub.String())
	if len(sig) != sigLen {
		t.Fatalf("signature of %d bytes", len(sig))
	}
	if err := verifyECDSA(raw, msg, sig); err != nil {
		t.Fatalf("signature: %v", err)
	}
}

// Proves SPEC §12: the grant key made in the TPM signs in the one canonical form, and its signature opens with the ordinary verifier.
func TestTPMSignAndOpen(t *testing.T) {
	m := openTestTPM(t, testTPMPath(t))
	_, pub, s := newTPMKey(t, m)
	payload := []byte(`{"format":1}`)
	for _, kind := range []Kind{Grant, Statement} {
		env, err := Seal(kind, payload, s)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		got, err := Open(kind, env, pub, 100)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("Open: %v", err)
		}
	}
	for i := 0; i < 100; i++ {
		msg := []byte{byte(i), byte(i >> 8), 'x'}
		sig, err := s.Sign(msg)
		if err != nil {
			t.Fatalf("Sign %d: %v", i, err)
		}
		checkCanonical(t, pub, msg, sig)
	}
}

// Proves SPEC §12: whether the grant key is in a file or in the TPM, Seal and Open treat the two signers alike.
func TestTPMAndFileSignersInterchangeable(t *testing.T) {
	m := openTestTPM(t, testTPMPath(t))
	_, _, ts := newTPMKey(t, m)
	pemBytes, err := GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	fs, err := ECDSASignerFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []Signer{fs, ts} {
		env, err := Seal(Grant, []byte("g"), s)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if _, err := Open(Grant, env, s.Public(), 10); err != nil {
			t.Fatalf("Open: %v", err)
		}
		other := fs
		if s == fs {
			other = ts
		}
		if _, err := Open(Grant, env, other.Public(), 10); !errors.Is(err, ErrSignature) {
			t.Fatalf("opened under the other key: %v", err)
		}
	}
}

// Proves SPEC §12: the TPM's key file is the key; it loads again after the connection is closed and opened again.
func TestTPMBlobReloadsAfterReopen(t *testing.T) {
	path := testTPMPath(t)
	m, err := OpenTPM(path)
	if err != nil {
		t.Fatal(err)
	}
	blob, pub, _ := newTPMKey(t, m)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m2 := openTestTPM(t, path)
	s, err := m2.Signer(blob)
	if err != nil || s.Public() != pub {
		t.Fatalf("reload: %v", err)
	}
	sig, err := s.Sign([]byte("again"))
	if err != nil {
		t.Fatal(err)
	}
	checkCanonical(t, pub, []byte("again"), sig)
}

// Proves SPEC §12: nothing in the TPM has to be kept; the key file loads again after the TPM restarts on the same state.
func TestTPMBlobReloadsAfterRestart(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	sw := startSoftTPM(t, state)
	m, err := OpenTPM(sw.sock)
	if err != nil {
		t.Fatal(err)
	}
	blob, pub, _ := newTPMKey(t, m)
	m.Close()
	sw.stop()
	sw2 := startSoftTPM(t, state)
	m2 := openTestTPM(t, sw2.sock)
	s, err := m2.Signer(blob)
	if err != nil || s.Public() != pub {
		t.Fatalf("reload after restart: %v", err)
	}
	if _, err := s.Sign([]byte("after restart")); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §12: the key file is useless anywhere else: another TPM, or an altered, cut or swollen file, is refused with a fixed error.
func TestTPMBlobRefused(t *testing.T) {
	m := openTestTPM(t, testTPMPath(t))
	blob, _, _ := newTPMKey(t, m)
	k, err := parseTPMBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	pubStart := len(tpmBlobMagic) + 1 + 2
	privStart := pubStart + len(k.public) + 2

	other := startSoftTPM(t, filepath.Join(t.TempDir(), "other"))
	m2 := openTestTPM(t, other.sock)
	otherBlob, _, err := m2.CreateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherK, err := parseTPMBlob(otherBlob)
	if err != nil {
		t.Fatal(err)
	}

	flip := func(i int) []byte {
		b := append([]byte(nil), blob...)
		b[i] ^= 0x01
		return b
	}
	p, err := tpm2.Unmarshal[tpm2.TPMTPublic](k.public)
	if err != nil {
		t.Fatal(err)
	}
	p.ObjectAttributes.Decrypt = true
	decrypting := encodeTPMBlob(tpm2.Marshal(*p), k.private)

	cases := []struct {
		name string
		blob []byte
		// byTPM: the file is in its form and only the TPM can refuse it.
		byTPM bool
	}{
		// Proves SPEC §12: a key file made by another TPM is refused.
		{"another TPM's key", otherBlob, true},
		// Proves SPEC §12: a key file cut short is refused.
		{"truncated", blob[:len(blob)-1], false},
		// Proves SPEC §12: a key file with bytes after its end is refused.
		{"trailing byte", append(append([]byte(nil), blob...), 0), false},
		// Proves SPEC §12: a key file over the size limit is refused before it is read.
		{"oversized", append(append([]byte(nil), blob...), make([]byte, MaxTPMBlob)...), false},
		// Proves SPEC §12: a key file whose wrapped private part was altered is refused by the TPM.
		{"flipped private byte", flip(privStart + len(k.private)/2), true},
		// Proves SPEC §12: a key file whose public point was replaced by another valid point is refused by the TPM.
		{"another public point", encodeTPMBlob(otherK.public, k.private), true},
		// Proves SPEC §12: a key file whose public point was altered off the curve is refused.
		{"flipped public point", flip(privStart - 2 - 5), false},
		// Proves SPEC §12: a key file whose public attributes were altered is refused.
		{"flipped public attribute", flip(pubStart + 4 + 3), false},
		// Proves SPEC §12: a key file for another kind of key (one that can decrypt) is refused.
		{"another kind of key", decrypting, false},
		// Proves SPEC §12: a key file of an unknown version is refused.
		{"unknown version", flip(len(tpmBlobMagic)), false},
		// Proves SPEC §12: an empty key file is refused.
		{"empty", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// The error is the sentinel itself, so its text is fixed and
			// holds nothing of the key file.
			if _, perr := parseTPMBlob(c.blob); (perr == nil) != c.byTPM {
				t.Fatalf("parse: %v", perr)
			}
			s, err := m.Signer(c.blob)
			if s != nil || err != ErrTPMKey {
				t.Fatalf("got %v, want ErrTPMKey", err)
			}
		})
	}
}

// transients returns the transient object handles loaded in the TPM.
func transients(t *testing.T, m *TPM) []tpm2.TPMHandle {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	rsp, err := tpm2.GetCapability{
		Capability:    tpm2.TPMCapHandles,
		Property:      uint32(tpm2.TPMHTTransient) << 24,
		PropertyCount: 64,
	}.Execute(m.t)
	if err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	h, err := rsp.CapabilityData.Data.Handles()
	if err != nil {
		t.Fatal(err)
	}
	return h.Handle
}

// Proves SPEC §12: nothing in the TPM has to be managed; after the key is made, loaded and used, no object of ours stays loaded.
func TestTPMNothingStaysLoaded(t *testing.T) {
	m := openTestTPM(t, testTPMPath(t))
	if h := transients(t, m); len(h) != 0 {
		t.Fatalf("transient objects before the test: %v", h)
	}
	blob, _, s := newTPMKey(t, m)
	for i := 0; i < 5; i++ {
		if _, err := s.Sign([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	// A refused key file leaves nothing either.
	bad := append([]byte(nil), blob...)
	bad[len(bad)-3] ^= 1
	if _, err := m.Signer(bad); err != ErrTPMKey {
		t.Fatalf("altered key: %v", err)
	}
	if h := transients(t, m); len(h) != 0 {
		t.Fatalf("transient objects left loaded: %v", h)
	}
	// The query does see what is loaded: the primary and the key.
	k, err := parseTPMBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	_, done, err := m.load(k)
	m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if h := transients(t, m); len(h) != 2 {
		t.Fatalf("while loaded: %v", h)
	}
	m.mu.Lock()
	done()
	m.mu.Unlock()
	if h := transients(t, m); len(h) != 0 {
		t.Fatalf("after flushing: %v", h)
	}
}

// Proves SPEC §12: the TPM signer may be used by several goroutines at once; it signs one at a time.
func TestTPMConcurrentSigning(t *testing.T) {
	m := openTestTPM(t, testTPMPath(t))
	_, pub, s := newTPMKey(t, m)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				msg := []byte{byte(g), byte(i)}
				env, err := Seal(Grant, msg, s)
				if err != nil {
					errs <- err
					return
				}
				if _, err := Open(Grant, env, pub, 10); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

// Proves SPEC §12: a signer whose TPM connection was closed refuses to sign.
func TestTPMClosedRefuses(t *testing.T) {
	m := openTestTPM(t, testTPMPath(t))
	_, _, s := newTPMKey(t, m)
	m.Close()
	if _, err := s.Sign([]byte("x")); err != ErrTPM {
		t.Fatalf("closed: %v", err)
	}
	if _, _, err := m.CreateKey(); err != ErrTPM {
		t.Fatalf("closed: %v", err)
	}
}

// Proves SPEC §12: a path that is neither a TPM device nor a TPM's socket is refused.
func TestOpenTPMRefusesOtherPaths(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{file, dir, filepath.Join(dir, "missing")} {
		if m, err := OpenTPM(p); m != nil || err != ErrTPM {
			t.Fatalf("OpenTPM: %v", err)
		}
	}
}
