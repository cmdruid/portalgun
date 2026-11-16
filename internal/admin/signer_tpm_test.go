//go:build linux

package admin

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// tpmEnv names a TPM device to test against instead of a software TPM.
const tpmEnv = "PORTALGUN_TEST_TPM"

const tpmSkip = "TPM tests skipped: no software TPM (install swtpm) and " + tpmEnv +
	" is not set; run them with swtpm installed, or against a real TPM as root with `sudo make test-tpm GO=<path to go>`"

// startSoftTPM starts a software TPM on fresh state for the length of the
// test and returns its socket.
func startSoftTPM(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("swtpm")
	if err != nil {
		t.Skip(tpmSkip)
	}
	run, err := os.MkdirTemp("", "swtpm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	sock := filepath.Join(run, "tpm.sock")
	cmd := exec.Command(bin, "socket", "--tpm2",
		"--tpmstate", "dir="+run,
		"--server", "type=unixio,path="+sock,
		"--ctrl", "type=unixio,path="+filepath.Join(run, "ctrl.sock"),
		"--flags", "not-need-init,startup-clear")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		_ = cmd.Wait()
	})
	testutil.Eventually(t, 10*time.Second, "the software TPM's socket", func() bool {
		fi, err := os.Stat(sock)
		return err == nil && fi.Mode()&os.ModeSocket != 0
	})
	return sock
}

// testTPMPath returns the TPM named by tpmEnv, or a new software TPM.
func testTPMPath(t *testing.T) string {
	t.Helper()
	if p := os.Getenv(tpmEnv); p != "" {
		return p
	}
	return startSoftTPM(t)
}

// newTPMFixture is a fixture whose first use makes the grant key in a TPM.
func newTPMFixture(t *testing.T) *fixture {
	f := newFixture(t)
	f.signer = signerKindTPM
	f.tpm = testTPMPath(t)
	return f
}

func (f *fixture) signing() registry.Signing {
	var sg registry.Signing
	f.withReg(func(r *registry.Registry) { sg, _ = r.GetSigning() })
	return sg
}

func (f *fixture) keyFile(name string) string { return filepath.Join(f.dir, keysDir, name) }

func exists(p string) bool {
	_, err := os.Lstat(p)
	return !errors.Is(err, fs.ErrNotExist)
}

// Proves SPEC §12: with --signer tpm the grant key is made in the TPM at first use, kept as a key file, and recorded as kind tpm; its public key is in the invite and red accepts grants it signs.
func TestTPMSignerFirstUse(t *testing.T) {
	f := newTPMFixture(t)
	f.initRed(nil)
	if !exists(f.keyFile(grantTPMFile)) || exists(f.keyFile(grantKeyFile)) {
		t.Fatal("want a TPM key file and no private key file")
	}
	if sg := f.signing(); sg.SignerKind != "tpm" || sg.SignerKey != f.adminKey.String() {
		t.Fatalf("recorded: %+v", sg)
	}
	inv := f.must(0, "gateway", "show", "r1")
	invite, err := pairing.ParseInvite(inv.out)
	if err != nil || invite.AdminKey != f.adminKey.String() {
		t.Fatalf("invite: %v", err)
	}
	// Later runs use what is recorded, without the flag.
	f.signer = ""
	f.addBlue("b1")
	f.must(0, "open", "--on", "b1", "--to", "port:8080", "--access", "public", "--name", "app")
	f.res.publish("app.example.test")
	f.must(0, "verify", "app.example.test")
	p := f.red.open(f.adminKey)
	if len(p.Grants) != 1 || len(p.Grants[0].Grant.Entries) != 1 {
		t.Fatalf("grants on red: %+v", p.Grants)
	}
}

// Proves SPEC §12: the registry records the TPM key; with its key file gone, nothing is signed and no new key is made.
func TestTPMSignerKeyFileRemoved(t *testing.T) {
	f := newTPMFixture(t)
	f.initRed(nil)
	if err := os.Remove(f.keyFile(grantTPMFile)); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"tpm", ""} {
		f.signer = flag
		r := f.run("gateway", "show", "r1")
		if r.code != 1 || r.out != "" || r.err != "portalgun: "+errSignerMissing.Error()+"\n" {
			t.Fatalf("%d %q", r.code, r.all())
		}
		if got := f.run("push"); got.code != 1 {
			t.Fatalf("push: %d", got.code)
		}
	}
	if exists(f.keyFile(grantTPMFile)) || exists(f.keyFile(grantKeyFile)) {
		t.Fatal("a new key was made")
	}
	if sg := f.signing(); sg.SignerKind != "tpm" || sg.SignerKey != f.adminKey.String() {
		t.Fatalf("recorded: %+v", sg)
	}
}

// Proves SPEC §12: the registry refuses to sign if the kind of key changes: --signer naming another kind than the one recorded is refused, either way.
func TestTPMSignerKindChange(t *testing.T) {
	cases := []struct {
		name, first, then string
	}{
		// Proves SPEC §12: a registry that records a TPM key refuses --signer file.
		{"tpm then file", "tpm", "file"},
		// Proves SPEC §12: a registry that records a key in a file refuses --signer tpm.
		{"file then tpm", "file", "tpm"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newTPMFixture(t)
			f.signer = c.first
			f.initRed(nil)
			f.signer = c.then
			r := f.run("gateway", "show", "r1")
			if r.code != 1 || r.out != "" || r.err != "portalgun: "+errSignerKindChanged.Error()+"\n" {
				t.Fatalf("%d %q", r.code, r.all())
			}
			if got := f.run("push"); got.code != 1 {
				t.Fatalf("push: %d", got.code)
			}
			if sg := f.signing(); sg.SignerKind != c.first || sg.SignerKey != f.adminKey.String() {
				t.Fatalf("recorded: %+v", sg)
			}
			f.signer = c.first
			f.must(0, "gateway", "show", "r1")
		})
	}
}

// Proves SPEC §12: the key file is useless with another TPM: with a second TPM in place of the first, nothing is signed and no new key is made.
func TestTPMSignerOtherTPM(t *testing.T) {
	f := newTPMFixture(t)
	f.initRed(nil)
	before, err := os.ReadFile(f.keyFile(grantTPMFile))
	if err != nil {
		t.Fatal(err)
	}
	f.tpm = startSoftTPM(t)
	r := f.run("gateway", "show", "r1")
	if r.code != 1 || r.out != "" || r.err != "portalgun: "+errSignerTPMLoad.Error()+"\n" {
		t.Fatalf("%d %q", r.code, r.all())
	}
	if got := f.run("push"); got.code != 1 {
		t.Fatalf("push: %d", got.code)
	}
	after, err := os.ReadFile(f.keyFile(grantTPMFile))
	if err != nil || string(after) != string(before) {
		t.Fatal("the key file was replaced")
	}
	// Without a TPM at all, likewise.
	f.tpm = filepath.Join(t.TempDir(), "no-tpm")
	if r := f.run("gateway", "show", "r1"); r.code != 1 || r.err != "portalgun: "+errTPMOpen.Error()+"\n" {
		t.Fatalf("%d %q", r.code, r.all())
	}
}

// Proves SPEC §12: a TPM key file that exists while the registry records no signer is loaded and recorded, not replaced.
func TestTPMSignerRecordedAfterCrash(t *testing.T) {
	f := newFixture(t)
	f.tpm = testTPMPath(t)
	m, err := signed.OpenTPM(f.tpm)
	if err != nil {
		t.Fatal(err)
	}
	blob, pub, err := m.CreateKey()
	m.Close()
	if err != nil {
		t.Fatal(err)
	}
	d, err := state.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := d.Sub(keysDir)
	if err := keys.WriteOnce(grantTPMFile, blob); err != nil {
		t.Fatal(err)
	}
	// No --signer: the file left behind decides the kind.
	if got := f.adminKeyFromInit(); got != pub {
		t.Fatal("the existing key was not used")
	}
	if sg := f.signing(); sg.SignerKind != "tpm" || sg.SignerKey != pub.String() {
		t.Fatalf("recorded: %+v", sg)
	}
	if exists(f.keyFile(grantKeyFile)) {
		t.Fatal("a file key was made as well")
	}
}

// Proves SPEC §12: when the registry records nothing but both kinds of key file exist, the admin refuses rather than choose.
func TestTPMSignerBothKeyFilesRefused(t *testing.T) {
	f := newFixture(t)
	d, err := state.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := d.Sub(keysDir)
	pemBytes, _ := signed.GenerateECDSAKey()
	if err := keys.WriteOnce(grantKeyFile, pemBytes); err != nil {
		t.Fatal(err)
	}
	if err := keys.WriteOnce(grantTPMFile, []byte("x")); err != nil {
		t.Fatal(err)
	}
	r := f.run("gateway", "add", "r1", testDest, "--zone", testZone, "--by-hand")
	if r.code != 1 || !strings.Contains(r.err, errSignerBoth.Error()) {
		t.Fatalf("%d %q", r.code, r.all())
	}
	if sg := f.signing(); sg.SignerKind != "" {
		t.Fatalf("recorded: %+v", sg)
	}
}
