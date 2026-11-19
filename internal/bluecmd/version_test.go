package bluecmd

import (
	"bytes"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cmdruid/portalgun/internal/signed"
)

// entryState is what a file or directory of a state directory is, for the
// comparison before and after: its mode, its size and its content.
type entryState struct {
	mode    fs.FileMode
	size    int64
	content []byte
}

// snapshot is every entry under dir, by its path relative to dir.
func snapshot(t *testing.T, dir string) map[string]entryState {
	t.Helper()
	out := map[string]entryState{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		e := entryState{mode: fi.Mode(), size: fi.Size()}
		if fi.Mode().IsRegular() {
			if e.content, err = os.ReadFile(path); err != nil {
				return err
			}
		}
		if fi.IsDir() {
			e.size = 0
		}
		out[rel] = e
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// sameSnapshot fails the test unless a and b hold the same entries, each
// with the same mode, size and content.
func sameSnapshot(t *testing.T, what string, a, b map[string]entryState) {
	t.Helper()
	if len(a) != len(b) {
		t.Fatalf("%s: %d entries before, %d after", what, len(a), len(b))
	}
	for k, x := range a {
		y, ok := b[k]
		if !ok || x.mode != y.mode || x.size != y.size || !bytes.Equal(x.content, y.content) {
			t.Fatalf("%s: %s changed", what, k)
		}
	}
}

// otherVersionState makes a state directory as another version of
// portalgun leaves one, with config as its config.json, and everything else
// blue could touch: the first and second accounts' records, the memory, a
// links file of version 3, the stored grant and statement, the four key
// files, the certificate cache with a certificate, its key and its record,
// and the files a write cut short left (which opening a state directory
// removes), at the top, among the keys and in the certificate cache, with a
// lock the certificate library left. Blue keeps no lock file of its own.
func otherVersionState(t *testing.T, config string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	files := otherFiles()
	files["config.json"] = config
	writeState(t, dir, files)
	return dir
}

// otherFiles are the files of a state directory that has been used, but its
// configuration.
func otherFiles() map[string]string {
	const cache = "certificates/certificates/ca.example.test-dir/app.example.test/"
	files := keyFiles()
	for name, content := range map[string]string{
		"account.json":                  `{"format":1,"account":"https://ca.example.test/acct/1","caa_identity":"ca.example.test"}`,
		"wildcard-account.json":         `{"format":1}`,
		"memory.json":                   `{"grant":{"serial":5,"hash":"x","oldest_format":1},"statement":{"serial":5,"hash":"y"},"floor":1}`,
		"links":                         `{"version":3,"spent":[],"sessions":[]}`,
		"grant.envelope":                `not an envelope`,
		"statement.envelope":            `not an envelope either`,
		cache + "app.example.test.crt":  "-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n",
		cache + "app.example.test.key":  "-----BEGIN EC PRIVATE KEY-----\nnot a key\n-----END EC PRIVATE KEY-----\n",
		cache + "app.example.test.json": `{"sans":["app.example.test"]}`,
		"certificates/locks/issue_cert_app.example.test.lock": `{"created":"2026-01-01T00:00:00Z"}`,
		".tmp-memory.json-123":                                "cut short",
		"keys/.tmp-account.pem-456":                           "cut short",
		cache + ".tmp-app.example.test.crt-789":               "cut short",
	} {
		files[name] = content
	}
	return files
}

// keyFiles are the four key files as an operator may copy them into keys/.
func keyFiles() map[string]string {
	key := func(what string) string {
		return "-----BEGIN PRIVATE KEY-----\nnot the " + what + " key\n-----END PRIVATE KEY-----\n"
	}
	return map[string]string{
		"keys/portal.pem":           key("portal"),
		"keys/certificate.pem":      key("certificate"),
		"keys/account.pem":          key("account"),
		"keys/wildcard-account.pem": key("second account"),
	}
}

// writeState writes files under dir, each directory 0700 and each file 0600
// but the links file, which is 0640.
func writeState(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := files["links"]; ok {
		if err := os.Chmod(filepath.Join(dir, "links"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase P"): blue's config format is 3 (D-1); a
// state directory whose config.json is of another format is of another
// version of portalgun: `run`, `setup` and `wildcard-issuer` each read the
// configuration first and exit non-zero with the one fixed sentence before
// any other file is opened, created, truncated or removed: the directory is
// byte for byte the same after (names, sizes, contents, modes; the files a
// cut-short write left included), no links file is made, no certificate
// authority is asked anything and no tunnel is dialled. A configuration that
// cannot be read is refused as unreadable, and changes nothing either.
func TestOtherVersionRefusedFirst(t *testing.T) {
	w := newUntouched(t)
	const (
		other   = "portal-blue: the state directory is of another version of portalgun; nothing was changed\n"
		unread  = "portal-blue: a configuration file in the state directory cannot be read\n"
		config1 = `{"format":1,"tunnel":"tunnel.example.test","admin_key":"x","authority":"https://ca.example.test/dir","profile":"","roots":""}`
	)
	// A configuration that LoadConfig would accept, which each of the
	// refused spellings below departs from by one thing.
	pemBytes, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signed.ECDSASignerFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	good := `{"format":3,"tunnel":"tunnel.example.test","admin_key":"` + signer.Public().String() +
		`","authority":"https://ca.example.test/dir","profile":"shortlived","roots":"","allow_ports":false,"host_confines":true}`
	config2 := `{"format":2,"tunnel":"tunnel.example.test","admin_key":"` + signer.Public().String() +
		`","authority":"https://ca.example.test/dir","profile":"shortlived","roots":""}`
	for _, tc := range []struct {
		what, config, want string
	}{
		// Proves SPEC §6 ("Proposed for phase O"): the check made first decides what the strict read decides, so nothing is changed before a configuration is refused.
		{"FORMAT in capitals", strings.Replace(good, `"format"`, `"FORMAT"`, 1), unread},
		{"FORMAT alone", `{"FORMAT":3}`, unread},
		{"unknown field", strings.Replace(good, `"format":3,`, `"format":3,"extra":1,`, 1), unread},
		{"duplicate format", strings.Replace(good, `"format":3,`, `"format":3,"format":3,`, 1), unread},
		{"trailing value", good + "\n{}", unread},
		{"over the size limit", good + strings.Repeat(" ", 8<<10), unread},
		// Proves SPEC §6 ("Proposed for phase P"): config format 3 always holds the machine's two choices; a file without either is not read (D-1).
		{"no allow_ports", strings.Replace(good, `"allow_ports":false,`, ``, 1), unread},
		{"no host_confines", strings.Replace(good, `,"host_confines":true`, ``, 1), unread},
		// Proves SPEC §6 ("Proposed for phase P"): a state directory of config format 2 is of another version, read for nothing else (D-1).
		{"format 2", config2, other},
		{"format 1", config1, other},
		{"format 4", `{"format":4}`, other},
		{"format 0", `{"format":0,"tunnel":"tunnel.example.test"}`, other},
		{"no format", `{"tunnel":"tunnel.example.test"}`, unread},
		{"not JSON", `format 2`, unread},
	} {
		t.Run(tc.what, func(t *testing.T) {
			invite := newInvite(t)
			for _, args := range []func(dir string) []string{w.run, w.setup(invite), w.issuer} {
				dir := otherVersionState(t, tc.config)
				before := snapshot(t, dir)
				args := args(dir)
				r := runMain(t, args...)
				if r.code == exitOK || r.stderr != tc.want || r.stdout != "" {
					t.Fatalf("%s: exit %d, stdout %q, stderr %q", args[0], r.code, r.stdout, r.stderr)
				}
				sameSnapshot(t, args[0], before, snapshot(t, dir))
			}
		})
	}
	w.nothingAsked(t)
}

// untouched is a certificate authority and a tunnel that count what is asked
// of them, for commands that must ask nothing.
type untouched struct {
	ca             string
	tunnel         string
	asked, dialled atomic.Int64
}

func newUntouched(t *testing.T) *untouched {
	t.Helper()
	w := &untouched{}
	ca := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.asked.Add(1)
		http.NotFound(rw, r)
	}))
	t.Cleanup(ca.Close)
	w.ca = ca.URL
	tunnel, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnel.Close() })
	w.tunnel = tunnel.Addr().String()
	go func() {
		for {
			c, err := tunnel.Accept()
			if err != nil {
				return
			}
			w.dialled.Add(1)
			c.Close()
		}
	}()
	return w
}

// run, setup and issuer are the arguments of each command on dir.
func (w *untouched) run(dir string) []string {
	return []string{"run", "--state", dir, "--dial", w.tunnel}
}

func (w *untouched) setup(invite string) func(string) []string {
	return func(dir string) []string {
		return []string{"setup", "--agree-tos", "--state", dir, "--authority", w.ca + "/dir", invite}
	}
}

func (w *untouched) issuer(dir string) []string {
	return []string{"wildcard-issuer", "--agree-tos", "--state", dir, "--authority", w.ca + "/second"}
}

// nothingAsked fails the test if the authority was asked anything or the
// tunnel dialled.
func (w *untouched) nothingAsked(t *testing.T) {
	t.Helper()
	if w.asked.Load() != 0 || w.dialled.Load() != 0 {
		t.Fatalf("the authority was asked %d times, the tunnel dialled %d times", w.asked.Load(), w.dialled.Load())
	}
}

// Proves SPEC §6 ("Proposed for phase O"): `run` and `wildcard-issuer` on a state directory with no config.json (an empty one, one holding only keys/, one holding everything but the configuration, cut-short writes included) or none at all exit non-zero with the one fixed sentence before any file is opened, created or removed: the directory is byte for byte the same after (names, sizes, contents, modes), a missing one is not made, no certificate authority is asked anything and no tunnel is dialled.
func TestNotSetUpRefusedFirst(t *testing.T) {
	w := newUntouched(t)
	const notSetUp = "portal-blue: the state directory has no configuration; run setup\n"
	for _, tc := range []struct {
		what  string
		files map[string]string
	}{
		{"empty", map[string]string{}},
		{"only keys", keyFiles()},
		{"everything but the configuration", otherFiles()},
	} {
		t.Run(tc.what, func(t *testing.T) {
			for _, args := range []func(dir string) []string{w.run, w.issuer} {
				dir := filepath.Join(t.TempDir(), "state")
				writeState(t, dir, tc.files)
				before := snapshot(t, dir)
				args := args(dir)
				r := runMain(t, args...)
				if r.code != exitFailed || r.stderr != notSetUp || r.stdout != "" {
					t.Fatalf("%s: exit %d, stdout %q, stderr %q", args[0], r.code, r.stdout, r.stderr)
				}
				sameSnapshot(t, args[0], before, snapshot(t, dir))
			}
		})
	}
	t.Run("no directory", func(t *testing.T) {
		for _, args := range []func(dir string) []string{w.run, w.issuer} {
			dir := filepath.Join(t.TempDir(), "state")
			args := args(dir)
			r := runMain(t, args...)
			if r.code != exitFailed || r.stderr != notSetUp || r.stdout != "" {
				t.Fatalf("%s: exit %d, stdout %q, stderr %q", args[0], r.code, r.stdout, r.stderr)
			}
			if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("%s made the state directory: %v", args[0], err)
			}
		}
	})
	w.nothingAsked(t)
}

// Proves SPEC §6 ("Proposed for phase O"): `setup` runs on a state directory with no config.json, and on one holding only the key files an operator copied into keys/ it reuses the four of them, none rewritten: the same files, contents and modes after.
func TestSetupReusesCopiedKeys(t *testing.T) {
	a, b := startPebble(t), startPebble(t)
	from, _ := initAt(t, a)
	if r := runMain(t, "wildcard-issuer", "--authority", b.DirectoryURL, "--authority-roots", pebbleRoots(t), "--caa-identity", "ca2.example.test", "--agree-tos", "--state", from); r.code != exitOK {
		t.Fatalf("wildcard-issuer: exit %d: %s", r.code, r.stderr)
	}
	files := map[string]string{}
	for name := range keyFiles() {
		data, err := os.ReadFile(filepath.Join(from, name))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(data)
	}
	dir := filepath.Join(t.TempDir(), "state")
	writeState(t, dir, files)
	before := map[string]os.FileInfo{}
	for name := range files {
		fi, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		before[name] = fi
	}
	r := runMain(t, "setup", newInvite(t), "--agree-tos", "--state", dir, "--authority", a.DirectoryURL, "--authority-roots", pebbleRoots(t), "--caa-identity", "ca.example.test")
	if r.code != exitOK {
		t.Fatalf("setup: exit %d: %s", r.code, r.stderr)
	}
	for name, content := range files {
		p := filepath.Join(dir, name)
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(before[name], fi) || fi.Mode() != before[name].Mode() || string(data) != content {
			t.Fatalf("%s was rewritten", name)
		}
	}
}
