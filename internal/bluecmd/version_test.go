package bluecmd

import (
	"bytes"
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
// portalgun leaves one, with config as its config.json: an account, a
// memory, a links file of version 3, a stored grant, keys, certificates and
// a file a write cut short left (which opening a state directory removes).
func otherVersionState(t *testing.T, config string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	files := map[string]string{
		"config.json":                   config,
		"account.json":                  `{"format":1,"account":"https://ca.example.test/acct/1","caa_identity":"ca.example.test"}`,
		"memory.json":                   `{"grant":{"serial":5,"hash":"x","oldest_format":1},"statement":{"serial":5,"hash":"y"},"floor":1}`,
		"links":                         `{"version":3,"spent":[],"sessions":[]}`,
		"grant.envelope":                `not an envelope`,
		"keys/portal.pem":               "-----BEGIN EC PRIVATE KEY-----\nnot a key\n-----END EC PRIVATE KEY-----\n",
		"certificates/acme/a/b.crt":     "not a certificate",
		".tmp-memory.json-123":          "cut short",
		"keys/.tmp-account.pem-456":     "cut short",
		"wildcard-account.json":         `{"format":1}`,
		"certificates/acme/a/b.key.tmp": "x",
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
	if err := os.Chmod(filepath.Join(dir, "links"), 0o640); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Proves SPEC §6 ("Proposed for phase O"): blue's config format is 2; a
// state directory whose config.json is of another format is of another
// version of portalgun: `run`, `setup` and `wildcard-issuer` each read the
// configuration first and exit non-zero with the one fixed sentence before
// any other file is opened, created, truncated or removed: the directory is
// byte for byte the same after (names, sizes, contents, modes; the files a
// cut-short write left included), no links file is made, no certificate
// authority is asked anything and no tunnel is dialled. A configuration that
// cannot be read is refused as unreadable, and changes nothing either.
func TestOtherVersionRefusedFirst(t *testing.T) {
	var asked atomic.Int64
	ca := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(ca.Close)
	tunnel, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnel.Close() })
	var dialled atomic.Int64
	go func() {
		for {
			c, err := tunnel.Accept()
			if err != nil {
				return
			}
			dialled.Add(1)
			c.Close()
		}
	}()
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
	good := `{"format":2,"tunnel":"tunnel.example.test","admin_key":"` + signer.Public().String() +
		`","authority":"https://ca.example.test/dir","profile":"shortlived","roots":""}`
	for _, tc := range []struct {
		what, config, want string
	}{
		// Proves SPEC §6 ("Proposed for phase O"): the check made first decides what the strict read decides, so nothing is changed before a configuration is refused.
		{"FORMAT in capitals", strings.Replace(good, `"format"`, `"FORMAT"`, 1), unread},
		{"FORMAT alone", `{"FORMAT":2}`, unread},
		{"unknown field", strings.Replace(good, `"format":2,`, `"format":2,"extra":1,`, 1), unread},
		{"duplicate format", strings.Replace(good, `"format":2,`, `"format":2,"format":2,`, 1), unread},
		{"trailing value", good + "\n{}", unread},
		{"over the size limit", good + strings.Repeat(" ", 8<<10), unread},
		{"format 1", config1, other},
		{"format 3", `{"format":3}`, other},
		{"format 0", `{"format":0,"tunnel":"tunnel.example.test"}`, other},
		{"no format", `{"tunnel":"tunnel.example.test"}`, unread},
		{"not JSON", `format 2`, unread},
	} {
		t.Run(tc.what, func(t *testing.T) {
			invite := newInvite(t)
			for _, args := range []func(dir string) []string{
				func(dir string) []string { return []string{"run", "--state", dir, "--dial", tunnel.Addr().String()} },
				func(dir string) []string {
					return []string{"setup", "--agree-tos", "--state", dir, "--authority", ca.URL + "/dir", invite}
				},
				func(dir string) []string {
					return []string{"wildcard-issuer", "--agree-tos", "--state", dir, "--authority", ca.URL + "/second"}
				},
			} {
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
	if asked.Load() != 0 || dialled.Load() != 0 {
		t.Fatalf("the authority was asked %d times, the tunnel dialled %d times", asked.Load(), dialled.Load())
	}
}
