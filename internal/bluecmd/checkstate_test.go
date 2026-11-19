package bluecmd

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/cmdruid/portalgun/internal/signed"
)

// Proves SPEC §9 ("Proposed for phase P"): `portal-blue check-state` says whether a state directory is of this version, reading its configuration alone: a FIFO, a symbolic link or a file over the limit is refused at once as unreadable and never waited on, and nothing in the directory is made, opened for writing, changed or removed, the files a cut-short write left included (stage (ii) review, "not checked": the installer's check as root).
func TestCheckState(t *testing.T) {
	const (
		other  = "portal-blue: the state directory is of another version of portalgun; nothing was changed\n"
		unread = "portal-blue: a configuration file in the state directory cannot be read\n"
	)
	pemBytes, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signed.ECDSASignerFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	good := `{"format":3,"tunnel":"tunnel.example.test","admin_key":"` + signer.Public().String() +
		`","authority":"https://ca.example.test/dir","profile":"shortlived","roots":"/proc/self/fd/0","allow_ports":false,"host_confines":true}`
	for _, tc := range []struct {
		what string
		make func(t *testing.T, dir string)
		code int
		want string
	}{
		{"this version", func(t *testing.T, dir string) { write(t, dir, good) }, 0, ""},
		{"another version", func(t *testing.T, dir string) { write(t, dir, `{"format":2}`) }, 1, other},
		{"not set up", func(t *testing.T, dir string) {}, 0, ""},
		{"not a configuration", func(t *testing.T, dir string) { write(t, dir, "format 3") }, 1, unread},
		{"a FIFO", func(t *testing.T, dir string) {
			if err := syscall.Mkfifo(filepath.Join(dir, "config.json"), 0o600); err != nil {
				t.Skip("no FIFO here")
			}
		}, 1, unread},
		{"a symbolic link", func(t *testing.T, dir string) {
			target := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(target, []byte(good), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, "config.json")); err != nil {
				t.Fatal(err)
			}
		}, 1, unread},
		{"a directory", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, "config.json"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, 1, unread},
		{"over the limit", func(t *testing.T, dir string) { write(t, dir, good+string(make([]byte, 9<<10))) }, 1, unread},
	} {
		t.Run(tc.what, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			files := otherFiles()
			delete(files, "config.json")
			writeState(t, dir, files)
			tc.make(t, dir)
			before := snapshot(t, dir)
			r := runMain(t, "check-state", "--state", dir)
			if r.code != tc.code || r.stderr != tc.want || r.stdout != "" {
				t.Fatalf("%d %q %q; want %d %q", r.code, r.stdout, r.stderr, tc.code, tc.want)
			}
			sameSnapshot(t, tc.what, before, snapshot(t, dir))
		})
	}
	if r := runMain(t, "check-state", "extra"); r.code != 2 || r.stderr != "usage: "+formsCheck+"\n" {
		t.Fatalf("an argument: %d %q", r.code, r.stderr)
	}
}

func write(t *testing.T, dir, config string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
}
