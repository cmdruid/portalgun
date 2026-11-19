package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// installBlue runs deploy/install-blue.sh, as root would but without root:
// id says 0, systemctl and systemd-analyze say nothing, and every command
// that would write outside the script's own temporary directory (install,
// useradd, cp) is recorded and fails. It returns the script's standard
// error, whether it succeeded, and the writes it tried.
func installBlue(t *testing.T, args ...string) (stderr string, ok bool, writes string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the installer is for Linux")
	}
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	realID, err := exec.LookPath("id")
	if err != nil {
		t.Skip("no id")
	}
	shims, log := t.TempDir(), filepath.Join(t.TempDir(), "writes")
	scripts := map[string]string{
		"id":              `if [ "${1:-}" = -u ]; then echo 0; else exec ` + realID + ` "$@"; fi`,
		"systemctl":       `exit 0`,
		"systemd-analyze": `exit 0`,
		"install":         `echo "install $*" >>` + log + `; exit 1`,
		"useradd":         `echo "useradd $*" >>` + log + `; exit 1`,
		"cp":              `echo "cp $*" >>` + log + `; exit 1`,
	}
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(shims, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(t.TempDir(), "portal-blue")
	if err := os.WriteFile(bin, []byte("not a program"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", append([]string{filepath.Join(root, "deploy", "install-blue.sh"), bin}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+shims+string(os.PathListSeparator)+os.Getenv("PATH"))
	var errb strings.Builder
	cmd.Stderr = &errb
	runErr := cmd.Run()
	b, _ := os.ReadFile(log)
	return errb.String(), runErr == nil, string(b)
}

// Proves SPEC §9 ("Proposed for phase P"): install-blue.sh refuses a --socket-dir name holding a newline, a pattern character, %, a backslash, a quote or a leading -, before it writes anything, and never repeats the name (D-9; stage (ii) review, finding 5).
func TestInstallBlueRefusesSocketDirNames(t *testing.T) {
	for _, c := range []struct {
		name, dir, want string
	}{
		{"a newline", "/usr/share\n/usr/lib", "refused: a socket directory's name holds a newline"},
		{"a newline that writes a line of its own", "/usr/share\nExecStartPre=+/bin/sh", "refused: a socket directory's name holds a newline"},
		{"a pattern", "/usr/*", "refused: a socket directory is named by its plain absolute path"},
		{"a pattern of one character", "/us?", "refused: a socket directory is named by its plain absolute path"},
		{"a bracket", "/[u]sr", "refused: a socket directory is named by its plain absolute path"},
		{"%", "/usr/%share", "refused: a socket directory is named by its plain absolute path"},
		{"a backslash", `/usr/sh\are`, "refused: a socket directory is named by its plain absolute path"},
		{"a quote", `/usr/'share`, "refused: a socket directory is named by its plain absolute path"},
		{"a space", "/usr/share /usr/lib", "refused: a socket directory is named by its plain absolute path"},
		{"a leading -", "-/usr/share", "refused: a socket directory's name begins with -"},
	} {
		t.Run(c.name, func(t *testing.T) {
			stderr, ok, writes := installBlue(t, "--socket-dir", "/usr", "--socket-dir", c.dir)
			if ok || writes != "" {
				t.Fatalf("not refused, or wrote: %v %q\n%s", ok, writes, stderr)
			}
			if stderr != "install-blue: "+c.want+"\n" {
				t.Fatalf("%q, want %q", stderr, c.want)
			}
		})
	}
}

// Proves SPEC §9 ("Proposed for phase P"): install-blue.sh refuses a socket directory one of whose parents is not root's or is writable by group or others, before it writes anything: its owner could later put a link there that the bind would follow at blue's next start (D-9; stage (ii) review, finding 6).
func TestInstallBlueRefusesAParentNotRoots(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("run as root: a directory made here is root's")
	}
	dir := filepath.Join(t.TempDir(), "svc")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	stderr, ok, writes := installBlue(t, "--socket-dir", dir)
	if ok || writes != "" {
		t.Fatalf("not refused, or wrote: %v %q\n%s", ok, writes, stderr)
	}
	want := "install-blue: refused: a parent of the socket directory " + dir + " is not root's, or is writable by group or others; its owner could put a link in the directory's place\n"
	if stderr != want {
		t.Fatalf("%q, want %q", stderr, want)
	}
}

// Proves SPEC §9 ("Proposed for phase P"): install-blue.sh takes a plain socket directory whose parents are root's and closed to group and others, and goes on to install (D-9).
func TestInstallBlueTakesAPlainDirectory(t *testing.T) {
	for _, d := range []string{"/usr/share", "/usr/lib"} {
		if fi, err := os.Lstat(d); err != nil || !fi.IsDir() {
			t.Skipf("%s is not a directory here", d)
		}
	}
	stderr, _, writes := installBlue(t, "--socket-dir", "/usr/share", "--socket-dir", "/usr/lib")
	if writes == "" || strings.Contains(stderr, "refused") {
		t.Fatalf("stopped before installing: %q", stderr)
	}
}
