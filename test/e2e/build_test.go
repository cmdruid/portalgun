package e2e

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §9 "building and installing": each role is one binary built
// without cgo, and each answers a call with no command with its usage text
// and the exit status for a usage error.
func TestBuiltPrograms(t *testing.T) {
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	// `go test` puts its own toolchain's directory first on the PATH.
	build := exec.Command("go", "build", "-trimpath", "-o", out+string(os.PathSeparator), "./cmd/...")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	for _, program := range []string{"portalgun", "portal-red", "portal-blue"} {
		cmd := exec.Command(filepath.Join(out, program))
		cmd.Env = []string{}
		b, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 {
			t.Errorf("%s with no command: %v, want exit status 2", program, err)
		}
		if !strings.Contains(string(b), program) {
			t.Errorf("%s printed no usage text: %q", program, b)
		}
	}
}
