package sockpath

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Proves the repository's rule against package-level state for this package's test hook: the hook is read without a lock, so no test of the package may run in parallel.
func TestNoTestRunsInParallel(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no test sources found: %v", err)
	}
	needle := "t." + "Parallel("
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), needle) {
			t.Errorf("%s calls %s; the package's test hook is not safe to read concurrently", f, needle)
		}
	}
}
