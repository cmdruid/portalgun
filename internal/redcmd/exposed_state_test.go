package redcmd

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Proves SPEC §9 "accounts and confinement": red's state directory, which holds the tunnel key, is private to red's account: the service refuses to start on a directory that group or others can read, and does not listen.
func TestRunRefusesAStateOthersCanRead(t *testing.T) {
	admin := newAdmin(t)
	state := filepath.Join(t.TempDir(), "state")
	if code, _, errText := run(context.Background(), env(nil), "", "init", "--zone", zoneName, "--admin-key", admin.Public().String(), "--state", state); code != 0 {
		t.Fatalf("init: %d %q", code, errText)
	}
	spool := filepath.Join(t.TempDir(), "spool")
	args := []string{"run", "--state", state, "--spool", spool, "--listen", "127.0.0.1:0", "--listen-http", ""}
	for _, mode := range []os.FileMode{0o750, 0o705, 0o755, 0o770} {
		if err := os.Chmod(state, mode); err != nil {
			t.Fatal(err)
		}
		code, out, errText := run(context.Background(), env(nil), "", args...)
		if code != 1 || out != "" || errText != "portal-red: the state directory cannot be used\n" {
			t.Errorf("mode %o: %d %q %q", mode, code, out, errText)
		}
	}
}
