package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §9 "accounts and confinement": blue's unit runs as an account of its own, never root, under a memory limit of 1 GB set by the service manager, with no capabilities, no new privileges, a read-only view of the system and a private state directory.
func TestBlueUnitConfinement(t *testing.T) {
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, "deploy", "portal-blue.service"))
	if err != nil {
		t.Fatal(err)
	}
	d := map[string][]string{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "[") {
			continue
		}
		k, v, _ := strings.Cut(l, "=")
		d[k] = append(d[k], v)
	}
	for k, want := range map[string]string{
		"User":                  "portal-blue",
		"Group":                 "portal-blue",
		"MemoryMax":             "1G",
		"CapabilityBoundingSet": "",
		"AmbientCapabilities":   "",
		"NoNewPrivileges":       "yes",
		"ProtectSystem":         "strict",
		"ProtectHome":           "yes",
		"StateDirectory":        "portal-blue",
		"StateDirectoryMode":    "0700",
	} {
		got, ok := d[k]
		if !ok || len(got) != 1 || got[0] != want {
			t.Errorf("%s=%q (set %d times); want %q once", k, got, len(got), want)
		}
	}
	// Proves SPEC §6 ("Proposed for phase N", N-45): blue's unit allows the address families it serves and dials with, and no netlink family.
	if got := d["RestrictAddressFamilies"]; len(got) != 1 || got[0] != "AF_INET AF_INET6 AF_UNIX" {
		t.Errorf("RestrictAddressFamilies=%q; want AF_INET AF_INET6 AF_UNIX once", got)
	}
	for _, k := range []string{"ReadWritePaths", "BindPaths", "InaccessiblePaths"} {
		if len(d[k]) != 0 {
			t.Errorf("%s is set: blue's writes go only to its state and runtime directories", k)
		}
	}
	// Proves SPEC §6 ("Proposed for phase N", V-5): nothing in blue's unit hides /proc/self/fd, through which alone blue connects to a socket.
	for _, k := range []string{"ProtectProc", "ProcSubset", "TemporaryFileSystem"} {
		if len(d[k]) != 0 {
			t.Errorf("%s is set: it may hide /proc/self/fd", k)
		}
	}
	// Proves SPEC §6 ("Proposed for phase N", N-45): blue's unit no longer waits for a shared directory of sockets.
	for _, v := range append(d["After"], d["Wants"]...) {
		if strings.Contains(v, "sockets") {
			t.Errorf("the unit still names the mount of the shared directory of sockets: %q", v)
		}
	}
}

// unitSettings reads a unit file's settings by key, the comments and the
// section lines left out.
func unitSettings(t *testing.T, path ...string) map[string][]string {
	t.Helper()
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(append([]string{root}, path...)...))
	if err != nil {
		t.Fatal(err)
	}
	d := map[string][]string{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "[") {
			continue
		}
		k, v, _ := strings.Cut(l, "=")
		d[k] = append(d[k], v)
	}
	return d
}

// Proves SPEC §6 ("Proposed for phase N", N-42): the push timer fires daily with a random delay well inside a day, and the service it starts runs portalgun push, for the system and for an admin that runs from an ordinary account.
func TestPushTimerIsDaily(t *testing.T) {
	for _, row := range []struct {
		dir, exec string
	}{
		{"deploy", "/usr/local/sbin/portalgun push"},
		{"deploy/user", "%h/.local/bin/portalgun --dir %h/.local/state/portalgun push"},
	} {
		timer := unitSettings(t, row.dir, "portalgun-push.timer")
		for k, want := range map[string]string{"OnCalendar": "daily", "RandomizedDelaySec": "1h", "Persistent": "true"} {
			if got := timer[k]; len(got) != 1 || got[0] != want {
				t.Errorf("%s: %s=%q; want %q once", row.dir, k, got, want)
			}
		}
		svc := unitSettings(t, row.dir, "portalgun-push.service")
		if got := svc["ExecStart"]; len(got) != 1 || got[0] != row.exec {
			t.Errorf("%s: ExecStart=%q; want %q", row.dir, got, row.exec)
		}
	}
}
