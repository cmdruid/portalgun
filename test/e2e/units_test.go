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
	// Proves SPEC §8 ("Proposed: the owner is checked at every connection"): blue's unit allows the kernel's question, the netlink address family, beside the families it serves and dials with, and nothing more; it needs no capability for it.
	if got := d["RestrictAddressFamilies"]; len(got) != 1 || got[0] != "AF_INET AF_INET6 AF_UNIX AF_NETLINK" {
		t.Errorf("RestrictAddressFamilies=%q; want AF_INET AF_INET6 AF_UNIX AF_NETLINK once", got)
	}
	for _, k := range []string{"ReadWritePaths", "BindPaths", "InaccessiblePaths"} {
		if len(d[k]) != 0 {
			t.Errorf("%s is set: blue's writes go only to its state and runtime directories", k)
		}
	}
}
