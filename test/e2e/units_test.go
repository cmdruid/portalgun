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
	d := unitSettings(t, "deploy", "portal-blue.service")
	once := func(rows map[string]string) {
		t.Helper()
		for k, want := range rows {
			if got := d[k]; len(got) != 1 || got[0] != want {
				t.Errorf("%s=%q (set %d times); want %q once", k, got, len(got), want)
			}
		}
	}
	once(map[string]string{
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
	})
	// Proves SPEC §6 ("Proposed for phase N", N-45): blue's unit allows the address families it serves and dials with, and no netlink family.
	once(map[string]string{"RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX"})
	// Proves SPEC §9 ("Proposed for phase P"): the confined unit keeps blue from the machine's devices, kernel, clock, host name, control groups, System V IPC and keyrings, from new namespaces, real-time scheduling, set-user-ID files, other personalities and writable code, and its files are its own (D-8).
	once(map[string]string{
		"PrivateTmp":              "yes",
		"PrivateDevices":          "yes",
		"DevicePolicy":            "closed",
		"PrivateIPC":              "yes",
		"RemoveIPC":               "yes",
		"KeyringMode":             "private",
		"ProtectKernelTunables":   "yes",
		"ProtectKernelModules":    "yes",
		"ProtectKernelLogs":       "yes",
		"ProtectControlGroups":    "yes",
		"ProtectClock":            "yes",
		"ProtectHostname":         "yes",
		"RestrictNamespaces":      "yes",
		"RestrictRealtime":        "yes",
		"RestrictSUIDSGID":        "yes",
		"LockPersonality":         "yes",
		"MemoryDenyWriteExecute":  "yes",
		"SystemCallArchitectures": "native",
		"UMask":                   "0077",
	})
	// Proves SPEC §9 ("Proposed for phase P"): blue's threads and descriptors are bounded, the descriptors sized from MaxRequests and the socket walk (D-8).
	once(map[string]string{"TasksMax": "256", "LimitNOFILE": "8192"})
	// Proves SPEC §9 ("Proposed for phase P"): blue's system calls are a system service's less the privileged, resource, mount, debugging, obsolete, keyring, memory-locking, user-changing, asynchronous-I/O, timer and CPU-emulation groups, and a call outside them fails with EPERM (D-8).
	if got := d["SystemCallFilter"]; len(got) != 2 || got[0] != "@system-service" ||
		got[1] != "~@privileged @resources @mount @debug @obsolete @keyring @memlock @setuid @aio @timer @cpu-emulation" {
		t.Errorf("SystemCallFilter=%q", got)
	}
	once(map[string]string{"SystemCallErrorNumber": "EPERM"})
	// Proves SPEC §9 ("Proposed for phase P"): /run is an empty, read-only directory of blue's own, so that no socket of the machine is reachable but in the directories a drop-in binds, and the D-Bus socket and the admin's directories are hidden by name (D-8, D-9).
	once(map[string]string{
		"TemporaryFileSystem": "/run:ro",
		"InaccessiblePaths":   "-/run/dbus -/var/lib/portalgun -/etc/portalgun",
	})
	// Proves SPEC §9 ("Proposed for phase P"): in stage (ii) the unit itself binds into /run the resolver's files alone, each optional, and no directory (D-9, D-10).
	for _, v := range d["BindReadOnlyPaths"] {
		for _, p := range strings.Fields(v) {
			if !strings.HasPrefix(p, "-/run/") || !strings.HasSuffix(p, "/resolv.conf") && !strings.HasSuffix(p, "/stub-resolv.conf") {
				t.Errorf("the unit binds %q: socket directories belong in sockets.conf, written by install-blue.sh --socket-dir", p)
			}
		}
	}
	// Proves SPEC §6 ("Proposed for phase P", S-3): other processes are hidden, and /proc/self/fd, through which alone blue connects to a socket, stays (D-8).
	once(map[string]string{"ProtectProc": "invisible", "ProcSubset": "pid"})
	// Proves SPEC §9 ("Proposed for phase P"): the unit has no PrivateUsers (other accounts' files would show as 65534 to the socket walk), no PrivateNetwork, no other writable or bound path, and, in stage (ii), no network filter (D-8).
	for _, k := range []string{"PrivateUsers", "PrivateNetwork", "ReadWritePaths", "BindPaths",
		"IPAddressDeny", "IPAddressAllow", "SocketBindDeny", "SocketBindAllow"} {
		if len(d[k]) != 0 {
			t.Errorf("%s is set", k)
		}
	}
	// Proves SPEC §6 ("Proposed for phase N", N-45): blue's unit no longer waits for a shared directory of sockets.
	for _, v := range append(d["After"], d["Wants"]...) {
		if strings.Contains(v, "sockets") {
			t.Errorf("the unit still names the mount of the shared directory of sockets: %q", v)
		}
	}
	// Proves SPEC §9 ("Proposed for phase P"): the drop-in for a machine set up with --allow-ports loosens nothing in stage (ii), where loopback is still reachable (D-7).
	if ports := unitSettings(t, "deploy", "portal-blue.service.d", "allow-ports.conf"); len(ports) != 0 {
		t.Errorf("allow-ports.conf sets %v; in stage (ii) it loosens nothing", ports)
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
