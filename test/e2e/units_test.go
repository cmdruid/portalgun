package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
	// Proves SPEC §15 ("Proposed for phase P"): the unit itself binds nothing into /run, not even the resolver's files, since run resolves no name; socket directories belong in sockets.conf (D-9, D-10).
	if v := d["BindReadOnlyPaths"]; len(v) != 0 {
		t.Errorf("the unit binds %q: socket directories belong in sockets.conf, written by install-blue.sh --socket-dir, and run reads no resolver's file", v)
	}
	// Proves SPEC §6 ("Proposed for phase P", S-3): other processes are hidden, and /proc/self/fd, through which alone blue connects to a socket, stays (D-8).
	once(map[string]string{"ProtectProc": "invisible", "ProcSubset": "pid"})
	// Proves SPEC §9 ("Proposed for phase P"): the unit has no PrivateUsers (other accounts' files would show as 65534 to the socket walk), no PrivateNetwork, no other writable or bound path, and allows no address of itself: IPAddressAllow= is the drop-ins' alone (D-7, D-8).
	for _, k := range []string{"PrivateUsers", "PrivateNetwork", "ReadWritePaths", "BindPaths",
		"IPAddressAllow", "SocketBindAllow", "IPIngressFilterPath", "IPEgressFilterPath"} {
		if len(d[k]) != 0 {
			t.Errorf("%s is set", k)
		}
	}
	// Proves SPEC §15 ("Proposed for phase P"): the unit denies every address, and carries SocketBindDeny=any without relying on it (D-8).
	once(map[string]string{"IPAddressDeny": "any", "SocketBindDeny": "any"})
	// Proves SPEC §15 ("Proposed for phase P"): the unit fails closed without the gateway's address: it does not start without gateway.conf, run is given --dial from that drop-in alone, and neither a usage error (no address, exit 2) nor the refusal of an unconfined host (exit 3, D-14) is restarted (D-11).
	once(map[string]string{
		"AssertPathExists":         "/etc/systemd/system/portal-blue.service.d/gateway.conf",
		"ExecStart":                "/usr/local/bin/portal-blue run --state /var/lib/portal-blue --dial ${PORTAL_BLUE_DIAL}",
		"RestartPreventExitStatus": "2 3",
	})
	if v := d["Environment"]; slices.ContainsFunc(v, func(e string) bool { return strings.HasPrefix(e, "PORTAL_BLUE_DIAL=") }) {
		t.Errorf("the unit sets the address it dials itself: %q", v)
	}
	// Proves SPEC §6 ("Proposed for phase N", N-45): blue's unit no longer waits for a shared directory of sockets.
	for _, v := range append(d["After"], d["Wants"]...) {
		if strings.Contains(v, "sockets") {
			t.Errorf("the unit still names the mount of the shared directory of sockets: %q", v)
		}
	}
	// Proves SPEC §15 ("Proposed for phase P"): the drop-in for a machine set up with --allow-ports allows 127.0.0.1, the one address blue dials a port on, and nothing else: not ::1 (D-7).
	ports := unitSettings(t, "deploy", "portal-blue.service.d", "allow-ports.conf")
	if len(ports) != 1 || len(ports["IPAddressAllow"]) != 1 || ports["IPAddressAllow"][0] != "127.0.0.1/32" {
		t.Errorf("allow-ports.conf sets %v; want IPAddressAllow=127.0.0.1/32 alone", ports)
	}
}

// Proves SPEC §15 ("Proposed for phase P"): blue's unit verifies with the drop-ins as shipped and the gateway.conf install-blue.sh writes for an IPv6 and an IPv4 address, the command line with its --dial word included (D-7, D-11).
func TestBlueUnitVerifiesWithGatewayConf(t *testing.T) {
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		t.Skip("systemd-analyze is not installed")
	}
	r := runInstallBlue(t, "--gateway-address", "2001:db8::10", "--gateway-address", "192.0.2.10")
	gw, ok := r.dropins["gateway.conf"]
	if !r.ok || !ok {
		t.Fatalf("no gateway.conf: %q", r.stderr)
	}
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	unit, err := os.ReadFile(filepath.Join(root, "deploy", "portal-blue.service"))
	if err != nil {
		t.Fatal(err)
	}
	ports, err := os.ReadFile(filepath.Join(root, "deploy", "portal-blue.service.d", "allow-ports.conf"))
	if err != nil {
		t.Fatal(err)
	}
	// The binary is not installed here: the command line keeps its words,
	// given to a program that is.
	dir := t.TempDir()
	drop := filepath.Join(dir, "portal-blue.service.d")
	if err := os.Mkdir(drop, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(dir, "portal-blue.service"): strings.Replace(string(unit), "ExecStart=/usr/local/bin/portal-blue ", "ExecStart=/bin/true ", 1),
		filepath.Join(drop, "gateway.conf"):       gw,
		filepath.Join(drop, "allow-ports.conf"):   string(ports),
	}
	for p, c := range files {
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("systemd-analyze", "verify", "./portal-blue.service")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	// Lines about other units of this host are not this unit's.
	var ours []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l != "" && !strings.HasPrefix(l, "/etc/") && !strings.HasPrefix(l, "/usr/") && !strings.HasPrefix(l, "/run/") {
			ours = append(ours, l)
		}
	}
	if err != nil || len(ours) != 0 {
		t.Fatalf("systemd-analyze verify: %v\n%s", err, out)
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
