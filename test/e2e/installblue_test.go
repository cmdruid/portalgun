package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// installBlue runs deploy/install-blue.sh, as root would but without root:
// id says 0, systemctl and systemd-analyze say nothing, and every command
// that would write outside the script's own temporary directory (install,
// useradd, cp) is recorded and does nothing. It returns the script's
// standard error, whether it succeeded, and the writes it tried.
func installBlue(t *testing.T, args ...string) (stderr string, ok bool, writes string) {
	t.Helper()
	r := runInstallBlue(t, args...)
	return r.stderr, r.ok, r.writes
}

// installRun is what one run of the installer did.
type installRun struct {
	stderr, stdout string
	ok             bool
	// writes are the commands that would have written, one a line.
	writes string
	// dropins are the drop-ins the installer would have installed, by file
	// name, with their contents.
	dropins map[string]string
}

// runInstallBlue is installBlue, with the drop-ins the script would have
// written: install records each, and copies the contents of a .conf file it
// is given into a directory of the test's own.
func runInstallBlue(t *testing.T, args ...string) installRun {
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
	realRm, err := exec.LookPath("rm")
	if err != nil {
		t.Skip("no rm")
	}
	shims, log, kept := t.TempDir(), filepath.Join(t.TempDir(), "writes"), t.TempDir()
	scripts := map[string]string{
		"id":        `if [ "${1:-}" = -u ]; then echo 0; else exec ` + realID + ` "$@"; fi`,
		"systemctl": `exit 0`,
		// A test sets ANALYZE_OUT to what the host's systemd-analyze would say.
		"systemd-analyze": `[ -z "${ANALYZE_OUT:-}" ] || printf '%s\n' "$ANALYZE_OUT"; exit 0`,
		// The last two words are the source and the destination.
		"install": `echo "install $*" >>` + log + `
src= dst=
for a; do src=$dst; dst=$a; done
case $dst in *.conf) exec cat -- "$src" >"` + kept + `/${dst##*/}" ;; esac
exit 0`,
		"useradd": `echo "useradd $*" >>` + log + `; exit 0`,
		"cp":      `echo "cp $*" >>` + log + `; exit 1`,
		// The script's own temporary directory is removed; the system's
		// files are not.
		"rm": `case " $* " in *" /etc/"* | *" /usr/"* | *" /var/"*) echo "rm $*" >>` + log + `; exit 0 ;; esac
exec ` + realRm + ` "$@"`,
		"rmdir":   `echo "rmdir $*" >>` + log + `; exit 0`,
		"userdel": `echo "userdel $*" >>` + log + `; exit 0`,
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
	// The binary comes first, but for --remove, which takes none.
	words := []string{filepath.Join(root, "deploy", "install-blue.sh"), bin}
	if len(args) > 0 && args[0] == "--remove" {
		words = words[:1]
	}
	cmd := exec.Command("sh", append(words, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+shims+string(os.PathListSeparator)+os.Getenv("PATH"))
	var errb, outb strings.Builder
	cmd.Stderr, cmd.Stdout = &errb, &outb
	runErr := cmd.Run()
	b, _ := os.ReadFile(log)
	r := installRun{stderr: errb.String(), stdout: outb.String(), ok: runErr == nil, writes: string(b), dropins: map[string]string{}}
	files, err := os.ReadDir(kept)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		c, err := os.ReadFile(filepath.Join(kept, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		r.dropins[f.Name()] = string(c)
	}
	return r
}

// gatewayInstalled skips a test that needs the installer to find no
// gateway.conf, on a host where blue is installed.
func gatewayInstalled(t *testing.T) {
	t.Helper()
	if _, err := os.Lstat("/etc/systemd/system/portal-blue.service.d/gateway.conf"); err == nil {
		t.Skip("portal-blue is installed on this host: the installer would keep its gateway.conf")
	}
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
	stderr, ok, writes := installBlue(t, "--gateway-address", "192.0.2.10", "--socket-dir", dir)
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
	stderr, _, writes := installBlue(t, "--gateway-address", "192.0.2.10", "--socket-dir", "/usr/share", "--socket-dir", "/usr/lib")
	if writes == "" || strings.Contains(stderr, "refused") {
		t.Fatalf("stopped before installing: %q", stderr)
	}
}

// Proves SPEC §15 ("Proposed for phase P"): install-blue.sh takes a --gateway-address that is one IP address in its plain form and nothing else, refusing a name, a prefix length, a zone, a port, brackets, an IPv4 address inside an IPv6 one, the unspecified and the IPv4-mapped address, before it writes anything, and never repeats the text (D-11).
func TestInstallBlueRefusesGatewayAddresses(t *testing.T) {
	const want = "install-blue: refused: a gateway address is one IP address in its plain form: no name, no prefix length, no zone, no port, not the unspecified or an IPv4-mapped address\n"
	for _, a := range []string{
		"", "edge.example.test", "localhost", "192.0.2.10/32", "2001:db8::/64", "fe80::1%eth0",
		"192.0.2.10:443", "[2001:db8::10]", "[2001:db8::10]:443", "192.0.2.010", "192.0.2.256",
		"192.0.2", "192.0.2.10.1", ".192.0.2.10", "192.0.2.10.", "192..2.10", "0.0.0.0", "-192.0.2.10",
		"::", "0:0:0:0:0:0:0:0", "::ffff:192.0.2.10", "::ffff:c000:20a", "0:0:0:0:0:ffff:c000:20a",
		"2001:db8::1::2", "2001:db8:::1", ":2001:db8::1", "2001:db8::1:", "1:2:3:4:5:6:7:8:9",
		"1:2:3:4:5:6:7", "1:2:3:4:5:6:7::8", "2001:db8::12345", "2001:db8::g", "2001:db8::1\n192.0.2.10",
		"192.0.2.10 192.0.2.11", "192.0.2.*",
	} {
		t.Run(a, func(t *testing.T) {
			stderr, ok, writes := installBlue(t, "--gateway-address", a)
			if ok || writes != "" {
				t.Fatalf("not refused, or wrote: %v %q\n%s", ok, writes, stderr)
			}
			if stderr != want {
				t.Fatalf("%q, want %q", stderr, want)
			}
		})
	}
}

// Proves SPEC §15 ("Proposed for phase P"): install-blue.sh takes at most one gateway address of each family (D-11).
func TestInstallBlueOneAddressOfEachFamily(t *testing.T) {
	for _, pair := range [][2]string{{"192.0.2.10", "192.0.2.11"}, {"2001:db8::10", "2001:db8::11"}} {
		stderr, ok, writes := installBlue(t, "--gateway-address", pair[0], "--gateway-address", pair[1])
		if ok || writes != "" {
			t.Fatalf("not refused, or wrote: %v %q\n%s", ok, writes, stderr)
		}
		if want := "install-blue: refused: at most one gateway address of each family\n"; stderr != want {
			t.Fatalf("%q, want %q", stderr, want)
		}
	}
}

// Proves SPEC §15 ("Proposed for phase P"): a first install without --gateway-address is refused before anything is written, since the unit does not start without the gateway's address (D-11).
func TestInstallBlueNeedsTheGatewayAddress(t *testing.T) {
	gatewayInstalled(t)
	stderr, ok, writes := installBlue(t, "--allow-ports")
	if ok || writes != "" {
		t.Fatalf("not refused, or wrote: %v %q\n%s", ok, writes, stderr)
	}
	want := "install-blue: refused: the gateway's address is needed: give --gateway-address <address> (deploy/README.md, \"Order\"); nothing was installed\n"
	if stderr != want {
		t.Fatalf("%q, want %q", stderr, want)
	}
}

// Proves SPEC §15 ("Proposed for phase P"): install-blue.sh --gateway-address writes gateway.conf, allowing each address given (on every port) and setting the address blue dials, the first given, on port 443, in brackets for IPv6; allow-ports.conf is installed as shipped, and only with --allow-ports (D-7, D-11).
func TestInstallBlueWritesGatewayConf(t *testing.T) {
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	ports, err := os.ReadFile(filepath.Join(root, "deploy", "portal-blue.service.d", "allow-ports.conf"))
	if err != nil {
		t.Fatal(err)
	}
	head := "# Written by install-blue.sh --gateway-address: the gateway's address,\n" +
		"# the only one blue reaches (deploy/README.md, \"What blue can reach\").\n" +
		"# Blue dials the first: the tunnel on port 443, the relay to the\n" +
		"# certificate authority on port 80. To move to a new address, run\n" +
		"# install-blue.sh again with --gateway-address, then restart portal-blue.\n" +
		"[Service]\n"
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--gateway-address", "192.0.2.10"},
			"IPAddressAllow=192.0.2.10\nEnvironment=PORTAL_BLUE_DIAL=192.0.2.10:443\n"},
		{[]string{"--gateway-address", "192.0.2.10", "--gateway-address", "2001:DB8::10"},
			"IPAddressAllow=192.0.2.10\nIPAddressAllow=2001:db8::10\nEnvironment=PORTAL_BLUE_DIAL=192.0.2.10:443\n"},
		{[]string{"--gateway-address", "2001:db8:0:0:1:2:3:4", "--gateway-address", "192.0.2.10", "--allow-ports"},
			"IPAddressAllow=2001:db8:0:0:1:2:3:4\nIPAddressAllow=192.0.2.10\nEnvironment=PORTAL_BLUE_DIAL=[2001:db8:0:0:1:2:3:4]:443\n"},
	} {
		r := runInstallBlue(t, c.args...)
		if !r.ok {
			t.Fatalf("%v: refused: %q", c.args, r.stderr)
		}
		if got := r.dropins["gateway.conf"]; got != head+c.want {
			t.Errorf("%v: gateway.conf is\n%s\nwant\n%s", c.args, got, head+c.want)
		}
		if !strings.Contains(r.writes, " /etc/systemd/system/portal-blue.service.d/gateway.conf\n") ||
			!strings.Contains(r.stdout, "installed /etc/systemd/system/portal-blue.service.d/gateway.conf\n") {
			t.Errorf("%v: gateway.conf not installed in the drop-in directory:\n%s%s", c.args, r.writes, r.stdout)
		}
		got, withPorts := r.dropins["allow-ports.conf"]
		if withPorts != slices.Contains(c.args, "--allow-ports") || withPorts && got != string(ports) {
			t.Errorf("%v: allow-ports.conf installed %v, or not as shipped", c.args, withPorts)
		}
		// The closing text gives the commands that check the confinement.
		for _, line := range []string{
			"  systemctl show -p IPAddressDeny -p IPAddressAllow portal-blue\n",
			"  journalctl -u portal-blue -b --no-pager | grep -F 'network confinement: confined (start-up test)'\n",
			"  ss -ltnup | grep -F portal-blue\n",
		} {
			if !strings.Contains(r.stdout, line) {
				t.Errorf("the closing text does not say %q", line)
			}
		}
	}
}

// Proves SPEC §15 ("Proposed for phase P"): install-blue.sh --remove removes gateway.conf with the unit's other drop-ins (D-11).
func TestInstallBlueRemovesGatewayConf(t *testing.T) {
	r := runInstallBlue(t, "--remove")
	if !r.ok {
		t.Fatalf("refused: %q", r.stderr)
	}
	for _, f := range []string{"gateway.conf", "sockets.conf", "allow-ports.conf"} {
		if !strings.Contains(r.writes, " /etc/systemd/system/portal-blue.service.d/"+f) {
			t.Errorf("%s is not removed:\n%s", f, r.writes)
		}
	}
}

// Proves SPEC §15 ("Proposed for phase P"): install-blue.sh judges the output of systemd-analyze verify by the messages that name portal-blue.service or its drop-ins alone: another unit's warning is noted and ignored, the unit's own stops the install.
func TestInstallBlueJudgesOnlyItsOwnUnit(t *testing.T) {
	gatewayArgs := []string{"--gateway-address", "192.0.2.10"}
	t.Setenv("ANALYZE_OUT", "/etc/systemd/system/other.service:7: Unknown key name 'Foo' in section 'Service', ignoring.")
	r := runInstallBlue(t, gatewayArgs...)
	if !r.ok || !strings.Contains(r.stderr, "warnings were ignored") || strings.Contains(r.stderr, "other.service") {
		t.Errorf("another unit's warning: ok %v, stderr %q", r.ok, r.stderr)
	}
	for _, line := range []string{
		"/etc/systemd/system/portal-blue.service:7: Unknown key name 'Foo' in section 'Service', ignoring.",
		"/etc/systemd/system/portal-blue.service.d/gateway.conf:2: Unknown key name 'Foo' in section 'Service', ignoring.",
	} {
		t.Setenv("ANALYZE_OUT", "/etc/systemd/system/other.service:7: Warning.\n"+line)
		r := runInstallBlue(t, gatewayArgs...)
		if r.ok || !strings.Contains(r.stderr, line) || strings.Contains(r.stderr, "other.service") {
			t.Errorf("a warning on %q: ok %v, stderr %q", line, r.ok, r.stderr)
		}
	}
}
