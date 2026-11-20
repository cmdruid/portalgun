package admin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/cmdruid/portalgun/internal/signed"
)

// fakeUpgradeSSH plays a public host that gateway add prepared, for the
// operator's two sessions of `gateway upgrade`. Unlike fakeSSHBody it runs the
// real script it is given: the text is the one portalgun sent, with the
// host's places moved under the directory's root/, and the programs that
// need root or systemd (install and chown with an owner, runuser, systemctl,
// getent, systemd-analyze, nft) are stand-ins in stubs/. As ssh does, it
// refuses a host whose key is not the one in the known hosts file it is told
// to use, under the name it is told; its own key is the line in hostline.
//
// Files the test may leave in the directory: corrupt (the copy arrives with
// a byte more), sudo-fails (sudo would ask for a password), down (no restart
// of the service works), verify-fails (systemd-analyze verify finds a fault),
// nft-fails (nft -c finds one), hangup (the root session's standard error
// is a pipe nobody reads, as when the session dropped; the exit status
// still reaches portalgun). Each session is listed in sessions, its
// arguments kept in <kind>.args, the root script as run in root.sh, the path
// the copy made in temp, and each file verified, as it was then, in verified.
const fakeUpgradeSSH = `#!/bin/sh
W=%DIR%
ROOT=$W/root
export W ROOT
last= kh= alias= strict= prev=
for a in "$@"; do
	if [ "$prev" = -o ]; then
		case $a in
		UserKnownHostsFile=*) kh=${a#UserKnownHostsFile=} ;;
		HostKeyAlias=*) alias=${a#HostKeyAlias=} ;;
		StrictHostKeyChecking=yes) strict=yes ;;
		esac
	fi
	prev=$a
	last=$a
done
if [ "$strict" != yes ] || [ -z "$kh" ] || [ -z "$alias" ] || ! grep -qxF "$alias $(cat "$W/hostline")" "$kh"; then
	echo "Host key verification failed." >&2
	exit 255
fi
case $last in
"sh -c "*) kind=copy ;;
"sudo -n sh -s -- "*) kind=root ;;
*) kind=other ;;
esac
echo "$kind" >>"$W/sessions"
printf '%s\0' "$@" >"$W/$kind.args"
case $kind in
copy)
	if [ -f "$W/corrupt" ]; then
		out=$( (cat; printf x) | sh -c "$last")
	else
		out=$(sh -c "$last")
	fi
	printf '%s\n' "$out" >"$W/temp"
	printf '%s\n' "$out"
	exit 0
	;;
root)
	[ -f "$W/sudo-fails" ] && { echo "sudo: a password is required" >&2; exit 1; }
	sed -e "s#/usr/local/bin/#$ROOT/usr/local/bin/#g" \
		-e "s#/etc/systemd/system/#$ROOT/etc/systemd/system/#g" \
		-e "s#/etc/portal-red/#$ROOT/etc/portal-red/#g" \
		-e "s#/var/lib/portal-red#$ROOT/var/lib/portal-red#g" \
		-e "s#/var/spool/portal-red#$ROOT/var/spool/portal-red#g" \
		-e "s#/usr/sbin/nft#$W/stubs/nft#g" >"$W/root.sh"
	PATH=$W/stubs:$PATH
	export PATH
	set -f
	set -- ${last#sudo -n }
	if [ -f "$W/hangup" ]; then
		# The session dropped: the script's standard error is a pipe
		# nobody reads any more.
		exec 4>&1
		{ "$@" <"$W/root.sh" 2>&1 1>&4 4>&-; echo $? >"$W/status"; } | :
		exit "$(cat "$W/status")"
	fi
	exec "$@" <"$W/root.sh"
	;;
esac
exit 99
`

// upgradeStubs is the stand-ins for the programs that need root, and
// portal-red's own commands. A portal-red stand-in sources redstub; a
// marker in its text changes what it does: WONTSTART (the service does not
// start), SILENT (it starts but never answers), NOSTATE (it cannot read
// red's state).
func upgradeStubs() map[string]string {
	return map[string]string{
		"install": `#!/bin/sh
[ "$1 $2 $3 $4" = "-o root -g root" ] && shift 4
exec %INSTALL% "$@"
`,
		"runuser": `#!/bin/sh
echo "$2" >>"$W/runuser.log"
while [ "$1" != -- ]; do shift; done
shift
exec "$@"
`,
		"systemctl": `#!/bin/sh
echo "$*" >>"$W/systemctl.log"
case "$*" in
"restart portal-red.service")
	[ -f "$W/down" ] && exit 1
	grep -q WONTSTART "$ROOT/usr/local/bin/portal-red" && exit 1
	cp "$ROOT/usr/local/bin/portal-red" "$W/running"
	;;
esac
exit 0
`,
		"chown": `#!/bin/sh
[ "$1" = root:root ] && [ $# -eq 2 ] && [ -f "$2" ] || exit 2
`,
		"systemd-analyze": `#!/bin/sh
[ "$1 $2" = "verify --recursive-errors=no" ] && [ $# -eq 4 ] || exit 2
[ "${3##*/} ${4##*/}" = "portal-red.service portal-red-firewall.service" ] || exit 2
cat "$3" "$4" >>"$W/verified"
[ -f "$W/verify-fails" ] && { echo "portal-red.service: a fault"; exit 1; }
exit 0
`,
		"nft": `#!/bin/sh
[ "$1 $2" = "-c -f" ] && [ $# -eq 3 ] || exit 2
cat "$3" >>"$W/verified"
[ -f "$W/nft-fails" ] && { echo "firewall.nft: a fault" >&2; exit 1; }
exit 0
`,
		"getent": `#!/bin/sh
case "$1 $2" in
"passwd portal-red" | "passwd portal-push") echo "$2:x:999:999::/nonexistent:/bin/sh" ;;
*) exit 2 ;;
esac
`,
		"redstub": `# sourced by a portal-red stand-in; $0 is the stand-in
case $1 in
init)
	[ "$2 $4 $6 $7" = "--zone --admin-key --state $ROOT/var/lib/portal-red" ] && [ $# -eq 7 ] || exit 2
	if grep -q CONFLICT "$ROOT/var/lib/portal-red/config"; then
		echo "portal-red: the state directory was initialised with another zone or admin key" >&2
		exit 1
	fi
	grep -q NOSTATE "$0" && { echo "portal-red: init failed" >&2; exit 1; }
	cat "$ROOT/var/lib/portal-red/tunnel-key"
	;;
receive)
	[ "$SSH_ORIGINAL_COMMAND" = status ] && [ "$2 $3" = "--spool $ROOT/var/spool/portal-red" ] || exit 2
	cmp -s "$0" "$W/running" || exit 1
	grep -q SILENT "$0" && exit 1
	echo '{"format":1}'
	;;
*) exit 2 ;;
esac
`,
	}
}

// upgradeHost is the stand-in host: the fake ssh program and the directory
// it plays from.
type upgradeHost struct {
	t    *testing.T
	dir  string
	prog string
}

// newUpgradeHost makes a host as gateway add leaves it, running oldBinary,
// whose SSH key is hostLine and whose red holds tunnelKey.
func newUpgradeHost(t *testing.T, hostLine string, oldBinary []byte, tunnelKey string) *upgradeHost {
	t.Helper()
	dir := t.TempDir()
	h := &upgradeHost{t: t, dir: dir, prog: filepath.Join(dir, "fakessh")}
	inst, err := exec.LookPath("install")
	if err != nil {
		t.Fatal(err)
	}
	h.write(h.prog, strings.ReplaceAll(fakeUpgradeSSH, "%DIR%", dir), 0o755)
	for name, body := range upgradeStubs() {
		body = strings.ReplaceAll(body, "%INSTALL%", inst)
		h.write(filepath.Join(dir, "stubs", name), body, 0o755)
	}
	h.write(filepath.Join(dir, "hostline"), hostLine, 0o644)
	h.write(h.path("usr/local/bin/portal-red"), string(oldBinary), 0o755)
	h.write(filepath.Join(dir, "running"), string(oldBinary), 0o755)
	h.write(h.path(hostUnitPath), redUnit, 0o644)
	h.write(h.path(hostFirewallUnitPath), firewallUnit, 0o644)
	h.write(h.path(hostFirewallPath), firewallRules, 0o644)
	h.write(h.path("var/lib/portal-red/config"), "zone and admin key\n", 0o600)
	h.write(h.path("var/lib/portal-red/tunnel-key"), tunnelKey+"\n", 0o600)
	h.write(h.path(hostAuthorizedKeys), hostForcedCommand+" ssh-ed25519 AAAA\n", 0o644)
	for _, d := range []string{"var/spool/portal-red/in", "var/spool/portal-red/out"} {
		if err := os.MkdirAll(h.path(d), 0o770); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if p := strings.TrimSpace(h.get("temp")); strings.HasPrefix(p, tempPrefix) {
			_ = os.Remove(p)
		}
	})
	return h
}

// path is a place on the host, under the stand-in's root.
func (h *upgradeHost) path(p string) string { return filepath.Join(h.dir, "root", p) }

func (h *upgradeHost) write(p, content string, mode os.FileMode) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		h.t.Fatal(err)
	}
}

func (h *upgradeHost) set(name, content string) { h.write(filepath.Join(h.dir, name), content, 0o644) }

func (h *upgradeHost) get(name string) string {
	b, err := os.ReadFile(filepath.Join(h.dir, name))
	if err != nil {
		return ""
	}
	return string(b)
}

func (h *upgradeHost) args(kind string) []string {
	s := strings.TrimSuffix(h.get(kind+".args"), "\x00")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\x00")
}

// files is every file and directory the host holds, with its mode and
// contents.
func (h *upgradeHost) files() map[string]string {
	h.t.Helper()
	out := map[string]string{}
	root := filepath.Join(h.dir, "root")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		v := st.Mode().String()
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			v += " " + string(b)
		}
		rel, _ := filepath.Rel(root, p)
		out[rel] = v
		return nil
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

// sameFiles fails unless the host holds what it held, but for the files
// named in changed, which must differ.
func sameFiles(t *testing.T, before, after map[string]string, changed ...string) {
	t.Helper()
	for p, v := range before {
		w, ok := after[p]
		switch {
		case !ok:
			t.Errorf("%s was removed", p)
		case slices.Contains(changed, p) && w == v:
			t.Errorf("%s did not change", p)
		case !slices.Contains(changed, p) && w != v:
			t.Errorf("%s changed", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s was added", p)
		}
	}
}

// redBinary is a portal-red stand-in for the host: version names it, and
// markers change what it does (see upgradeStubs).
func (h *upgradeHost) redBinary(version string, markers ...string) []byte {
	return []byte("#!/bin/sh\n# portal-red stand-in " + version + " " + strings.Join(markers, " ") + "\n. " +
		filepath.Join(h.dir, "stubs", "redstub") + "\n")
}

// upgradeFixture is a red recorded by gateway add over the fake of
// hostinit_test.go, and then the stand-in host above in its place, with the
// same SSH key and the same tunnel key.
type upgradeFixture struct {
	*hostFixture
	up      *upgradeHost
	old     []byte
	newPath string
	newSum  string
}

func newUpgradeFixture(t *testing.T, markers ...string) *upgradeFixture {
	t.Helper()
	f := newHostFixture(t)
	if r := f.init(); r.code != 0 {
		t.Fatalf("gateway add: exit %d\n%s%s", r.code, r.out, r.err)
	}
	u := &upgradeFixture{hostFixture: f}
	u.up = newUpgradeHost(t, f.host.hostLine, nil, f.red.pub.String())
	u.old = u.up.redBinary("1")
	u.up.write(u.up.path("usr/local/bin/portal-red"), string(u.old), 0o755)
	u.up.write(filepath.Join(u.up.dir, "running"), string(u.old), 0o755)
	u.setNew(u.up.redBinary("2", markers...))
	f.ssh = u.up.prog
	return u
}

// setNew makes b the binary the operator upgrades to.
func (u *upgradeFixture) setNew(b []byte) {
	u.t.Helper()
	u.newPath = filepath.Join(u.t.TempDir(), "portal-red")
	if err := os.WriteFile(u.newPath, b, 0o755); err != nil {
		u.t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	u.newSum = hex.EncodeToString(sum[:])
}

func (u *upgradeFixture) upgrade(extra ...string) result {
	u.t.Helper()
	return u.run(append([]string{"gateway", "upgrade", "r1", testLogin, "--binary", u.newPath}, extra...)...)
}

// adminFiles is what gateway upgrade must not change in the admin directory:
// the SSH key, the known hosts file and the registry's view of the red.
func (u *upgradeFixture) adminFiles() string {
	u.t.Helper()
	priv, _ := u.keyFile(sshKeyFile)
	kh, err := os.ReadFile(filepath.Join(u.dir, knownHostsFile))
	if err != nil {
		u.t.Fatal(err)
	}
	return string(priv) + "\n" + string(kh) + "\n" + u.must(0, "gateway", "list").out
}

func sum256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Proves SPEC §9: gateway upgrade puts the new portal-red in place of the old one, checks it by its SHA-256, restarts the service and waits for its answer, prints the two hashes, the time to the answer and that red holds the recorded tunnel key, and changes no other file on the host or in the admin directory.
func TestRedUpgradeReplacesOnlyTheBinary(t *testing.T) {
	u := newUpgradeFixture(t)
	before, admin := u.up.files(), u.adminFiles()
	pushes := len(u.rec.dests)
	r := u.upgrade()
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	sameFiles(t, before, u.up.files(), "usr/local/bin/portal-red")
	newBin, err := os.ReadFile(u.newPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(u.up.path("usr/local/bin/portal-red")); !bytes.Equal(got, newBin) {
		t.Fatal("the host does not hold the new binary")
	}
	if got := u.up.get("running"); got != string(newBin) {
		t.Fatal("the service does not run the new binary")
	}
	if got := u.up.get("systemctl.log"); got != "restart portal-red.service\n" {
		t.Fatalf("systemctl: %q", got)
	}
	// Proves SPEC §9: units and firewall rules the same as this version's are neither verified nor replaced, and nothing is said of them.
	if u.up.get("verified") != "" || strings.Contains(r.out, "replaced") {
		t.Fatalf("files the same as this version's were verified or replaced:\n%s", r.out)
	}
	if got := u.up.get("sessions"); got != "copy\nroot\n" {
		t.Fatalf("sessions %q", got)
	}
	if _, err := os.Stat(strings.TrimSpace(u.up.get("temp"))); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the temporary file is left on the host")
	}
	if u.adminFiles() != admin {
		t.Fatal("the admin directory's SSH key, known hosts or red changed")
	}
	if len(u.rec.dests) != pushes {
		t.Fatal("gateway upgrade pushed")
	}
	for _, want := range []string{
		"the old portal-red's SHA-256 was " + sum256(u.old) + "\n",
		"the new portal-red's SHA-256 is " + u.newSum + "\n",
		" ms after the restart was asked for; it was down for at most that long\n",
		"the gateway's state holds the tunnel key the registry records; the machines reconnect by themselves\n",
		ssh.FingerprintSHA256(u.host.hostKey),
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
	// Both sessions are held to the recorded host key, over the login given.
	pin := pinOptions(filepath.Join(u.dir, knownHostsFile), testPushHost)
	for _, kind := range []string{"copy", "root"} {
		args := strings.Join(u.up.args(kind), "\x00")
		if !strings.Contains(args, strings.Join(pin, "\x00")+"\x00--\x00"+testLogin+"\x00") {
			t.Errorf("the %s session is not held to the recorded key: %q", kind, u.up.args(kind))
		}
	}
	root := u.up.args("root")
	wantRoot := rootCommand + " " + testZone + " " + u.adminKey.String() + " " + strings.TrimSpace(u.up.get("temp")) + " " + u.newSum
	if !strings.HasPrefix(root[len(root)-1], wantRoot+" ") {
		t.Fatalf("root command %q", root[len(root)-1])
	}
	if !strings.Contains(u.up.get("root.sh"), "portalgun gateway upgrade") || !strings.Contains(u.up.get("root.sh"), "take_binary()") {
		t.Fatal("the root session was not given the shared functions and the upgrade script")
	}
}

// Proves SPEC §4: gateway upgrade refuses a host whose SSH key is not the one gateway add recorded, before anything is copied or run there.
func TestRedUpgradeRefusesAnotherHostKey(t *testing.T) {
	u := newUpgradeFixture(t)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	u.up.set("hostline", strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n"))
	before := u.up.files()
	r := u.upgrade()
	if r.code != 1 || !strings.Contains(r.err, "or the host's SSH key is not the one recorded; nothing was changed") ||
		!strings.Contains(r.err, "reported [Host key verification failed.]") {
		t.Fatalf("exit %d: %q", r.code, r.err)
	}
	if u.up.get("sessions") != "" || u.up.get("systemctl.log") != "" {
		t.Fatal("a session ran on a host with another key")
	}
	sameFiles(t, before, u.up.files())
}

// Proves SPEC §9: a binary that does not arrive whole is refused by its SHA-256 on the host, and nothing is installed or restarted.
func TestRedUpgradeHashMismatch(t *testing.T) {
	u := newUpgradeFixture(t)
	u.up.set("corrupt", "")
	before := u.up.files()
	r := u.upgrade()
	if r.code != 1 || !strings.Contains(r.err, "its SHA-256 differs; nothing was changed") {
		t.Fatalf("exit %d: %q", r.code, r.err)
	}
	sameFiles(t, before, u.up.files())
	if u.up.get("systemctl.log") != "" {
		t.Fatal("the service was restarted")
	}
}

// Proves SPEC §9: a new portal-red that does not come back after the restart is replaced by the old one, which is restarted; the command fails and says so, and the host holds what it held, the old units and firewall rules too.
func TestRedUpgradeRestartFails(t *testing.T) {
	const onlyRed = "restart portal-red.service\n"
	const withFiles = "daemon-reload\nrestart portal-red-firewall.service\nrestart portal-red.service\n"
	rows := []struct {
		name    string
		markers []string
		down    bool
		edit    bool
		want    string
		log     string
	}{
		// Proves SPEC §9: a new portal-red whose service does not start is replaced by the old one, which answers.
		{"does not start", []string{"WONTSTART"}, false, false, "the old one is back in its place, with the units and firewall rules it ran with, and answers; the upgrade failed", onlyRed},
		// Proves SPEC §9: a new portal-red that starts but never answers is replaced by the old one, which answers.
		{"never answers", []string{"SILENT"}, false, false, "the old one is back in its place, with the units and firewall rules it ran with, and answers; the upgrade failed", onlyRed},
		// Proves SPEC §9: when the old portal-red, put back, does not answer either, the command says the gateway is down.
		{"neither starts", nil, true, false, "did not answer either: the gateway is down", onlyRed},
		// Proves SPEC §9: when the new portal-red does not start with this version's units and rules, the old units and rules are put back with the old binary, systemd reloads them, and the firewall and the old one are restarted.
		{"does not start, files replaced", []string{"WONTSTART"}, false, true, "the old one is back in its place, with the units and firewall rules it ran with, and answers; the upgrade failed", withFiles},
		// Proves SPEC §9: when neither starts, the old units and rules are put back all the same, and the command says the gateway is down.
		{"neither starts, files replaced", nil, true, true, "did not answer either: the gateway is down", withFiles},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			u := newUpgradeFixture(t, row.markers...)
			if row.down {
				u.up.set("down", "")
			}
			if row.edit {
				u.up.write(u.up.path(hostUnitPath), "# an older version\n", 0o644)
				u.up.write(u.up.path(hostFirewallPath), "# an older version\n", 0o644)
			}
			before := u.up.files()
			r := u.upgrade()
			if r.code != 1 || !strings.Contains(r.err, row.want) {
				t.Fatalf("exit %d: %q", r.code, r.err)
			}
			sameFiles(t, before, u.up.files())
			if got := u.up.get("systemctl.log"); got != row.log+row.log {
				t.Fatalf("systemctl: %q", got)
			}
			if !row.down && u.up.get("running") != string(u.old) {
				t.Fatal("the service does not run the old binary")
			}
			if strings.Contains(r.out, "the new portal-red's SHA-256 is") || strings.Contains(r.out, "replaced") {
				t.Fatal("a failed upgrade reported the new binary or files as in place")
			}
		})
	}
}

// Proves SPEC §9: a session that drops while the new portal-red is tried does not stop the upgrade script before it puts the old one back: with its standard error a pipe nobody reads, the old portal-red and the old units are put back all the same, restarted, and answer.
func TestRedUpgradeSurvivesDroppedSession(t *testing.T) {
	u := newUpgradeFixture(t, "SILENT")
	u.up.write(u.up.path(hostUnitPath), "# an older version\n", 0o644)
	u.up.set("hangup", "")
	before := u.up.files()
	r := u.upgrade()
	if r.code != 1 || !strings.Contains(r.err, "the old one is back in its place, with the units and firewall rules it ran with, and answers") {
		t.Fatalf("exit %d: %q", r.code, r.err)
	}
	sameFiles(t, before, u.up.files())
	if u.up.get("running") != string(u.old) {
		t.Fatal("the service does not run the old binary")
	}
	if got := u.up.get("status"); got != "18\n" {
		t.Fatalf("the script's status %q, want 18", got)
	}
}

// Proves SPEC §9: the upgrade script ignores SIGPIPE and SIGHUP, so that a dropped session cannot end it between putting the new files in place and putting the old ones back.
func TestUpgradeScriptIgnoresHangup(t *testing.T) {
	if !strings.Contains(upgradeScript, "\ntrap '' PIPE HUP\n") {
		t.Fatal("the upgrade script does not ignore SIGPIPE and SIGHUP")
	}
}

// Proves SPEC §9: when the host's units or firewall rules are not the ones this version installs, gateway upgrade verifies this version's, installs each that differs with the new binary, reloads systemd, restarts the firewall when its unit or rules changed, and names each it replaced, in order; the others are left alone.
func TestRedUpgradeInstallsFilesThatDiffer(t *testing.T) {
	rows := []struct {
		name  string
		edit  []string
		names []string
		log   string
	}{
		// Proves SPEC §9: firewall rules that differ are replaced, and the firewall restarted.
		{"rules", []string{hostFirewallPath}, []string{hostFirewallPath},
			"daemon-reload\nrestart portal-red-firewall.service\nrestart portal-red.service\n"},
		// Proves SPEC §9: a service unit that differs is replaced, and the firewall is not restarted.
		{"unit", []string{hostUnitPath}, []string{hostUnitPath},
			"daemon-reload\nrestart portal-red.service\n"},
		// Proves SPEC §9: all three differing are all replaced and named, in order.
		{"all", []string{hostFirewallPath, hostUnitPath, hostFirewallUnitPath}, []string{hostUnitPath, hostFirewallUnitPath, hostFirewallPath},
			"daemon-reload\nrestart portal-red-firewall.service\nrestart portal-red.service\n"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			u := newUpgradeFixture(t)
			for _, p := range row.edit {
				u.up.write(u.up.path(p), "# an older version\n", 0o644)
			}
			before := u.up.files()
			r := u.upgrade()
			if r.code != 0 {
				t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
			}
			var want strings.Builder
			for _, n := range row.names {
				want.WriteString("replaced with this version's: " + n + "\n")
			}
			want.WriteString("the old portal-red's SHA-256 was ")
			if !strings.Contains(r.out, want.String()) {
				t.Fatalf("output:\n%s", r.out)
			}
			sameFiles(t, before, u.up.files(), append([]string{"usr/local/bin/portal-red"}, relPaths(row.edit)...)...)
			for p, content := range map[string]string{hostUnitPath: redUnit, hostFirewallUnitPath: firewallUnit, hostFirewallPath: firewallRules} {
				if got, _ := os.ReadFile(u.up.path(p)); string(got) != content {
					t.Errorf("%s is not this version's", p)
				}
			}
			if got := u.up.get("systemctl.log"); got != row.log {
				t.Fatalf("systemctl: %q", got)
			}
			if got := u.up.get("verified"); got != redUnit+firewallUnit+firewallRules {
				t.Fatalf("verified %q", got)
			}
		})
	}
}

// relPaths is the host's absolute paths ps as sameFiles names them.
func relPaths(ps []string) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = strings.TrimPrefix(p, "/")
	}
	return out
}

// Proves SPEC §9: when this version's units or firewall rules do not pass the host's verification, gateway upgrade changes nothing, leaves no new file behind, restarts nothing, and says so in a fixed line.
func TestRedUpgradeVerificationFails(t *testing.T) {
	for _, marker := range []string{
		// Proves SPEC §9: units that systemd-analyze verify faults change nothing.
		"verify-fails",
		// Proves SPEC §9: rules that nft -c faults change nothing.
		"nft-fails",
	} {
		t.Run(marker, func(t *testing.T) {
			u := newUpgradeFixture(t)
			u.up.write(u.up.path(hostUnitPath), "# an older version\n", 0o644)
			u.up.write(u.up.path(hostFirewallPath), "# an older version\n", 0o644)
			u.up.set(marker, "")
			before := u.up.files()
			r := u.upgrade()
			if r.code != 1 || !strings.Contains(r.err, "this version's units or firewall rules did not pass the host's own verification") ||
				!strings.Contains(r.err, "nothing was changed") {
				t.Fatalf("exit %d: %q", r.code, r.err)
			}
			sameFiles(t, before, u.up.files())
			if u.up.get("systemctl.log") != "" {
				t.Fatal("a service was restarted")
			}
			if strings.Contains(r.out, "replaced") {
				t.Fatalf("output:\n%s", r.out)
			}
			if _, err := os.Stat(strings.TrimSpace(u.up.get("temp"))); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("the temporary file is left on the host")
			}
		})
	}
}

// Proves SPEC §9: a host prepared by the version before the DNS responder, whose unit gives red no DNS address and whose firewall leaves port 53 alone, is brought to this version by gateway upgrade, which replaces the unit and the rules and names them.
func TestRedUpgradeReplacesHostBeforeDNS(t *testing.T) {
	u := newUpgradeFixture(t)
	for p, file := range map[string]string{
		hostUnitPath:         "portal-red.service",
		hostFirewallUnitPath: "portal-red-firewall.service",
		hostFirewallPath:     "firewall.nft",
	} {
		b, err := os.ReadFile(filepath.Join("testdata", "host-before-dns", file))
		if err != nil {
			t.Fatal(err)
		}
		u.up.write(u.up.path(p), string(b), 0o644)
	}
	before := u.up.files()
	r := u.upgrade()
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	want := "replaced with this version's: " + hostUnitPath + "\n" +
		"replaced with this version's: " + hostFirewallPath + "\n"
	if !strings.Contains(r.out, want) || strings.Contains(r.out, hostFirewallUnitPath) {
		t.Fatalf("output:\n%s", r.out)
	}
	sameFiles(t, before, u.up.files(), relPaths([]string{"/usr/local/bin/portal-red", hostUnitPath, hostFirewallPath})...)
}

// Proves SPEC §9: a host prepared by the version whose firewall limited UDP to port 53 for each source and tracked it is given this version's rules by gateway upgrade, which names the rules alone.
func TestRedUpgradeReplacesFirewallBeforeNotrack(t *testing.T) {
	u := newUpgradeFixture(t)
	b, err := os.ReadFile(filepath.Join("testdata", "host-before-notrack", "firewall.nft"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) == firewallRules {
		t.Fatal("the old rules are this version's")
	}
	u.up.write(u.up.path(hostFirewallPath), string(b), 0o644)
	before := u.up.files()
	r := u.upgrade()
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if want := "replaced with this version's: " + hostFirewallPath + "\n"; !strings.Contains(r.out, want) || strings.Contains(r.out, hostUnitPath) {
		t.Fatalf("output:\n%s", r.out)
	}
	sameFiles(t, before, u.up.files(), relPaths([]string{"/usr/local/bin/portal-red", hostFirewallPath})...)
	if got, _ := os.ReadFile(u.up.path(hostFirewallPath)); string(got) != firewallRules {
		t.Fatal("the host's rules are not this version's")
	}
}

// Proves SPEC §9: each way the upgrade can fail on the host before anything changes has its own fixed line, and the host holds what it held.
func TestRedUpgradeHostRefusals(t *testing.T) {
	rows := []struct {
		name    string
		markers []string
		prepare func(u *upgradeFixture)
		want    string
	}{
		// Proves SPEC §9: sudo that would ask for a password is reported.
		{"sudo", nil, func(u *upgradeFixture) { u.up.set("sudo-fails", "") }, "sudo on the host did not run the upgrade script"},
		// Proves SPEC §9: a host gateway add did not prepare is refused.
		{"not prepared", nil, func(u *upgradeFixture) { _ = os.Remove(u.up.path(hostFirewallUnitPath)) }, "refused: the host was not prepared by `gateway add`; nothing was changed"},
		// Proves SPEC §9: red's state for another zone or admin key is refused.
		{"conflict", nil, func(u *upgradeFixture) {
			u.up.write(u.up.path("var/lib/portal-red/config"), "CONFLICT\n", 0o600)
		}, "the gateway's state on the host belongs to another zone or admin key; nothing was changed"},
		// Proves SPEC §9: a new portal-red that cannot read red's state is refused before it takes the old one's place.
		{"state", []string{"NOSTATE"}, func(*upgradeFixture) {}, "the new portal-red could not read the gateway's state on the host; nothing was changed"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			u := newUpgradeFixture(t, row.markers...)
			row.prepare(u)
			before := u.up.files()
			r := u.upgrade()
			if r.code != 1 || !strings.Contains(r.err, row.want) {
				t.Fatalf("exit %d: %q", r.code, r.err)
			}
			sameFiles(t, before, u.up.files())
			if u.up.get("systemctl.log") != "" {
				t.Fatal("the service was restarted")
			}
		})
	}
}

// Proves SPEC §9: a host whose red holds a tunnel key other than the registry's is reported, and the command fails.
func TestRedUpgradeOtherTunnelKey(t *testing.T) {
	u := newUpgradeFixture(t)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u.up.write(u.up.path("var/lib/portal-red/tunnel-key"), signed.EncodeText(pub)+"\n", 0o600)
	r := u.upgrade()
	if r.code != 1 || !strings.Contains(r.err, "holds a tunnel key other than the one the registry records") {
		t.Fatalf("exit %d: %q", r.code, r.err)
	}
}

// Proves SPEC §9: gateway upgrade --show connects to nothing and changes nothing, and prints the options, the commands, the script and the files it installs where the host's differ, exactly.
func TestRedUpgradeShow(t *testing.T) {
	f := newFixture(t)
	h := newFakeHost(t)
	f.ssh = h.prog
	r := f.must(0, "gateway", "upgrade", "r1", testLogin, "--show")
	if h.get("sessions") != "" {
		t.Fatal("a session started")
	}
	if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the admin directory was made or changed")
	}
	for _, part := range []string{
		hostScript(upgradeScript), copyCommand,
		"==== installed in place of the host's if it differs, once verified: " + hostUnitPath + " ====\n" + redUnit,
		"==== installed in place of the host's if it differs, once verified: " + hostFirewallUnitPath + " ====\n" + firewallUnit,
		"==== installed in place of the host's if it differs, once verified: " + hostFirewallPath + " ====\n" + firewallRules,
		strings.Join(pinOptions("<the admin directory>/known_hosts", "<the push host>"), " "),
		rootCommand + " <the gateway's zone> <the admin's public key> <the temporary file the copy printed> <portal-red's SHA-256> ",
	} {
		if !strings.Contains(r.out, part) {
			t.Fatalf("--show leaves out %q", part)
		}
	}
	if r := f.run("gateway", "upgrade", "r1", "INJECT;x", "--show"); r.code != 1 || strings.Contains(r.all(), "INJECT") {
		t.Fatalf("--show with a bad login: %d %q", r.code, r.all())
	}
}

// Proves SPEC §9: gateway upgrade refuses a red that is not recorded, and one gateway add did not prepare, before any session.
func TestRedUpgradeRefusesUnpreparedRed(t *testing.T) {
	f := newFixture(t)
	h := newUpgradeHost(t, "ssh-ed25519 AAAA", []byte("old"), "x")
	f.ssh = h.prog
	bin := filepath.Join(t.TempDir(), "portal-red")
	if err := os.WriteFile(bin, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §9: an unknown red is refused.
	if r := f.run("gateway", "upgrade", "INJECT", testLogin, "--binary", bin); r.code != 1 ||
		!strings.Contains(r.err, "no such gateway") || strings.Contains(r.all(), "INJECT") {
		t.Fatalf("unknown red: %d %q", r.code, r.all())
	}
	// Proves SPEC §9: a red recorded by hand, whose destination is not the locked account, is refused.
	f.initRed(nil)
	if r := f.run("gateway", "upgrade", "r1", testLogin, "--binary", bin); r.code != 1 || !strings.Contains(r.err, "was not prepared by `gateway add`") {
		t.Fatalf("red by hand: %d %q", r.code, r.all())
	}
	// Proves SPEC §9: a red whose push host has no recorded SSH key is refused.
	g := newFixture(t)
	g.ssh = h.prog
	g.adminKey = g.adminKeyFromInit()
	g.red = startRed(t, g.adminKey, g.clk)
	g.tr.inner = g.red
	g.must(0, "gateway", "add", "r1", "portal-push@"+testPushHost, "--zone", testZone, "--prepared", g.red.pub.String())
	if r := g.run("gateway", "upgrade", "r1", testLogin, "--binary", bin); r.code != 1 || !strings.Contains(r.err, "was not prepared by `gateway add`") {
		t.Fatalf("no known host: %d %q", r.code, r.all())
	}
	if h.get("sessions") != "" {
		t.Fatal("a session started")
	}
}

// Proves SPEC §9: gateway upgrade's command line is refused with the usage, and a bad login or binary with a fixed line that does not repeat it, before any session.
func TestRedUpgradeUsage(t *testing.T) {
	u := newUpgradeFixture(t)
	rows := []struct {
		args []string
		code int
	}{
		// Proves SPEC §9: --binary is needed.
		{[]string{"gateway", "upgrade", "r1", testLogin}, 2},
		// Proves SPEC §9: the login is needed.
		{[]string{"gateway", "upgrade", "r1", "--binary", u.newPath}, 2},
		// Proves SPEC §9: a third argument is refused.
		{[]string{"gateway", "upgrade", "r1", testLogin, "INJECT", "--binary", u.newPath}, 2},
		// Proves SPEC §9: gateway add's options are not gateway upgrade's.
		{[]string{"gateway", "upgrade", "r1", testLogin, "--binary", u.newPath, "--zone", "INJECT"}, 2},
		// Proves SPEC §9: a login that is not one this program gives to ssh is refused.
		{[]string{"gateway", "upgrade", "r1", "admin@$(INJECT)", "--binary", u.newPath}, 1},
		// Proves SPEC §9: a binary that is missing is refused.
		{[]string{"gateway", "upgrade", "r1", testLogin, "--binary", filepath.Join(t.TempDir(), "INJECT")}, 1},
		// Proves SPEC §9: an SSH configuration file that is missing is refused.
		{[]string{"gateway", "upgrade", "r1", testLogin, "--binary", u.newPath, "--ssh-config", filepath.Join(t.TempDir(), "INJECT")}, 1},
	}
	for _, row := range rows {
		r := u.run(row.args...)
		if r.code != row.code || strings.Contains(r.all(), "INJECT") {
			t.Errorf("%q: exit %d: %q", row.args, r.code, r.all())
		}
	}
	if u.up.get("sessions") != "" {
		t.Fatal("a session started")
	}
}

// Proves SPEC §9: the upgrade script is valid POSIX sh, and checks its arguments again with the shared checks, refusing with status 10 anything outside the alphabet portalgun gives.
func TestUpgradeScriptChecksArguments(t *testing.T) {
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(hostScript(upgradeScript))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
	section := scriptArgsSection(t, upgradeScript)
	good, err := upgradeArgs(testZone, "BAbc-_9", testTemp, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	run := func(args []string) int {
		err := exec.Command("sh", append([]string{"-eu", "-c", section, "sh"}, args...)...).Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	}
	if c := run(good); c != 0 {
		t.Fatalf("good arguments: %d", c)
	}
	bad := map[int][]string{
		0: {"", "-a", "a b", "a;b", "A.test"},
		1: {"", "-B", "B;", "B b"},
		2: {"/tmp/portal-red.short", "/var/portal-red.AbCdE12345", "/tmp/portal-red.AbCdE1234$"},
		3: {"", strings.Repeat("A", 64), strings.Repeat("a", 63)},
		4: {"", "-x", "a b"},
		6: {"", "a'b"},
	}
	for i, values := range bad {
		for _, v := range values {
			args := append([]string(nil), good...)
			args[i] = v
			if c := run(args); c != setupBadArgs {
				t.Errorf("argument %d %q: status %d", i+1, v, c)
			}
		}
	}
	if c := run(good[:6]); c != setupBadArgs {
		t.Errorf("six arguments: %d", c)
	}
	if c := run(append(append([]string(nil), good...), "x")); c != setupBadArgs {
		t.Errorf("eight arguments: %d", c)
	}
}

// Proves SPEC §9: the upgrade's answer is read in its one accepted form: a line for each file replaced, by its fixed word, in the script's order, none twice, and then the three lines.
func TestParseUpgradeAnswer(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := signed.EncodeText(pub)
	sum := strings.Repeat("0a", 32)
	good := "old-sha256 " + sum + "\ntunnel-key " + key + "\ndown-ms 1200\n"
	for _, c := range []struct {
		head string
		want []string
	}{
		// Proves SPEC §9: with no file replaced, the answer is the three lines alone.
		{"", nil},
		// Proves SPEC §9: one file replaced is read by its word.
		{"replaced firewall-rules\n", []string{hostFirewallPath}},
		// Proves SPEC §9: files replaced are read in the script's order.
		{"replaced service\nreplaced firewall-rules\n", []string{hostUnitPath, hostFirewallPath}},
		// Proves SPEC §9: all three replaced are all read.
		{"replaced service\nreplaced firewall-service\nreplaced firewall-rules\n", []string{hostUnitPath, hostFirewallUnitPath, hostFirewallPath}},
	} {
		a, err := parseUpgradeAnswer([]byte(c.head + good))
		if err != nil || !slices.Equal(a.replaced, c.want) || a.oldSHA256 != sum || a.tunnelKey.String() != key || a.downMs != 1200 {
			t.Fatalf("%q: %+v %v", c.head, a, err)
		}
	}
	for _, bad := range []string{
		"",
		strings.TrimSuffix(good, "\n"),
		good + "\n",
		good + "more\n",
		strings.Replace(good, "old-sha256 ", "old-sha256  ", 1),
		strings.Replace(good, sum, strings.ToUpper(sum), 1),
		strings.Replace(good, sum, sum[:62], 1),
		strings.Replace(good, key, key+"=", 1),
		strings.Replace(good, key, "INJECT", 1),
		strings.Replace(good, "1200", "", 1),
		strings.Replace(good, "1200", "01200", 1),
		strings.Replace(good, "1200", "-1", 1),
		strings.Replace(good, "1200", "999999999999", 1),
		strings.Replace(good, "\n", "\r\n", 1),
		// Proves SPEC §9: a word for a file that is not one of the three is refused.
		"replaced INJECT\n" + good,
		// Proves SPEC §9: a file named twice is refused.
		"replaced service\nreplaced service\n" + good,
		// Proves SPEC §9: files out of the script's order are refused.
		"replaced firewall-rules\nreplaced service\n" + good,
		// Proves SPEC §9: a line other than a replaced one before the three is refused.
		"differs service\n" + good,
		"replaced  service\n" + good,
		"replaced service\n\n" + good,
		// Proves SPEC §9: a replaced line after the three is refused.
		good + "replaced service\n",
		// Proves SPEC §9: more lines than three files and the three lines are refused.
		"replaced service\nreplaced firewall-service\nreplaced firewall-rules\nreplaced service\n" + good,
		// Proves SPEC §9: an answer longer than the cap is refused before it is read.
		strings.Repeat("replaced service\n", maxHostAnswer/17+1) + good,
	} {
		// Proves SPEC §9: an answer not in the one form is refused with a fixed line.
		if _, err := parseUpgradeAnswer([]byte(bad)); err != errUpgradeAnswer {
			t.Errorf("%.80q: %v", bad, err)
		}
	}
}

// Proves SPEC §9: the upgrade's answer is read in its one accepted form, whatever the host sends.
func FuzzParseUpgradeAnswer(f *testing.F) {
	f.Add([]byte("old-sha256 " + strings.Repeat("0a", 32) + "\ntunnel-key " + strings.Repeat("A", 43) + "\ndown-ms 5\n"))
	f.Add([]byte("replaced service\nreplaced firewall-rules\nold-sha256 " + strings.Repeat("0a", 32) + "\ntunnel-key " + strings.Repeat("A", 43) + "\ndown-ms 5\n"))
	f.Add([]byte("replaced service\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := parseUpgradeAnswer(b)
		if err != nil {
			if err != errUpgradeAnswer {
				t.Fatal("an error other than the fixed one")
			}
			return
		}
		var again strings.Builder
		for _, p := range a.replaced {
			i := slices.IndexFunc(replacedFiles(), func(r replacedFile) bool { return r.path == p })
			if i < 0 {
				t.Fatalf("a path from outside: %q", p)
			}
			again.WriteString("replaced " + replacedFiles()[i].word + "\n")
		}
		again.WriteString("old-sha256 " + a.oldSHA256 + "\ntunnel-key " + a.tunnelKey.String() + "\ndown-ms " + strconv.FormatInt(a.downMs, 10) + "\n")
		if again.String() != string(b) || a.downMs < 0 || a.downMs > maxDownMs {
			t.Fatalf("accepted %q, which is not its one form", b)
		}
	})
}
