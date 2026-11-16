package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
)

const (
	testLogin    = "admin@host.example.test"
	testPushHost = "host.example.test"
	testTemp     = "/tmp/portal-red.AbCdE12345"
)

// fakeSSHBody plays the public host for the operator's two sessions. It
// records each session's arguments (NUL-separated) and standard input under
// the directory, and answers from files the test prepares there:
// <kind>.out, <kind>.err and <kind>.code, where kind is copy or root. For
// the root session it also runs the argument checks of the script it was
// given on the arguments it was given, and checks the SHA-256 it was given
// against what the copy session received, as the script would.
const fakeSSHBody = `#!/bin/sh
W=%DIR%
for a in "$@"; do last=$a; done
case $last in
"sh -c "*) kind=copy ;;
"sudo -n sh -s -- "*) kind=root ;;
*) kind=other ;;
esac
echo "$kind" >>"$W/sessions"
printf '%s\0' "$@" >"$W/$kind.args"
cat >"$W/$kind.stdin"
if [ "$kind" = root ]; then
	sed -n '/# BEGIN ARGUMENTS/,/# END ARGUMENTS/p' "$W/root.stdin" >"$W/check.sh"
	set -f
	set -- $last
	shift 5
	sh -eu "$W/check.sh" "$@" || exit $?
	[ -f "$W/corrupt" ] && printf x >>"$W/copy.stdin"
	got=$(sha256sum "$W/copy.stdin")
	[ "${got%% *}" = "$5" ] || exit 12
fi
[ -f "$W/$kind.err" ] && cat "$W/$kind.err" >&2
[ -f "$W/$kind.out" ] && cat "$W/$kind.out"
code=0
[ -f "$W/$kind.code" ] && code=$(cat "$W/$kind.code")
exit "$code"
`

// fakeHost is the fake ssh program and the directory it plays from.
type fakeHost struct {
	t    *testing.T
	dir  string
	prog string
	// hostKey is the host's SSH key, and hostLine its public line.
	hostKey  ssh.PublicKey
	hostLine string
}

func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	dir := t.TempDir()
	prog := filepath.Join(dir, "fakessh")
	if err := os.WriteFile(prog, []byte(strings.ReplaceAll(fakeSSHBody, "%DIR%", dir)), 0o755); err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	h := &fakeHost{t: t, dir: dir, prog: prog, hostKey: k,
		hostLine: strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")}
	h.set("copy.out", testTemp+"\n")
	return h
}

func (h *fakeHost) set(name, content string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.dir, name), []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *fakeHost) get(name string) string {
	b, err := os.ReadFile(filepath.Join(h.dir, name))
	if err != nil {
		return ""
	}
	return string(b)
}

// args returns the arguments of the last session of a kind.
func (h *fakeHost) args(kind string) []string {
	s := strings.TrimSuffix(h.get(kind+".args"), "\x00")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\x00")
}

func (h *fakeHost) answer(tunnelKey string) {
	h.set("root.out", "tunnel-key "+tunnelKey+"\nhost-key "+h.hostLine+"\n")
}

func (h *fakeHost) reset() {
	for _, n := range []string{"sessions", "copy.args", "root.args", "copy.stdin", "root.stdin"} {
		_ = os.Remove(filepath.Join(h.dir, n))
	}
}

// destRecorder passes pushes on and records where they were sent.
type destRecorder struct {
	inner   Transport
	dests   []string
	expects []string // what each push named as the statement it replaces
}

func (d *destRecorder) Push(ctx context.Context, dest, expect string, file []byte) ([]byte, error) {
	d.dests = append(d.dests, dest)
	d.expects = append(d.expects, expect)
	return d.inner.Push(ctx, dest, expect, file)
}

func (d *destRecorder) Status(ctx context.Context, dest string) ([]byte, error) {
	return d.inner.Status(ctx, dest)
}

// hostFixture is an admin directory, an in-process red that holds the
// admin's key, and a fake host that answers with that red's tunnel key.
type hostFixture struct {
	*fixture
	host   *fakeHost
	rec    *destRecorder
	binary string
	binSum string
}

func newHostFixture(t *testing.T) *hostFixture {
	t.Helper()
	f := newFixture(t)
	f.adminKey = f.adminKeyFromInit()
	f.red = startRed(t, f.adminKey, f.clk)
	rec := &destRecorder{inner: f.red}
	f.tr.inner = rec
	h := newFakeHost(t)
	h.answer(f.red.pub.String())
	f.ssh = h.prog
	bin := filepath.Join(t.TempDir(), "portal-red")
	content := []byte("#!/bin/sh\necho a stand-in for portal-red\n")
	if err := os.WriteFile(bin, content, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	f.res.addrs["tunnel."+testZone] = []netip.Addr{netip.MustParseAddr("192.0.2.7")}
	f.res.caa[testZone] = []CAARecord{{Tag: "issue", Value: ";"}}
	return &hostFixture{fixture: f, host: h, rec: rec, binary: bin, binSum: hex.EncodeToString(sum[:])}
}

func (f *hostFixture) init(extra ...string) result {
	f.t.Helper()
	args := append([]string{"gateway", "add", "r1", testLogin, "--zone", testZone, "--binary", f.binary, "--wait", "0"}, extra...)
	return f.run(args...)
}

func (f *hostFixture) keyFile(name string) ([]byte, os.FileInfo) {
	p := filepath.Join(f.dir, "keys", name)
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, nil
	}
	st, err := os.Stat(p)
	if err != nil {
		f.t.Fatal(err)
	}
	return b, st
}

// sshPublic is the base64 of the public half of an OpenSSH private key.
func sshPublic(t *testing.T, private []byte) string {
	t.Helper()
	s, err := ssh.ParsePrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	if s.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("key type %s", s.PublicKey().Type())
	}
	return base64.StdEncoding.EncodeToString(s.PublicKey().Marshal())
}

func (f *hostFixture) nothingRecorded() {
	f.t.Helper()
	if r := f.must(0, "gateway", "list"); r.out != "" {
		f.t.Fatalf("something was recorded: %q", r.out)
	}
	if _, err := os.Stat(filepath.Join(f.dir, knownHostsFile)); err == nil {
		f.t.Fatal("known_hosts was written")
	}
	if b, _ := f.keyFile(sshKeyFile); b != nil {
		f.t.Fatal("keys/ssh was written")
	}
}

// Proves SPEC §4: gateway add prepares the host over the operator's login, records the host's SSH key in known_hosts as the one line for the push host, keeps the SSH key the admin pushes with, records the red with the locked account as its destination, pushes, and prints the zone's two records.
func TestRedInitHostFlow(t *testing.T) {
	f := newHostFixture(t)
	r := f.init()
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if got := f.host.get("sessions"); got != "copy\nroot\n" {
		t.Fatalf("sessions %q", got)
	}
	if f.host.get("copy.stdin") != "#!/bin/sh\necho a stand-in for portal-red\n" {
		t.Fatal("the copy session was not given the binary")
	}
	if f.host.get("root.stdin") != hostScript(setupScript) {
		t.Fatal("the root session was not given the script")
	}
	if !strings.Contains(f.host.get("check.sh"), "bad()") {
		t.Fatal("the fake host did not run the script's argument checks")
	}
	// The key the admin pushes with: 0600, and the one the host was given.
	priv, st := f.keyFile(sshKeyFile)
	if priv == nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("keys/ssh: %v", st)
	}
	if b, _ := f.keyFile(sshKeyNewFile); b != nil {
		t.Fatal("keys/ssh.new is left behind")
	}
	pub := sshPublic(t, priv)
	wantArgs := append([]string{"sudo", "-n", "sh", "-s", "--", testZone, f.adminKey.String(), pub, testTemp, f.binSum},
		base64.StdEncoding.EncodeToString([]byte(redUnit)),
		base64.StdEncoding.EncodeToString([]byte(firewallUnit)),
		base64.StdEncoding.EncodeToString([]byte(firewallRules)),
		"keep")
	root := f.host.args("root")
	if root[len(root)-1] != strings.Join(wantArgs, " ") {
		t.Fatalf("root command %q", root[len(root)-1])
	}
	// known_hosts: exactly one line, for the push host.
	kh, err := os.ReadFile(filepath.Join(f.dir, knownHostsFile))
	if err != nil || string(kh) != testPushHost+" "+f.host.hostLine+"\n" {
		t.Fatalf("known_hosts %q %v", kh, err)
	}
	if !strings.Contains(r.out, ssh.FingerprintSHA256(f.host.hostKey)) || !strings.Contains(r.out, f.binSum) {
		t.Fatalf("the fingerprint or the hash is not printed:\n%s", r.out)
	}
	// Recorded, pushed through the locked account, and red took it.
	if l := f.must(0, "gateway", "list").out; !strings.HasPrefix(l, "r1\texample.test\tportal-push@host.example.test\tcurrent\t") {
		t.Fatalf("red list %q", l)
	}
	if len(f.rec.dests) != 1 || f.rec.dests[0] != "portal-push@"+testPushHost {
		t.Fatalf("pushed to %q", f.rec.dests)
	}
	if f.red.pushedBytes() == nil {
		t.Fatal("red holds no pushed file")
	}
	for _, want := range []string{
		"tunnel.example.test. A/AAAA <the public host's address>\n",
		"example.test. CAA 0 issue \";\"\n",
		"the zone's two records answer\n",
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
}

// Proves SPEC §9: every session runs the SSH program with exactly the fixed options, a configuration file only when given and as one absolute path, the login as one argument after "--", and a fixed remote command.
func TestRedInitSessionArgs(t *testing.T) {
	f := newHostFixture(t)
	dir := filepath.Join(t.TempDir(), "a b;$(x)")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "-config")
	if err := os.WriteFile(cfg, []byte("# empty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := f.init("--ssh-config", cfg); r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	fixed := []string{"-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no", "--", testLogin}
	wantCopy := append(append([]string{"-T", "-F", cfg}, fixed...), copyCommand)
	if got := f.host.args("copy"); strings.Join(got, "\x00") != strings.Join(wantCopy, "\x00") {
		t.Fatalf("copy session:\n%q\nwant\n%q", got, wantCopy)
	}
	root := f.host.args("root")
	if strings.Join(root[:len(root)-1], "\x00") != strings.Join(wantCopy[:len(wantCopy)-1], "\x00") ||
		!strings.HasPrefix(root[len(root)-1], rootCommand+" ") {
		t.Fatalf("root session %q", root)
	}
	// Without a configuration file there is no -F.
	f.host.reset()
	f.res.addrs["tunnel."+testZone] = []netip.Addr{netip.MustParseAddr("192.0.2.7")}
	if r := f.init(); r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if got := f.host.args("copy"); strings.Join(got, "\x00") != strings.Join(append(append([]string{"-T"}, fixed...), copyCommand), "\x00") {
		t.Fatalf("copy session without -F: %q", got)
	}
}

// Proves SPEC §9: a binary path with spaces, shell characters, a leading hyphen or a newline is only read, never handed to a shell, and is not printed.
func TestRedInitBinaryPathIsOnlyRead(t *testing.T) {
	f := newHostFixture(t)
	odd := filepath.Join(t.TempDir(), "-INJECT a;$(touch x)\n`b`")
	b, err := os.ReadFile(f.binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(odd, b, 0o755); err != nil {
		t.Fatal(err)
	}
	r := f.run("gateway", "add", "r1", testLogin, "--zone", testZone, "--binary", odd, "--wait", "0")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if strings.Contains(r.all(), "INJECT") {
		t.Fatal("the path was printed")
	}
	for _, kind := range []string{"copy", "root"} {
		if strings.Contains(strings.Join(f.host.args(kind), " "), "INJECT") {
			t.Fatalf("the path reached the %s session", kind)
		}
	}
}

// Proves SPEC §9: a zone, login, push host, binary or configuration file that is not valid is refused with a fixed line before any session starts, and is never repeated.
func TestRedInitRefusesBeforeConnecting(t *testing.T) {
	f := newHostFixture(t)
	missing := filepath.Join(t.TempDir(), "INJECT-missing")
	big := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(big, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(big, MaxBinary+1); err != nil {
		t.Fatal(err)
	}
	base := func(login, zone string, extra ...string) []string {
		return append([]string{"gateway", "add", "r1", login, "--zone", zone, "--binary", f.binary, "--wait", "0"}, extra...)
	}
	rows := []struct {
		args []string
		code int
	}{
		// Proves SPEC §9: a zone with shell characters is refused.
		{base(testLogin, "INJECT.test;touch$IFS/tmp/x"), 1},
		// Proves SPEC §9: a zone with a space is refused.
		{base(testLogin, "INJECT exa.test"), 1},
		// Proves SPEC §9: a zone with a leading hyphen is refused.
		{base(testLogin, "-INJECT.test"), 1},
		// Proves SPEC §9: a zone with a newline is refused.
		{base(testLogin, "inject.test\nINJECT"), 1},
		// Proves SPEC §9: a login with a space is refused.
		{base("INJECT a@host.example.test", testZone), 1},
		// Proves SPEC §9: a login that would be an ssh option is refused (as a flag this program does not know).
		{base("-oProxyCommand=INJECT", testZone), 2},
		// Proves SPEC §9: a login that would be an ssh option is refused, after "--" too.
		{[]string{"gateway", "add", "r1", "--zone", testZone, "--binary", f.binary, "--", "-oProxyCommand=INJECT"}, 1},
		// Proves SPEC §9: a login with a command substitution is refused.
		{base("admin@$(INJECT)", testZone), 1},
		// Proves SPEC §9: a login with a newline is refused.
		{base("admin@host\nINJECT", testZone), 1},
		// Proves SPEC §9: a login with two @ is refused.
		{base("a@INJECT@host", testZone), 1},
		// Proves SPEC §9: a push host that is not a name or an address is refused.
		{base(testLogin, testZone, "--push-host", "$(INJECT)"), 1},
		// Proves SPEC §9: a push host with a leading hyphen is refused.
		{base(testLogin, testZone, "--push-host", "-INJECT"), 1},
		// Proves SPEC §9: a push host with a space is refused.
		{base(testLogin, testZone, "--push-host", "INJECT host.example.test"), 1},
		// Proves SPEC §9: a push host with a newline is refused.
		{base(testLogin, testZone, "--push-host", "host.example.test\nINJECT"), 1},
		// Proves SPEC §9: a push host address with a zone is refused.
		{base(testLogin, testZone, "--push-host", "fe80::1%INJECT"), 1},
		// Proves SPEC §9: a login whose host part is not a name, with no push host, is refused.
		{base("admin@INJECT_host", testZone), 1},
		// Proves SPEC §9: a missing binary is refused.
		{[]string{"gateway", "add", "r1", testLogin, "--zone", testZone, "--binary", missing}, 1},
		// Proves SPEC §9: a binary that is a directory is refused.
		{[]string{"gateway", "add", "r1", testLogin, "--zone", testZone, "--binary", t.TempDir()}, 1},
		// Proves SPEC §9: a binary larger than 100 MB is refused.
		{[]string{"gateway", "add", "r1", testLogin, "--zone", testZone, "--binary", big}, 1},
		// Proves SPEC §9: a configuration file that is missing is refused.
		{base(testLogin, testZone, "--ssh-config", missing), 1},
		// Proves SPEC §9: a red name that is not one label is refused.
		{[]string{"gateway", "add", "INJECT;x", testLogin, "--zone", testZone, "--binary", f.binary}, 1},
	}
	for _, row := range rows {
		r := f.run(row.args...)
		if r.code != row.code {
			t.Errorf("%q: exit %d, want %d: %s", row.args, r.code, row.code, r.err)
		}
		if strings.Contains(r.all(), "INJECT") {
			t.Errorf("%q: the input is repeated: %q", row.args, r.all())
		}
		if f.host.get("sessions") != "" {
			t.Fatalf("%q: a session started", row.args)
		}
	}
	f.nothingRecorded()
}

// Proves SPEC §4: a host whose answer is not exactly a tunnel key and an Ed25519 host key, one line each, is refused with a fixed line and nothing is recorded.
func TestRedInitMalformedAnswers(t *testing.T) {
	tunnel, _ := signed.Ed25519Signer(ed25519.NewKeyFromSeed(make([]byte, 32)))
	tk := tunnel.Public().String()
	f := newHostFixture(t)
	hl := f.host.hostLine
	rows := []struct {
		name, copyOut, rootOut string
	}{
		// Proves SPEC §4: a host that answers nothing is refused.
		{"nothing", "", ""},
		// Proves SPEC §4: a malformed tunnel key is refused.
		{"bad tunnel key", "", "tunnel-key INJECT\nhost-key " + hl + "\n"},
		// Proves SPEC §4: a tunnel key in another spelling (padding) is refused.
		{"padded tunnel key", "", "tunnel-key " + tk + "=\nhost-key " + hl + "\n"},
		// Proves SPEC §4: a host key that is not Ed25519 is refused.
		{"rsa host key", "", "tunnel-key " + tk + "\nhost-key ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC0INJECT\n"},
		// Proves SPEC §4: a malformed host key is refused.
		{"bad host key", "", "tunnel-key " + tk + "\nhost-key ssh-ed25519 INJECT\n"},
		// Proves SPEC §4: a host key with a comment is refused.
		{"comment", "", "tunnel-key " + tk + "\nhost-key " + hl + " INJECT@host\n"},
		// Proves SPEC §4: an extra line is refused.
		{"extra line", "", "tunnel-key " + tk + "\nhost-key " + hl + "\nINJECT\n"},
		// Proves SPEC §4: a third line that is not the one about ufw is refused.
		{"another third line", "", "tunnel-key " + tk + "\nhost-key " + hl + "\nufw-dns-closedINJECT\n"},
		// Proves SPEC §4: the line about ufw before the two is refused.
		{"ufw line first", "", "ufw-dns-closed\ntunnel-key " + tk + "\nhost-key " + hl + "\nINJECT\n"},
		// Proves SPEC §4: lines in the other order are refused.
		{"order", "", "host-key " + hl + "\ntunnel-key " + tk + "\n"},
		// Proves SPEC §4: carriage returns are refused.
		{"crlf", "", "tunnel-key " + tk + "\r\nhost-key " + hl + "\r\n"},
		// Proves SPEC §4: an answer without its last line break is refused.
		{"no newline", "", "tunnel-key " + tk + "\nhost-key " + hl},
		// Proves SPEC §4: a copy session that prints no path is refused.
		{"copy nothing", "\n", ""},
		// Proves SPEC §4: a copy session that prints another path is refused.
		{"copy elsewhere", "/home/INJECT/portal-red.AbCdE12345\n", ""},
		// Proves SPEC §4: a copy session that prints a path with shell characters is refused.
		{"copy shell", "/tmp/portal-red.$(INJECT)\n", ""},
	}
	for _, row := range rows {
		f.host.reset()
		f.host.set("copy.out", testTemp+"\n")
		if row.copyOut != "" {
			f.host.set("copy.out", row.copyOut)
		}
		f.host.set("root.out", row.rootOut)
		r := f.init()
		if r.code != 1 || !strings.Contains(r.err, "nothing is recorded") || strings.Contains(r.all(), "INJECT") {
			t.Errorf("%s: exit %d: %q", row.name, r.code, r.err)
		}
		if row.copyOut != "" && f.host.get("root.args") != "" {
			t.Errorf("%s: the root session ran after a bad copy answer", row.name)
		}
		f.nothingRecorded()
	}
}

// Proves SPEC §9: a binary that does not arrive whole is refused by its SHA-256, and nothing is recorded.
func TestRedInitHashMismatch(t *testing.T) {
	f := newHostFixture(t)
	f.host.set("corrupt", "")
	r := f.init()
	if r.code != 1 || !strings.Contains(r.err, "its SHA-256 differs") {
		t.Fatalf("exit %d: %q", r.code, r.err)
	}
	f.nothingRecorded()
}

// Proves SPEC §9: each way the setup can fail on the host has its own fixed line, the host's last line is shown only cleaned and in brackets, and nothing is recorded.
func TestRedInitSetupFailures(t *testing.T) {
	f := newHostFixture(t)
	rows := []struct {
		code int
		want string
	}{
		// Proves SPEC §9: sudo that would ask for a password is reported.
		{1, "sudo on the host did not run the setup script"},
		// Proves SPEC §9: a host without nft on a system it cannot be installed on is reported.
		{11, "the host lacks a program the setup needs"},
		// Proves SPEC §9: a host whose red state has another zone or admin key is reported.
		{13, "the host was set up for another zone or admin key"},
		// Proves SPEC §9: units or rules that fail the host's verification are reported.
		{14, "did not pass the host's own verification"},
		// Proves SPEC §9: a host without an Ed25519 host key is reported.
		{15, "the host has no Ed25519 SSH host key"},
		// Proves SPEC §9: a host that cannot be reached is reported.
		{255, "the host could not be reached"},
		// Proves SPEC §9: any other failure is reported.
		{19, "the setup script failed on the host"},
	}
	f.host.set("root.err", "first\nthe last \x1b[31mline\n")
	for _, row := range rows {
		f.host.reset()
		f.host.set("root.code", strconv.Itoa(row.code))
		r := f.init()
		if r.code != 1 || !strings.Contains(r.err, row.want) || !strings.Contains(r.err, "nothing is recorded") {
			t.Errorf("%d: exit %d: %q", row.code, r.code, r.err)
		}
		if !strings.Contains(r.err, "reported [the last [31mline]") {
			t.Errorf("%d: the host's last line is not shown cleaned: %q", row.code, r.err)
		}
		f.nothingRecorded()
	}
}

// Proves SPEC §9: --show connects to nothing and changes nothing, and prints the script and every file exactly.
func TestRedInitShow(t *testing.T) {
	f := newFixture(t)
	h := newFakeHost(t)
	f.ssh = h.prog
	r := f.must(0, "gateway", "add", "r1", testLogin, "--zone", testZone, "--show")
	if h.get("sessions") != "" {
		t.Fatal("a session started")
	}
	if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the admin directory was made or changed")
	}
	golden, err := os.ReadFile(filepath.Join("testdata", "red-init-show.golden"))
	if err != nil {
		t.Fatal(err)
	}
	if r.out != string(golden) {
		t.Fatalf("--show differs from testdata/red-init-show.golden:\n%s", r.out)
	}
	for _, part := range []string{setupScript, redUnit, firewallUnit, firewallRules, hostForcedCommand} {
		if !strings.Contains(r.out, part) {
			t.Fatal("--show leaves something out")
		}
	}
	if r := f.run("gateway", "add", "r1", testLogin, "--zone", "INJECT;x", "--show"); r.code != 1 || strings.Contains(r.all(), "INJECT") {
		t.Fatalf("--show with a bad zone: %d %q", r.code, r.all())
	}
}

// Proves SPEC §12: `gateway add` again replaces the SSH key, but only once the host has accepted the new one.
func TestRedInitAgainReplacesKey(t *testing.T) {
	f := newHostFixture(t)
	if r := f.init(); r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	first, _ := f.keyFile(sshKeyFile)
	firstHeld := stmtHashOf(f.red.pushedBytes())
	// The host refuses: the old key stays, the new one waits beside it.
	f.host.set("root.code", "19")
	if r := f.init(); r.code != 1 {
		t.Fatalf("exit %d", r.code)
	}
	if now, _ := f.keyFile(sshKeyFile); !bytes.Equal(now, first) {
		t.Fatal("the key was replaced before the host took the new one")
	}
	if pending, _ := f.keyFile(sshKeyNewFile); pending == nil || bytes.Equal(pending, first) {
		t.Fatal("the new key is not kept beside the old")
	}
	// The host accepts: the key the host was given is the one kept.
	_ = os.Remove(filepath.Join(f.host.dir, "root.code"))
	if r := f.init(); r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	second, st := f.keyFile(sshKeyFile)
	if bytes.Equal(second, first) || st.Mode().Perm() != 0o600 {
		t.Fatal("the key was not replaced")
	}
	if b, _ := f.keyFile(sshKeyNewFile); b != nil {
		t.Fatal("keys/ssh.new is left behind")
	}
	root := strings.Fields(f.host.args("root")[len(f.host.args("root"))-1])
	if root[7] != sshPublic(t, second) {
		t.Fatal("the key kept is not the one the host was given")
	}
	// A red that is recorded is set up again with a new tunnel key.
	if root[len(root)-1] != "new" {
		t.Fatalf("the re-init asked the host for %q", root[len(root)-1])
	}
	// The re-init's push names none. The red in this process kept its file,
	// which a host set up again would not: it holds the statement of the
	// first init's push, one this registry signed, so the admin sends the
	// same file again naming it.
	if len(f.rec.dests) != 3 || f.rec.expects[0] != push.ExpectNone || f.rec.expects[1] != push.ExpectNone ||
		f.rec.expects[2] != firstHeld {
		t.Fatalf("pushes %d, naming %q", len(f.rec.dests), f.rec.expects)
	}
	// Another zone for the same red is refused before anything connects.
	f.host.reset()
	if r := f.run("gateway", "add", "r1", testLogin, "--zone", "other.test", "--binary", f.binary); r.code != 1 || f.host.get("sessions") != "" {
		t.Fatalf("another zone: %d %q", r.code, r.err)
	}
}

// Proves SPEC §12: `gateway add` again replaces the tunnel key too: the host is asked for a new one, the admin records the key the host answers, and its push carries a statement for that key, which the red with that key takes.
func TestRedInitAgainNewTunnelKey(t *testing.T) {
	f := newHostFixture(t)
	if r := f.init(); r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if words := strings.Fields(f.host.args("root")[len(f.host.args("root"))-1]); words[len(words)-1] != "keep" {
		t.Fatalf("a first init asked the host for %q", words[len(words)-1])
	}
	first := f.red
	// The host made a new tunnel key: it is another red now, with the same
	// state of the admin's key.
	second := startRed(t, f.adminKey, f.clk)
	if second.pub == first.pub {
		t.Fatal("the new red has the old key")
	}
	f.host.answer(second.pub.String())
	f.rec.inner = second
	if r := f.init(); r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if words := strings.Fields(f.host.args("root")[len(f.host.args("root"))-1]); words[len(words)-1] != "new" {
		t.Fatalf("a re-init asked the host for %q", words[len(words)-1])
	}
	// Proves SPEC §10: a red set up again holds nothing, and the push after `gateway add` again names none and is accepted, with no confirmation.
	if len(f.rec.dests) != 2 || f.rec.expects[0] != push.ExpectNone || f.rec.expects[1] != push.ExpectNone {
		t.Fatalf("pushes %d, naming %q", len(f.rec.dests), f.rec.expects)
	}
	// The statement names the new key: the red that holds it took the file.
	p := second.open(f.adminKey)
	if p.Statement.TunnelKey != second.pub.String() {
		t.Fatal("the statement does not name the new key")
	}
	if l := f.must(0, "gateway", "list").out; !strings.Contains(l, "\tcurrent\t") {
		t.Fatalf("red list %q", l)
	}
}

// Proves SPEC §9: gateway add waits until the zone's records answer: right at once, right on the third look, or never right, which names what is missing and exits 3.
func TestRedInitWaitsForRecords(t *testing.T) {
	// Right at once: no wait.
	f := newHostFixture(t)
	waits := 0
	f.wait = func(context.Context, time.Duration) error { waits++; return nil }
	if r := f.init("--wait", "10m"); r.code != 0 || waits != 0 {
		t.Fatalf("at once: exit %d, %d waits", r.code, waits)
	}

	// Right on the third look.
	f = newHostFixture(t)
	delete(f.res.addrs, "tunnel."+testZone)
	delete(f.res.caa, testZone)
	waits = 0
	f.wait = func(_ context.Context, d time.Duration) error {
		if d != 30*time.Second {
			t.Errorf("waits %v", d)
		}
		waits++
		if waits == 2 {
			f.res.addrs["tunnel."+testZone] = []netip.Addr{netip.MustParseAddr("192.0.2.7")}
			f.res.caa[testZone] = []CAARecord{{Tag: "issue", Value: ";"}}
		}
		return nil
	}
	r := f.init("--wait", "10m")
	if r.code != 0 || waits != 2 || strings.Count(r.out, "looking again in 30 seconds") != 2 {
		t.Fatalf("third look: exit %d, %d waits\n%s", r.code, waits, r.out)
	}

	// Never right: the address is there, the CAA record is not.
	f = newHostFixture(t)
	delete(f.res.caa, testZone)
	waits = 0
	f.wait = func(context.Context, time.Duration) error { waits++; return nil }
	r = f.init("--wait", "1m")
	if r.code != 3 || waits != 2 {
		t.Fatalf("never: exit %d, %d waits", r.code, waits)
	}
	if !strings.Contains(r.out, "not right yet: the zone's CAA records are not the single record that forbids all issuance") ||
		strings.Contains(r.out, "not right yet: tunnel.") || !strings.Contains(r.out, "`portalgun check` will keep saying so") {
		t.Fatalf("never: %s", r.out)
	}
	// The red is recorded and the push went through all the same.
	if l := f.must(0, "gateway", "list").out; !strings.Contains(l, "\tcurrent\t") {
		t.Fatalf("red list %q", l)
	}

	// --wait 0 looks once.
	f = newHostFixture(t)
	delete(f.res.addrs, "tunnel."+testZone)
	waits = 0
	f.wait = func(context.Context, time.Duration) error { waits++; return nil }
	if r := f.init(); r.code != 3 || waits != 0 || !strings.Contains(r.out, "not right yet: tunnel.example.test has no address record") {
		t.Fatalf("wait 0: exit %d, %d waits\n%s", r.code, waits, r.out)
	}
}

// Proves SPEC §9: a push host given as an address is the locked account's destination and known_hosts' host, and the tunnel's address record is printed with it.
func TestRedInitAddressPushHost(t *testing.T) {
	f := newHostFixture(t)
	r := f.run("gateway", "add", "r1", "admin@192.0.2.10", "--zone", testZone, "--binary", f.binary, "--wait", "0")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.out, "tunnel.example.test. A 192.0.2.10\n") || f.rec.dests[0] != "portal-push@192.0.2.10" {
		t.Fatalf("%s %q", r.out, f.rec.dests)
	}
	if kh, _ := os.ReadFile(filepath.Join(f.dir, knownHostsFile)); string(kh) != "192.0.2.10 "+f.host.hostLine+"\n" {
		t.Fatalf("known_hosts %q", kh)
	}
}

// Proves SPEC §8: gateway add tells the operator that red answers DNS only on an address it is given, and where to give it, naming the push host's address when it is one; and says nothing of ufw when the host reports nothing.
func TestRedInitSaysDNSAddress(t *testing.T) {
	f := newHostFixture(t)
	r := f.run("gateway", "add", "r1", "admin@192.0.2.10", "--zone", testZone, "--binary", f.binary, "--wait", "0")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.out, "on the host, put the line PORTAL_RED_DNS=192.0.2.10:53 in "+hostDNSConfPath+", then: systemctl restart portal-red\n") {
		t.Fatalf("output:\n%s", r.out)
	}
	if strings.Contains(r.out, "ufw") {
		t.Fatalf("ufw named:\n%s", r.out)
	}
	g := newHostFixture(t)
	if r := g.init(); r.code != 0 || !strings.Contains(r.out, "PORTAL_RED_DNS=<the public host's address>:53") {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
}

// Proves SPEC §8: a host whose ufw does not plainly allow port 53 says so after its two lines, and gateway add tells the operator to allow it there; the host is recorded as usual.
func TestRedInitSaysUFW(t *testing.T) {
	f := newHostFixture(t)
	f.host.set("root.out", "tunnel-key "+f.red.pub.String()+"\nhost-key "+f.host.hostLine+"\n"+ufwDNSClosed+"\n")
	r := f.init()
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.out, "the host's ufw is active and does not plainly allow port 53 over UDP and TCP: allow it there (ufw allow 53), or wildcards get no certificates\n") {
		t.Fatalf("output:\n%s", r.out)
	}
	if l := f.must(0, "gateway", "list").out; !strings.HasPrefix(l, "r1\t") {
		t.Fatalf("red list %q", l)
	}
}

// Proves SPEC §8: the setup script's check of ufw reports port 53 closed unless ufw is absent, inactive, or plainly allows 53 from anywhere over UDP and TCP; it changes nothing in ufw.
func TestSetupScriptUFWCheck(t *testing.T) {
	i, j := strings.Index(setupScript, "# BEGIN UFW"), strings.Index(setupScript, "# END UFW")
	if i < 0 || j < i {
		t.Fatal("the script has no ufw check")
	}
	check := setupScript[i:j]
	if strings.Contains(check, "ufw allow") || strings.Contains(check, "ufw enable") || strings.Contains(check, "ufw insert") {
		t.Fatal("the check changes ufw")
	}
	head := "Status: active\n\nTo                         Action      From\n--                         ------      ----\n"
	for _, row := range []struct {
		what   string
		status string // "" for no ufw at all
		closed bool
	}{
		// Proves SPEC §8: a host without ufw is not reported.
		{"no ufw", "", false},
		// Proves SPEC §8: an inactive ufw is not reported.
		{"inactive", "Status: inactive\n", false},
		// Proves SPEC §8: the first real host's rules, 22, 80 and 443 alone, are reported.
		{"22, 80 and 443", head + "22/tcp                     ALLOW       Anywhere\n80/tcp                     ALLOW       Anywhere\n443/tcp                    ALLOW       Anywhere\n22/tcp (v6)                ALLOW       Anywhere (v6)\n", true},
		// Proves SPEC §8: a rule for 53 over both protocols is enough.
		{"53", head + "22/tcp                     ALLOW       Anywhere\n53                         ALLOW       Anywhere\n53 (v6)                    ALLOW       Anywhere (v6)\n", false},
		// Proves SPEC §8: 53/udp and 53/tcp together are enough.
		{"53/udp and 53/tcp", head + "53/udp                     ALLOW       Anywhere\n53/tcp                     ALLOW       Anywhere\n", false},
		// Proves SPEC §8: a list of ports holding 53, and 53/udp, are enough.
		{"a list and udp", head + "53,80,443/tcp              ALLOW       Anywhere\n53/udp                     ALLOW       Anywhere\n", false},
		// Proves SPEC §8: verbose output's ALLOW IN is read too.
		{"allow in", head + "53                         ALLOW IN    Anywhere\n", false},
		// Proves SPEC §8: UDP alone is reported: TCP is where a resolver goes when it is truncated.
		{"udp alone", head + "53/udp                     ALLOW       Anywhere\n", true},
		// Proves SPEC §8: a rule for one source only is reported.
		{"one source", head + "53                         ALLOW       192.0.2.9\n", true},
		// Proves SPEC §8: a rule for outgoing traffic is reported.
		{"out", head + "53                         ALLOW OUT   Anywhere\n", true},
		// Proves SPEC §8: a rule that denies 53 is reported.
		{"deny", head + "53                         DENY        Anywhere\n", true},
	} {
		dir := t.TempDir()
		if row.status != "" {
			stub := "#!/bin/sh\n[ \"$*\" = status ] || exit 9\nprintf '%s' '" + row.status + "'\n"
			if err := os.WriteFile(filepath.Join(dir, "ufw"), []byte(stub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("sh", "-c", check+"\nif ufw_blocks_dns; then echo closed; else echo open; fi")
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", row.what, err, out)
		}
		want := "open\n"
		if row.closed {
			want = "closed\n"
		}
		if string(out) != want {
			t.Errorf("%s: %q, want %q", row.what, out, want)
		}
	}
}

// Proves SPEC §9: a push that is not accepted leaves the red recorded and pending, and exits 3.
func TestRedInitPushPending(t *testing.T) {
	f := newHostFixture(t)
	f.tr.inner = transportFunc(func(context.Context, string, []byte) ([]byte, error) { return nil, errors.New("down") })
	r := f.init()
	if r.code != 3 {
		t.Fatalf("exit %d", r.code)
	}
	if l := f.must(0, "gateway", "list").out; !strings.Contains(l, "\tpending\t") {
		t.Fatalf("red list %q", l)
	}
}

// Proves SPEC §4: known_hosts keeps one line for each push host; gateway add replaces only the push host's own.
func TestKnownHosts(t *testing.T) {
	h := newFakeHost(t)
	old := "other.example.test ssh-ed25519 AAAA\nhost.example.test ssh-ed25519 OLD\n"
	got := string(knownHosts([]byte(old), testPushHost, h.hostKey))
	if got != "other.example.test ssh-ed25519 AAAA\n"+testPushHost+" "+h.hostLine+"\n" {
		t.Fatalf("%q", got)
	}
}

// Proves SPEC §9: each value given to the host's script is held to its alphabet before any session.
func TestSetupArgs(t *testing.T) {
	good := setupInput{Zone: testZone, AdminKey: "BAbc-_9", SSHKey: "AAAAC3+/=", Temp: testTemp, SHA256: strings.Repeat("ab", 32)}
	if _, err := setupArgs(good); err != nil {
		t.Fatal(err)
	}
	rows := []func(*setupInput){
		// Proves SPEC §9: an empty zone is refused.
		func(s *setupInput) { s.Zone = "" },
		// Proves SPEC §9: a zone with a space is refused.
		func(s *setupInput) { s.Zone = "a b" },
		// Proves SPEC §9: a zone beginning with a hyphen is refused.
		func(s *setupInput) { s.Zone = "-a.test" },
		// Proves SPEC §9: an admin key with a shell character is refused.
		func(s *setupInput) { s.AdminKey = "B;x" },
		// Proves SPEC §9: an SSH key with a quote is refused.
		func(s *setupInput) { s.SSHKey = "AAAA'" },
		// Proves SPEC §9: a temporary file elsewhere is refused.
		func(s *setupInput) { s.Temp = "/tmp/other.AbCdE12345" },
		// Proves SPEC §9: a hash that is not 64 lower-case hex digits is refused.
		func(s *setupInput) { s.SHA256 = strings.Repeat("AB", 32) },
		// Proves SPEC §9: a short hash is refused.
		func(s *setupInput) { s.SHA256 = "ab" },
	}
	for i, mod := range rows {
		in := good
		mod(&in)
		if _, err := setupArgs(in); err == nil {
			t.Errorf("row %d accepted", i)
		}
	}
}

// scriptArgsSection is the argument checks of a script as the host is
// given it: the shared functions' marked part and then the script's own,
// which run on their own.
func scriptArgsSection(t *testing.T, script string) string {
	t.Helper()
	var out strings.Builder
	rest := hostScript(script)
	for i := 0; ; i++ {
		_, after, ok := strings.Cut(rest, "# BEGIN ARGUMENTS\n")
		if !ok {
			if i != 2 {
				t.Fatalf("the shared functions and the script have %d marked argument checks, not 2", i)
			}
			return out.String()
		}
		section, tail, ok := strings.Cut(after, "# END ARGUMENTS\n")
		if !ok {
			t.Fatal("marked argument checks have no end")
		}
		out.WriteString(section)
		rest = tail
	}
}

// Proves SPEC §9: the host's script checks its own arguments again, refusing with status 10 anything outside the alphabet portalgun gives.
func TestSetupScriptChecksArguments(t *testing.T) {
	section := scriptArgsSection(t, setupScript)
	good, err := setupArgs(setupInput{Zone: testZone, AdminKey: "BAbc-_9", SSHKey: "AAAAC3+/=", Temp: testTemp, SHA256: strings.Repeat("ab", 32)})
	if err != nil {
		t.Fatal(err)
	}
	run := func(args []string) int {
		cmd := exec.Command("sh", append([]string{"-eu", "-c", section, "sh"}, args...)...)
		err := cmd.Run()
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
		0: {"", "-a", "a b", "a;b", "A.test", "a\nb"},
		1: {"", "-B", "B;", "B=", "B b"},
		2: {"", "-A", "A'", "A\"", "A b", "A$"},
		3: {"/tmp/portal-red.short", "/tmp/portal-red.AbCdE1234;", "/var/portal-red.AbCdE12345", "/tmp/portal-red.AbCdE1234$"},
		4: {"", strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("a", 65)},
		5: {"", "-x", "a b"},
		8: {"", "KEEP", "new;", "old", "keep new", "-new"},
	}
	for i, values := range bad {
		for _, v := range values {
			args := append([]string(nil), good...)
			args[i] = v
			// Proves SPEC §9: the script refuses a value outside its argument's alphabet.
			if c := run(args); c != setupBadArgs {
				t.Errorf("argument %d %q: status %d", i+1, v, c)
			}
		}
	}
	if c := run(good[:8]); c != setupBadArgs {
		t.Errorf("eight arguments: %d", c)
	}
	if c := run(append(append([]string(nil), good...), "x")); c != setupBadArgs {
		t.Errorf("ten arguments: %d", c)
	}
	renew := append([]string(nil), good...)
	renew[8] = "new"
	// Proves SPEC §12: the script takes "new" as its last argument, asking for a new tunnel key.
	if c := run(renew); c != 0 {
		t.Errorf("new: %d", c)
	}
}

// Proves SPEC §9: the host's script is valid POSIX sh, writes the locked account's forced command exactly, and its text is the one pinned for review.
func TestSetupScriptText(t *testing.T) {
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(hostScript(setupScript))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
	if !strings.Contains(setupScript, "printf '"+hostForcedCommand+" ssh-ed25519 %s\\n'") {
		t.Fatal("the script does not write the forced command portalgun shows")
	}
	for _, p := range []string{hostUnitPath, hostFirewallUnitPath, hostFirewallPath, hostAuthorizedKeys} {
		if !strings.Contains(setupScript, p) {
			t.Errorf("the script does not write %s", p)
		}
	}
	if !strings.Contains(firewallUnit, "ExecStart=/usr/sbin/nft -f "+hostFirewallPath+"\n") {
		t.Error("the firewall unit does not load the file the script writes")
	}
	// Proves SPEC §8: red's unit gives it its DNS address from the file the operator writes, as one argument, empty (no responder) when the file is absent; gateway add never writes that file.
	if !strings.Contains(redUnit, "\nEnvironmentFile=-"+hostDNSConfPath+"\n") || !strings.Contains(redUnit, " --listen-dns ${PORTAL_RED_DNS}\n") {
		t.Error("the unit does not take red's DNS address from " + hostDNSConfPath)
	}
	if strings.Contains(setupScript, hostDNSConfPath) {
		t.Error("the script writes the operator's DNS file")
	}
	// Proves SPEC §8: red's unit lets it bind port 53 as it binds 80 and 443.
	if !strings.Contains(redUnit, "\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n") || !strings.Contains(redUnit, "\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n") {
		t.Error("the unit does not let red bind privileged ports")
	}
}

// Proves SPEC §9 "accounts and confinement": the service units pass the service manager's own verification.
func TestUnitsVerify(t *testing.T) {
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		t.Log("systemd-analyze is not installed here; the units were not verified")
		t.Skip("systemd-analyze is not installed")
	}
	root := t.TempDir()
	for _, p := range []string{"usr/local/bin/portal-red", "usr/sbin/nft"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	units := filepath.Join(root, "etc", "systemd", "system")
	if err := os.MkdirAll(units, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"portal-red.service": redUnit, "portal-red-firewall.service": firewallUnit} {
		if err := os.WriteFile(filepath.Join(units, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("systemd-analyze", "verify", "--recursive-errors=no", "--root="+root,
		filepath.Join(units, "portal-red.service"), filepath.Join(units, "portal-red-firewall.service"))
	out, err := cmd.CombinedOutput()
	if err != nil || len(out) != 0 {
		t.Fatalf("systemd-analyze verify: %v\n%s", err, out)
	}
}

// Proves SPEC §11 "A full house": the firewall rules are valid nftables and touch only their own table.
func TestFirewallRules(t *testing.T) {
	for _, l := range strings.Split(firewallRules, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "#") && strings.Contains(l, "table") && !strings.HasSuffix(strings.TrimSuffix(l, " {"), "table inet portalgun") {
			t.Fatalf("the rules name another table: %q", l)
		}
	}
	// Proves SPEC §8: the kernel limits each source's new TCP connections to port 53 before they reach red, as it does 80 and 443.
	for _, rule := range []string{
		"tcp dport { 53, 80, 443 } ct state new update @fast4 { ip saddr limit rate over 50/second burst 100 packets } drop",
		"tcp dport { 53, 80, 443 } ct state new update @fast6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 50/second burst 100 packets } drop",
		// Proves SPEC §8: UDP to and from port 53 is kept out of connection tracking, before tracking begins, so that forged questions cannot fill its table.
		"type filter hook prerouting priority raw; policy accept;",
		"udp dport 53 notrack",
		"type filter hook output priority raw; policy accept;",
		"udp sport 53 notrack",
	} {
		if !strings.Contains(firewallRules, "\t\t"+rule+"\n") {
			t.Errorf("the rules lack %q", rule)
		}
	}
	rules := ""
	for _, l := range strings.Split(firewallRules, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			rules += l + "\n"
		}
	}
	// Proves SPEC §8: the kernel neither limits nor drops UDP to port 53, so that questions forged in a real asker's name cannot have its own dropped in silence; red's own limit and truncated answer are the limit.
	for _, l := range strings.Split(rules, "\n") {
		if strings.Contains(l, "udp") && (strings.Contains(l, "drop") || strings.Contains(l, "limit") || strings.Contains(l, "reject") || strings.Contains(l, "@")) {
			t.Errorf("a rule limits or drops UDP: %q", l)
		}
	}
	// Proves SPEC §8: nothing in the table accepts or drops by connection state but new TCP connections, so untracked UDP to port 53 meets the chains' accept policy.
	if strings.Count(rules, "ct state") != 2 || strings.Count(rules, "ct state new ") != 2 || strings.Count(rules, "policy accept;") != 3 || strings.Contains(rules, "policy drop") {
		t.Errorf("the rules hold another use of connection state or another policy:\n%s", rules)
	}
	// Proves SPEC §11: each set of sources holds at most 65536, each forgotten a minute after it was last seen, and is declared without a full-set rule: a source that finds its set full is not limited by the kernel (the limit fails open), so that a forger of SYNs from many addresses cannot shut every new client out; red's own limits remain. The choice is written in the file.
	for _, set := range []string{"fast4", "fast6"} {
		decl := "set " + set + " {\n"
		i := strings.Index(rules, decl)
		if i < 0 {
			t.Fatalf("no set %s", set)
		}
		body, _, _ := strings.Cut(rules[i+len(decl):], "}")
		if body != map[string]string{"fast4": "type ipv4_addr\n", "fast6": "type ipv6_addr\n"}[set]+"size 65536\nflags dynamic,timeout\ntimeout 1m\n" {
			t.Errorf("set %s:\n%s", set, body)
		}
	}
	if strings.Count(rules, "set ") != 2 || !strings.Contains(firewallRules, "the limit fails open. This is chosen.") {
		t.Error("the sets, or the comment that says they fail open by choice, are not as chosen")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Log("nft is not installed here; the rules were not checked")
		t.Skip("nft is not installed")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare is not installed")
	}
	file := filepath.Join(t.TempDir(), "firewall.nft")
	if err := os.WriteFile(file, []byte(firewallRules), 0o644); err != nil {
		t.Fatal(err)
	}
	// A network namespace of its own, so that loading changes nothing here.
	if err := exec.Command("unshare", "-rn", "true").Run(); err != nil {
		t.Log("no unprivileged network namespace here; the rules were not checked")
		t.Skip("no unprivileged network namespace")
	}
	out, err := exec.Command("unshare", "-rn", "sh", "-c", `nft -c -f "$1" && nft -f "$1" && nft -f "$1" && nft delete table inet portalgun && nft list ruleset`, "sh", file).CombinedOutput()
	if err != nil || len(out) != 0 {
		t.Fatalf("nft: %v\n%s", err, out)
	}
}

// Proves SPEC §4: the host's answer is read in its one accepted form.
func FuzzParseHostAnswer(f *testing.F) {
	tunnel, _ := signed.Ed25519Signer(ed25519.NewKeyFromSeed(make([]byte, 32)))
	pub := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	k, _ := ssh.NewPublicKey(pub)
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
	f.Add([]byte("tunnel-key " + tunnel.Public().String() + "\nhost-key " + line + "\n"))
	f.Add([]byte("tunnel-key " + tunnel.Public().String() + "\nhost-key " + line + "\nufw-dns-closed\n"))
	f.Add([]byte("tunnel-key x\nhost-key ssh-ed25519 AAAA\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := parseHostAnswer(b)
		if err != nil {
			if err != errHostAnswer {
				t.Fatal("an error that is not the fixed one")
			}
			return
		}
		want := "tunnel-key " + a.tunnelKey.String() + "\nhost-key " + string(ssh.MarshalAuthorizedKey(a.hostKey))
		if a.ufwDNSClosed {
			want += ufwDNSClosed + "\n"
		}
		if string(b) != want {
			t.Fatalf("accepted %q, which is not its one spelling", b)
		}
	})
}

// Proves SPEC §4: the copy's answer is read only as one temporary file's path.
func FuzzParseTempPath(f *testing.F) {
	f.Add([]byte(testTemp + "\n"))
	f.Add([]byte("/tmp/portal-red.$(x)\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := parseTempPath(b)
		if err != nil {
			return
		}
		if p+"\n" != string(b) || len(p) != len(tempPrefix)+10 || !inAlphabet(p[len(tempPrefix):], alnum) {
			t.Fatalf("accepted %q", b)
		}
		if _, err := setupArgs(setupInput{Zone: testZone, AdminKey: "B", SSHKey: "A", Temp: p, SHA256: strings.Repeat("0", 64)}); err != nil {
			t.Fatalf("a path the copy may print is refused by setupArgs: %q", p)
		}
	})
}
