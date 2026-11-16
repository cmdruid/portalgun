package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// What `gateway add` installs on a public host, and the script that installs
// it (SPEC §9, "accounts and confinement"), which runs after the functions
// it shares with `gateway upgrade`'s script (hostScript). The texts are
// constant: what varies reaches a script as arguments that this program has
// held to a strict alphabet.
var (
	//go:embed host/common.sh
	commonScript string
	//go:embed host/setup.sh
	setupScript string
	//go:embed host/portal-red.service
	redUnit string
	//go:embed host/portal-red-firewall.service
	firewallUnit string
	//go:embed host/firewall.nft
	firewallRules string
)

// The places on the public host that `gateway add` writes, as the script names
// them.
const (
	hostUnitPath         = "/etc/systemd/system/portal-red.service"
	hostFirewallUnitPath = "/etc/systemd/system/portal-red-firewall.service"
	hostFirewallPath     = "/etc/portal-red/firewall.nft"
	// hostDNSConfPath is the file the operator writes red's DNS address in;
	// gateway add and gateway upgrade never write it.
	hostDNSConfPath    = "/etc/portal-red/dns.conf"
	hostAuthorizedKeys = "/var/lib/portal-push/.ssh/authorized_keys"
	hostForcedCommand  = `restrict,command="/usr/local/bin/portal-red receive --spool /var/spool/portal-red"`
	// pushAccount is the locked account on the public host.
	pushAccount = "portal-push"
)

// The two remote commands of the operator's sessions. Both are fixed text;
// copyCommand runs under sh whatever the login's own shell is. The values
// rootCommand is given follow it, each one word of the alphabet setupArgs
// checks.
const (
	copyCommand = `sh -c 'umask 077; f=$(mktemp /tmp/portal-red.XXXXXXXXXX) && cat >"$f" && printf "%s\n" "$f"'`
	rootCommand = "sudo -n sh -s --"
	// tempPrefix is what every path copyCommand prints begins with; ten
	// letters or digits follow it.
	tempPrefix = "/tmp/portal-red."
)

// The limits of `gateway add`.
const (
	// MaxBinary is the largest portal-red that `gateway add` copies.
	MaxBinary = 100 << 20
	// maxLogin is the longest login passed to ssh.
	maxLogin = 255
	// maxTempAnswer and maxHostAnswer bound what the two sessions print.
	maxTempAnswer = 256
	maxHostAnswer = 4096
	// maxReported is how much of a session's standard error is kept, from
	// its end.
	maxReported = 4096
	// copyLimit and setupLimit are how long each session may take.
	copyLimit  = 30 * time.Minute
	setupLimit = 20 * time.Minute
	// recordsEvery is how often the zone's two records are looked up again,
	// and DefaultRecordsWait for how long.
	recordsEvery       = 30 * time.Second
	DefaultRecordsWait = 10 * time.Minute
)

// The SSH key's files in the keys directory: the key the admin pushes with,
// and a new one until the host has taken it. And the known hosts file in the
// admin directory.
const (
	sshKeyFile     = "ssh"
	sshKeyNewFile  = "ssh.new"
	knownHostsFile = "known_hosts"
	maxKnownHosts  = 1 << 20
)

// The exit statuses of the setup script, and the fixed line for each.
const (
	setupBadArgs  = 10
	setupMissing  = 11
	setupHash     = 12
	setupConflict = 13
	setupVerify   = 14
	setupHostKey  = 15
)

// Reasons an answer from the host is refused. Each is a fixed text.
var (
	errTempAnswer = errors.New("the host's answer to the copy is not the path of a temporary file")
	errHostAnswer = errors.New("the host's answer is not exactly a tunnel key and an Ed25519 host key, one line each")
	errSetupArg   = errors.New("a value for the host's script is not in its alphabet")
)

// parseTempPath reads what copyCommand printed: one line, a path made by
// mktemp from tempPrefix. The input is hostile and never repeated.
func parseTempPath(out []byte) (string, error) {
	s, ok := strings.CutSuffix(string(out), "\n")
	if !ok || len(out) > maxTempAnswer {
		return "", errTempAnswer
	}
	rest, ok := strings.CutPrefix(s, tempPrefix)
	if !ok || len(rest) != 10 || !inAlphabet(rest, alnum) {
		return "", errTempAnswer
	}
	return s, nil
}

// ufwDNSClosed is the line the setup script prints, after its two, when the
// host's ufw is active and does not plainly allow port 53 over UDP and TCP.
const ufwDNSClosed = "ufw-dns-closed"

// hostAnswer is what the setup script printed.
type hostAnswer struct {
	tunnelKey signed.PublicKey
	hostKey   ssh.PublicKey
	// ufwDNSClosed says the host's ufw does not plainly allow port 53.
	ufwDNSClosed bool
}

// parseHostAnswer reads what the setup script printed: exactly the two lines
// "tunnel-key <key>" and "host-key ssh-ed25519 <base64>", each in its one
// accepted spelling, and perhaps the line ufwDNSClosed after them. The input
// is hostile and never repeated.
func parseHostAnswer(out []byte) (hostAnswer, error) {
	if len(out) > maxHostAnswer {
		return hostAnswer{}, errHostAnswer
	}
	lines := strings.Split(string(out), "\n")
	ufw := false
	if len(lines) == 4 && lines[2] == ufwDNSClosed {
		ufw = true
		lines = append(lines[:2], lines[3])
	}
	if len(lines) != 3 || lines[2] != "" {
		return hostAnswer{}, errHostAnswer
	}
	tk, ok := strings.CutPrefix(lines[0], "tunnel-key ")
	if !ok {
		return hostAnswer{}, errHostAnswer
	}
	tunnelKey, err := signed.ParsePublicKey(signed.Ed25519, tk)
	if err != nil || tunnelKey.String() != tk {
		return hostAnswer{}, errHostAnswer
	}
	hk, ok := strings.CutPrefix(lines[1], "host-key ")
	if !ok || !strings.HasPrefix(hk, ssh.KeyAlgoED25519+" ") {
		return hostAnswer{}, errHostAnswer
	}
	hostKey, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(hk))
	if err != nil || comment != "" || len(options) != 0 || len(rest) != 0 ||
		hostKey.Type() != ssh.KeyAlgoED25519 ||
		string(ssh.MarshalAuthorizedKey(hostKey)) != hk+"\n" {
		return hostAnswer{}, errHostAnswer
	}
	return hostAnswer{tunnelKey: tunnelKey, hostKey: hostKey, ufwDNSClosed: ufw}, nil
}

// The alphabets of the values that reach a shell on the host.
const (
	alnum    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b64Std   = alnum + "+/="
	b64URL   = alnum + "-_"
	zoneText = "abcdefghijklmnopqrstuvwxyz0123456789.-"
	hexLower = "0123456789abcdef"
)

// hostScript is the text a root session on the host is given on its
// standard input: the shared functions, then the script that uses them.
func hostScript(script string) string { return commonScript + script }

func inAlphabet(s, alphabet string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(alphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}

// setupInput is what the setup script is given. NewKey asks the host for a
// new tunnel key (SPEC §12): it is given as the script's last argument, the
// word "new", and otherwise "keep".
type setupInput struct {
	Zone, AdminKey, SSHKey, Temp, SHA256 string
	NewKey                               bool
}

// The words of the script's last argument.
const (
	keyKeep = "keep"
	keyNew  = "new"
)

// setupArgs returns the script's arguments in order, each checked against
// the alphabet the script checks again: none is empty, none begins with
// anything but a letter, a digit or (the path) a slash, and none holds a
// character a shell gives a meaning to. The files go as standard base64; the
// last argument is "keep" or "new".
func setupArgs(in setupInput) ([]string, error) {
	mode := keyKeep
	if in.NewKey {
		mode = keyNew
	}
	args := []string{
		in.Zone, in.AdminKey, in.SSHKey, in.Temp, in.SHA256,
		base64.StdEncoding.EncodeToString([]byte(redUnit)),
		base64.StdEncoding.EncodeToString([]byte(firewallUnit)),
		base64.StdEncoding.EncodeToString([]byte(firewallRules)),
		mode,
	}
	alphabets := []string{zoneText, b64URL, b64Std, "", hexLower, b64Std, b64Std, b64Std, alnum}
	for i, a := range args {
		if a == "" {
			return nil, errSetupArg
		}
		if i == 3 {
			if _, err := parseTempPath([]byte(a + "\n")); err != nil {
				return nil, errSetupArg
			}
			continue
		}
		if !inAlphabet(a, alphabets[i]) || strings.IndexByte(alnum, a[0]) < 0 {
			return nil, errSetupArg
		}
	}
	if len(in.SHA256) != 64 {
		return nil, errSetupArg
	}
	return args, nil
}

// validLogin reports whether s may be given to ssh as the operator's login:
// 1 to 255 bytes of letters, digits, '.', '_', '-', '@' and ':', not
// beginning with '-', with at most one '@'.
func validLogin(s string) bool {
	return len(s) >= 1 && len(s) <= maxLogin && s[0] != '-' &&
		inAlphabet(s, alnum+"._-@:") && strings.Count(s, "@") <= 1
}

// parsePushHost reads the host the admin will push to: a valid host name or
// an IP address literal without a zone. It returns the canonical text and,
// for an address, the address.
func parsePushHost(s string) (string, netip.Addr, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", netip.Addr{}, false
		}
		a = a.Unmap()
		return a.String(), a, true
	}
	n, err := names.Parse(s)
	if err != nil {
		return "", netip.Addr{}, false
	}
	return n.String(), netip.Addr{}, true
}

// readBinary reads the portal-red to install: a regular file of at most
// MaxBinary bytes.
func readBinary(path string) ([]byte, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > MaxBinary {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxBinary+1))
	if err != nil || len(b) > MaxBinary {
		return nil, false
	}
	return b, true
}

// redInitArgs is `gateway add` as the operator gave it, not yet checked.
type redInitArgs struct {
	name, login, zone, pushHost, binary, sshConfig string
	wait                                           time.Duration
}

// hostSetup is redInitArgs checked.
type hostSetup struct {
	name      string
	zone      names.Name
	login     string
	pushHost  string
	pushAddr  netip.Addr
	sshConfig string
	binary    []byte
	sha256    string
	wait      time.Duration
	// pin is the options that hold the sessions to the host's recorded SSH
	// key (pinOptions); none for gateway add, which records it.
	pin []string
}

// checkInitArgs checks everything the operator typed, before anything
// connects. Each refusal is a fixed line.
func checkInitArgs(a redInitArgs, withFiles bool) (hostSetup, string) {
	zn, err := names.Parse(a.zone)
	if !names.ValidLabel(a.name) || err != nil || len(zn.Labels()) < 2 {
		return hostSetup{}, "refused: the gateway's name or its zone is not valid"
	}
	if !validLogin(a.login) {
		return hostSetup{}, "refused: the login is not one this program gives to ssh (letters, digits and . _ - @ : only, not beginning with -)"
	}
	ph := a.pushHost
	if ph == "" {
		ph = a.login
		if i := strings.LastIndexByte(ph, '@'); i >= 0 {
			ph = ph[i+1:]
		}
	}
	host, addr, ok := parsePushHost(ph)
	if !ok {
		return hostSetup{}, "refused: the push host is not a valid host name or IP address; give it with --push-host"
	}
	s := hostSetup{name: a.name, zone: zn, login: a.login, pushHost: host, pushAddr: addr, wait: a.wait}
	if !withFiles {
		return s, ""
	}
	if a.sshConfig != "" {
		abs, err := filepath.Abs(a.sshConfig)
		st, serr := os.Stat(abs)
		if err != nil || serr != nil || !st.Mode().IsRegular() {
			return hostSetup{}, "refused: the SSH configuration file is not a regular file"
		}
		s.sshConfig = abs
	}
	bin := a.binary
	if bin == "" {
		exe, err := os.Executable()
		if err != nil {
			return hostSetup{}, "refused: the binary to install cannot be found; give it with --binary"
		}
		bin = filepath.Join(filepath.Dir(exe), "portal-red")
	}
	b, ok := readBinary(bin)
	if !ok {
		return hostSetup{}, "refused: the binary to install is missing, is not a regular file, or is larger than 100 MB"
	}
	sum := sha256.Sum256(b)
	s.binary, s.sha256 = b, hex.EncodeToString(sum[:])
	return s, ""
}

// loginArgs is the whole argument list of one of the operator's sessions,
// in order. A configuration file, if given, is for these sessions only; pin
// is more options, which come before "--".
func loginArgs(config string, pin []string, login, command string) []string {
	args := []string{"-T"}
	if config != "" {
		args = append(args, "-F", config)
	}
	args = append(args,
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "PermitLocalCommand=no")
	args = append(args, pin...)
	return append(args, "--", login, command)
}

// pinOptions holds a session to the host key recorded for host in the known
// hosts file at path, whatever the login's host is called: a host that
// shows another key is refused by ssh before anything runs, and ssh writes
// nothing to the file. The options given on the command line come before
// any configuration file's.
func pinOptions(path, host string) []string {
	return []string{
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + path,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "HostKeyAlias=" + host,
		"-o", "HostKeyAlgorithms=" + ssh.KeyAlgoED25519,
		"-o", "UpdateHostKeys=no",
	}
}

// session is what one of the operator's sessions came to.
type session struct {
	out []byte
	// code is the exit status; -1 if the program did not run to its end.
	code int
	// reported is the last line the session wrote to standard error, from
	// the host or from ssh: hostile, shown only through outside.
	reported string
}

// tailWriter keeps the last max bytes written to it.
type tailWriter struct {
	buf []byte
	max int
}

func (w *tailWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if len(w.buf) > w.max {
		w.buf = append(w.buf[:0], w.buf[len(w.buf)-w.max:]...)
	}
	return len(p), nil
}

func (w *tailWriter) lastLine() string {
	lines := strings.Split(strings.TrimRight(string(w.buf), "\r\n\t "), "\n")
	return lines[len(lines)-1]
}

// loginSession runs the SSH program over the operator's login with stdin on
// its standard input, and keeps at most limit+1 bytes of its standard
// output. Prompts for the operator's password or passphrase go to the
// terminal, as ssh does with them. The environment holds PATH, HOME and
// SSH_AUTH_SOCK only.
func (r *runner) loginSession(s hostSetup, command string, stdin io.Reader, limit int, timeout time.Duration) session {
	ctx, cancel := context.WithTimeout(r.ctx, timeout)
	defer cancel()
	prog := r.env.SSH
	if prog == "" {
		prog = DefaultSSH
	}
	cmd := exec.CommandContext(ctx, prog, loginArgs(s.sshConfig, s.pin, s.login, command)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	for _, k := range []string{"HOME", "SSH_AUTH_SOCK"} {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	cmd.Stdin = stdin
	tail := &tailWriter{max: maxReported}
	cmd.Stderr = tail
	cmd.WaitDelay = 2 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return session{code: -1}
	}
	if err := cmd.Start(); err != nil {
		return session{code: -1}
	}
	out, _ := io.ReadAll(io.LimitReader(stdout, int64(limit)+1))
	if len(out) > limit {
		cancel()
	}
	werr := cmd.Wait()
	res := session{out: out, reported: tail.lastLine()}
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		res.code = -1
	case werr == nil:
		res.code = 0
	case errors.As(werr, &ee):
		res.code = ee.ExitCode()
	default:
		res.code = -1
	}
	return res
}

// failHost prints a fixed line, and what the host or ssh last reported.
func (r *runner) failHost(text string, s session) int {
	r.fail(text)
	if s.reported != "" {
		fmt.Fprintln(r.env.Stderr, "portalgun: the session's last line: "+outside(s.reported))
	}
	return exitFail
}

// setupFailure is the fixed line for an exit status of the setup session.
func setupFailure(code int) string {
	const tail = "; nothing is recorded"
	switch code {
	case -1:
		return "the setup session did not finish in time or could not be run" + tail
	case 255:
		return "the host could not be reached over the login given" + tail
	case 1:
		return "sudo on the host did not run the setup script; it must run without asking for a password (sudo -n)" + tail
	case setupBadArgs:
		return "the host's setup script refused its arguments" + tail
	case setupMissing:
		return "the host lacks a program the setup needs (nft, where it cannot be installed with apt-get, or systemd)" + tail
	case setupHash:
		return "the binary on the host is not the one sent: its SHA-256 differs" + tail
	case setupConflict:
		return "the host was set up for another zone or admin key" + tail
	case setupVerify:
		return "the service units or the firewall rules did not pass the host's own verification" + tail
	case setupHostKey:
		return "the host has no Ed25519 SSH host key" + tail
	}
	return "the setup script failed on the host" + tail
}

// sshKeyPair is the admin's SSH key for pushes: the private key in
// OpenSSH's format, and the base64 of the public key.
type sshKeyPair struct {
	private []byte
	public  string
	fresh   bool
}

func newSSHKey() (sshKeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return sshKeyPair{}, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return sshKeyPair{}, err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return sshKeyPair{}, err
	}
	return sshKeyPair{private: pem.EncodeToMemory(block), public: base64.StdEncoding.EncodeToString(sp.Marshal()), fresh: true}, nil
}

func loadSSHKey(private []byte) (sshKeyPair, error) {
	s, err := ssh.ParsePrivateKey(private)
	if err != nil || s.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return sshKeyPair{}, errors.New("not an Ed25519 key")
	}
	return sshKeyPair{private: private, public: base64.StdEncoding.EncodeToString(s.PublicKey().Marshal())}, nil
}

// knownHosts returns the known hosts file with every line for host replaced
// by one line for key. The file is the admin's own.
func knownHosts(old []byte, host string, key ssh.PublicKey) []byte {
	var out bytes.Buffer
	for _, l := range strings.Split(string(old), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] == host {
			continue
		}
		out.WriteString(l + "\n")
	}
	out.WriteString(host + " " + string(ssh.MarshalAuthorizedKey(key)))
	return out.Bytes()
}

// zoneSigned looks up the zone's name servers and DS records, and refuses a
// zone that is not signed. The text is the fixed line of a failure.
func (r *runner) zoneSigned(zn names.Name) (ns, ds []string, text string) {
	servers, err := r.env.Resolver.NameServers(r.ctx, zn)
	if err != nil || len(servers) == 0 {
		return nil, nil, "the zone's name servers could not be looked up; the gateway is not recorded"
	}
	ds, err = r.env.Resolver.DS(r.ctx, zn)
	if err != nil {
		return nil, nil, "the zone's DS records could not be looked up; the gateway is not recorded"
	}
	if len(ds) == 0 {
		return nil, nil, "the zone is not signed (it has no DS record); the gateway is not recorded"
	}
	ns = make([]string, len(servers))
	for i, n := range servers {
		ns[i] = n.String()
	}
	return ns, ds, ""
}

// checkRedSlot refuses, before anything connects, a red that is recorded
// for another zone, or a new red whose zone meets another red's. It reports
// whether the red is recorded.
func (r *runner) checkRedSlot(name string, zn names.Name) (recorded bool, text string) {
	reds, err := r.reg.ListReds()
	if err != nil {
		return false, "the registry failed (storage)"
	}
	for _, red := range reds {
		if red.Name == name {
			if red.Zone != zn.String() {
				return true, "refused: this gateway is recorded for another zone"
			}
			recorded = true
			continue
		}
		o, err := names.Parse(red.Zone)
		if err != nil {
			return false, "the registry failed (storage)"
		}
		_, under := zn.Below(o)
		_, above := o.Below(zn)
		if zn == o || under || above {
			return false, "refused: a zone may not equal, lie under or lie above another gateway's zone"
		}
	}
	return recorded, ""
}

// redInitHost is `gateway add` without --prepared: it prepares the public host
// over the operator's own login and records it (SPEC §4, §9).
func (r *runner) redInitHost(a redInitArgs) int {
	// 1. What the operator typed, the signing key, and the zone's DNS.
	s, why := checkInitArgs(a, true)
	if why != "" {
		return r.fail(why)
	}
	recorded, why := r.checkRedSlot(s.name, s.zone)
	if why != "" {
		return r.fail(why)
	}
	signer, err := r.loadSigner()
	if err != nil {
		return r.fail(err.Error())
	}
	ns, ds, why := r.zoneSigned(s.zone)
	if why != "" {
		return r.fail(why)
	}
	r.say("the zone %s is signed: %d name servers and %d DS records", s.zone, len(ns), len(ds))

	// 2. The SSH key the admin pushes with. A red that is recorded gets a
	// new one; the first red, too. Another red shares the one there is.
	keys, err := r.dir.Sub(keysDir)
	if err != nil {
		return r.fail("the SSH key cannot be made or kept")
	}
	var key sshKeyPair
	old, rerr := keys.Read(sshKeyFile, maxKeyFile)
	switch {
	case rerr == nil && !recorded:
		if key, err = loadSSHKey(old); err != nil {
			return r.fail("the SSH key file cannot be read or is not an Ed25519 key")
		}
	case rerr == nil || errors.Is(rerr, fs.ErrNotExist):
		if key, err = newSSHKey(); err != nil {
			return r.fail("the SSH key cannot be made or kept")
		}
		if err := keys.Write(sshKeyNewFile, key.private); err != nil {
			return r.fail("the SSH key cannot be made or kept")
		}
	default:
		return r.fail("the SSH key file cannot be read or is not an Ed25519 key")
	}
	if key.fresh {
		r.say("made a new SSH key for the pushes; it is kept once the host has taken it")
	} else {
		r.say("the pushes use the SSH key the admin already has")
	}

	// 3. The binary, over the operator's login.
	cp := r.loginSession(s, copyCommand, bytes.NewReader(s.binary), maxTempAnswer, copyLimit)
	if cp.code != 0 {
		return r.failHost("the binary could not be copied over the login given; nothing is recorded", cp)
	}
	temp, err := parseTempPath(cp.out)
	if err != nil {
		return r.fail(err.Error() + "; nothing is recorded")
	}
	r.say("copied portal-red to the host; its SHA-256 is %s", s.sha256)

	// 4. The setup script, as root. A red that is recorded gets a new tunnel
	// key too (SPEC §12), which is recorded below in place of the old.
	args, err := setupArgs(setupInput{
		Zone: s.zone.String(), AdminKey: signer.Public().String(), SSHKey: key.public,
		Temp: temp, SHA256: s.sha256, NewKey: recorded,
	})
	if err != nil {
		return r.fail(err.Error() + "; nothing is recorded")
	}
	command := rootCommand + " " + strings.Join(args, " ")
	st := r.loginSession(s, command, strings.NewReader(hostScript(setupScript)), maxHostAnswer, setupLimit)
	if st.code != 0 {
		return r.failHost(setupFailure(st.code), st)
	}
	r.say("the host is set up: its accounts, portal-red, the locked account, the service and the firewall")

	// 5. What the host answered: its tunnel key and its SSH host key.
	ans, err := parseHostAnswer(st.out)
	if err != nil {
		return r.fail(err.Error() + "; nothing is recorded")
	}
	tunnelKey, hostKey := ans.tunnelKey, ans.hostKey
	if key.fresh {
		if keys.Write(sshKeyFile, key.private) != nil || keys.Remove(sshKeyNewFile) != nil {
			return r.fail("the new SSH key could not be kept; it is in keys/ssh.new; nothing is recorded")
		}
	}
	oldHosts, err := r.dir.Read(knownHostsFile, maxKnownHosts)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return r.fail("the known hosts file cannot be read; nothing is recorded")
	}
	if err := r.dir.Write(knownHostsFile, knownHosts(oldHosts, s.pushHost, hostKey)); err != nil {
		return r.fail("the known hosts file cannot be written; nothing is recorded")
	}
	r.say("the host's SSH key, recorded for %s: %s", s.pushHost, ssh.FingerprintSHA256(hostKey))
	r.say("compare it with what the host's console shows for: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")
	r.sayDNS(s, ans.ufwDNSClosed)

	// 6. The record, and the first push through the locked account.
	dest := pushAccount + "@" + s.pushHost
	if recorded {
		err = r.reg.ReplaceRedHost(s.name, dest, tunnelKey.String())
	} else {
		err = r.reg.AddSignedRed(s.name, s.zone.String(), dest, tunnelKey.String(), ns, ds, r.now())
	}
	if err != nil {
		return r.regErr(err)
	}
	r.logAction("gateway add " + s.name)
	code := r.signAndPush(s.name)
	if code == exitFail {
		return code
	}

	// 7. The zone's two records.
	if r.waitForRecords(s) != exitOK {
		return exitPending
	}
	if code == exitOK {
		r.sayGatewayNext(s.name)
	}
	return code
}

// sayDNS tells the operator what red needs on the host before a wildcard can
// get a certificate: the one address it answers DNS on, which gateway add does
// not choose, since the address the admin pushes to need not be one the host
// can bind; and, when the host's ufw does not plainly allow port 53, that it
// must.
func (r *runner) sayDNS(s hostSetup, ufwClosed bool) {
	addr := "<the public host's address>"
	switch {
	case s.pushAddr.Is4():
		addr = s.pushAddr.String()
	case s.pushAddr.Is6():
		addr = "[" + s.pushAddr.String() + "]"
	}
	r.say("for wildcards, the gateway answers DNS on port 53 of one address it is given, the host's own address that tunnel.%s leads to, and on none until then:", s.zone)
	r.say("on the host, put the line PORTAL_RED_DNS=%s:53 in %s, then: systemctl restart portal-red", addr, hostDNSConfPath)
	if ufwClosed {
		r.say("the host's ufw is active and does not plainly allow port 53 over UDP and TCP: allow it there (ufw allow 53), or wildcards get no certificates")
	}
}

// zoneRecordsMissing returns what is not right yet of the zone's two
// records, as fixed lines.
func (r *runner) zoneRecordsMissing(zn names.Name) []string {
	var missing []string
	tn, err := names.Parse("tunnel." + zn.String())
	if err != nil {
		missing = append(missing, "the tunnel's name has no address record")
	} else if addrs, err := r.env.Resolver.Addresses(r.ctx, tn); err != nil || len(addrs) == 0 {
		missing = append(missing, "tunnel."+zn.String()+" has no address record")
	}
	if recs, err := r.env.Resolver.CAA(r.ctx, zn); err != nil || !forbidsAll(recs) {
		missing = append(missing, "the zone's CAA records are not the single record that forbids all issuance")
	}
	return missing
}

// waitForRecords prints the zone's two records and looks them up, again
// every recordsEvery for up to s.wait, until they are right (SPEC §9: "waits
// until the records answer").
func (r *runner) waitForRecords(s hostSetup) int {
	z := s.zone.String()
	r.say("Add these two records to the zone %s:", z)
	switch {
	case s.pushAddr.Is4():
		r.say("tunnel.%s. A %s", z, s.pushAddr)
	case s.pushAddr.Is6():
		r.say("tunnel.%s. AAAA %s", z, s.pushAddr)
	default:
		r.say("tunnel.%s. A/AAAA <the public host's address>", z)
	}
	r.say("%s. CAA 0 issue \";\"", z)
	looks := 1 + int(s.wait/recordsEvery)
	for i := 1; ; i++ {
		missing := r.zoneRecordsMissing(s.zone)
		if len(missing) == 0 {
			r.say("the zone's two records answer")
			return exitOK
		}
		if i >= looks {
			for _, m := range missing {
				r.say("not right yet: %s", m)
			}
			r.say("`portalgun check` will keep saying so until they are right")
			return exitPending
		}
		r.say("the records are not right yet (%s); looking again in 30 seconds", strings.Join(missing, "; "))
		if r.waitFor(recordsEvery) != nil {
			r.say("`portalgun check` will keep saying so until they are right")
			return exitPending
		}
	}
}

// waitFor waits for d, or until the run is stopped.
func (r *runner) waitFor(d time.Duration) error {
	if r.env.Wait != nil {
		return r.env.Wait(r.ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-r.ctx.Done():
		return r.ctx.Err()
	}
}

// showSetup prints, for --show, the commands gateway add would run on the host
// and every file it would install, exactly.
func showSetup(w io.Writer, zone string) {
	section := func(title, body string) {
		fmt.Fprintf(w, "==== %s ====\n%s", title, body)
		if !strings.HasSuffix(body, "\n") {
			io.WriteString(w, "\n")
		}
	}
	section("the copy of portal-red: the remote command, with the binary on its standard input", copyCommand+"\n")
	section("the setup: the remote command, with the script below on its standard input",
		rootCommand+" "+zone+" <the admin's public key> <the base64 of the new SSH public key> "+
			"<the temporary file the copy printed> <portal-red's SHA-256> "+
			"<the base64 of "+hostUnitPath+"> <the base64 of "+hostFirewallUnitPath+"> <the base64 of "+hostFirewallPath+"> "+
			"<keep for a gateway not yet recorded; new for one recorded, to replace its tunnel key>\n")
	section("the setup script, run as root, after the functions it shares", hostScript(setupScript))
	section(hostUnitPath, redUnit)
	section(hostFirewallUnitPath, firewallUnit)
	section(hostFirewallPath, firewallRules)
	section(hostAuthorizedKeys, hostForcedCommand+" ssh-ed25519 <the base64 of the new SSH public key>\n")
}
