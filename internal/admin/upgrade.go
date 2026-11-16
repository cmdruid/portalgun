package admin

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
)

// The script `gateway upgrade` runs on a public host, after the functions it
// shares with gateway add's (hostScript). It is constant: what varies reaches
// it as arguments held to the alphabets setupArgs checks.
//
//go:embed host/upgrade.sh
var upgradeScript string

// upgradeLimit is how long the upgrade session may take: the restart and
// the service's answer, twice if the old binary has to be put back.
const upgradeLimit = 10 * time.Minute

// The exit statuses of the upgrade script that are its own; 10 to 13 are
// the setup script's.
const (
	upgradeNotPrepared = 16
	upgradeDiffers     = 17
	upgradeRolledBack  = 18
	upgradeDown        = 20
	upgradeState       = 21
)

// maxDownMs is the longest time the upgrade script may report the service
// down: no longer than the session may last.
const maxDownMs = int64(upgradeLimit / time.Millisecond)

// errUpgradeAnswer refuses an answer of the upgrade script. It is a fixed
// text.
var errUpgradeAnswer = errors.New("the host's answer to the upgrade is not in its one accepted form")

// differsWords maps each word the upgrade script names a differing file by
// to the file.
func differsWords() map[string]string {
	return map[string]string{
		"service":          hostUnitPath,
		"firewall-service": hostFirewallUnitPath,
		"firewall-rules":   hostFirewallPath,
	}
}

// upgradeAnswer is what the upgrade script printed when it was done.
type upgradeAnswer struct {
	oldSHA256 string
	tunnelKey signed.PublicKey
	downMs    int64
}

// parseUpgradeAnswer reads exactly the three lines "old-sha256 <64 lower
// hex>", "tunnel-key <key>" and "down-ms <number>". The input is hostile and
// never repeated.
func parseUpgradeAnswer(out []byte) (upgradeAnswer, error) {
	if len(out) > maxHostAnswer {
		return upgradeAnswer{}, errUpgradeAnswer
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) != 4 || lines[3] != "" {
		return upgradeAnswer{}, errUpgradeAnswer
	}
	old, ok := strings.CutPrefix(lines[0], "old-sha256 ")
	if !ok || len(old) != 64 || !inAlphabet(old, hexLower) {
		return upgradeAnswer{}, errUpgradeAnswer
	}
	tk, ok := strings.CutPrefix(lines[1], "tunnel-key ")
	if !ok {
		return upgradeAnswer{}, errUpgradeAnswer
	}
	key, err := signed.ParsePublicKey(signed.Ed25519, tk)
	if err != nil || key.String() != tk {
		return upgradeAnswer{}, errUpgradeAnswer
	}
	ms, ok := strings.CutPrefix(lines[2], "down-ms ")
	if !ok || ms == "" || len(ms) > 12 || !inAlphabet(ms, "0123456789") || (len(ms) > 1 && ms[0] == '0') {
		return upgradeAnswer{}, errUpgradeAnswer
	}
	n, err := strconv.ParseInt(ms, 10, 64)
	if err != nil || n > maxDownMs {
		return upgradeAnswer{}, errUpgradeAnswer
	}
	return upgradeAnswer{oldSHA256: old, tunnelKey: key, downMs: n}, nil
}

// parseDiffers reads what the upgrade script printed when a file differs:
// one line "differs <word>" for each, at least one, in the script's order,
// none twice. It returns the files' paths. The input is hostile and never
// repeated.
func parseDiffers(out []byte) ([]string, error) {
	if len(out) > maxHostAnswer {
		return nil, errUpgradeAnswer
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) < 2 || len(lines) > 4 || lines[len(lines)-1] != "" {
		return nil, errUpgradeAnswer
	}
	words := differsWords()
	order := []string{"service", "firewall-service", "firewall-rules"}
	var paths []string
	next := 0
	for _, l := range lines[:len(lines)-1] {
		w, ok := strings.CutPrefix(l, "differs ")
		if !ok {
			return nil, errUpgradeAnswer
		}
		i := next
		for i < len(order) && order[i] != w {
			i++
		}
		if i == len(order) {
			return nil, errUpgradeAnswer
		}
		paths = append(paths, words[w])
		next = i + 1
	}
	return paths, nil
}

// upgradeArgs returns the upgrade script's arguments in order. They are
// values gateway add's script takes too, and are held to the same alphabets by
// the same checks.
func upgradeArgs(zone, adminKey, temp, sum string) ([]string, error) {
	all, err := setupArgs(setupInput{Zone: zone, AdminKey: adminKey, SSHKey: "unused", Temp: temp, SHA256: sum})
	if err != nil {
		return nil, err
	}
	return []string{all[0], all[1], all[3], all[4], all[5], all[6], all[7]}, nil
}

// upgradeFailure is the fixed line for an exit status of the upgrade
// session.
func upgradeFailure(code int) string {
	const unchanged = "; nothing was changed"
	switch code {
	case -1:
		return "the upgrade session did not finish in time or could not be run; what it changed on the host is not known"
	case 255:
		return "the session with the host failed: it could not be reached over the login given, its SSH key is not the one recorded, or the connection was lost, and then what the script changed is not known"
	case 1:
		return "sudo on the host did not run the upgrade script; it must run without asking for a password (sudo -n)" + unchanged
	case setupBadArgs:
		return "the host's upgrade script refused its arguments" + unchanged
	case setupMissing:
		return "the host lacks a program the upgrade needs" + unchanged
	case setupHash:
		return "the binary on the host is not the one sent: its SHA-256 differs" + unchanged
	case setupConflict:
		return "the gateway's state on the host belongs to another zone or admin key" + unchanged
	case upgradeNotPrepared:
		return "refused: the host was not prepared by `gateway add`" + unchanged
	case upgradeState:
		return "the new portal-red could not read the gateway's state on the host" + unchanged
	case upgradeRolledBack:
		return "the new portal-red did not answer after the restart; the old one is back in its place and answers; the upgrade failed"
	case upgradeDown:
		return "the new portal-red did not answer after the restart, and the old one, put back in its place, did not answer either: the gateway is down"
	}
	return "the upgrade script failed on the host; what it changed is not known"
}

// redUpgradeArgs is `gateway upgrade` as the operator gave it, not yet checked.
type redUpgradeArgs struct {
	name, login, binary, sshConfig string
}

// upgradeTarget finds what `gateway upgrade` needs of a recorded red: the red,
// the host its locked account is on, and the SSH key recorded for that
// host. A gateway without them was not prepared by `gateway add`. A status other
// than exitOK is a refusal, already printed.
func (r *runner) upgradeTarget(name string) (registry.Red, string, ssh.PublicKey, int) {
	red, err := r.reg.GetRed(name)
	if err != nil {
		return registry.Red{}, "", nil, r.regErr(err)
	}
	const notPrepared = "refused: this gateway's host was not prepared by `gateway add`: its push destination or its recorded SSH key is missing; nothing was changed"
	h, ok := strings.CutPrefix(red.Destination, pushAccount+"@")
	host, _, valid := parsePushHost(h)
	if !ok || !valid || host != h {
		return registry.Red{}, "", nil, r.fail(notPrepared)
	}
	known, err := r.dir.Read(knownHostsFile, maxKnownHosts)
	if err != nil {
		return registry.Red{}, "", nil, r.fail(notPrepared)
	}
	for _, l := range strings.Split(string(known), "\n") {
		f := strings.Fields(l)
		if len(f) != 3 || f[0] != host {
			continue
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(f[1] + " " + f[2]))
		if err != nil || key.Type() != ssh.KeyAlgoED25519 {
			return registry.Red{}, "", nil, r.fail(notPrepared)
		}
		return red, host, key, exitOK
	}
	return registry.Red{}, "", nil, r.fail(notPrepared)
}

// redUpgrade is `gateway upgrade`: it puts a new portal-red on a host that
// `gateway add` prepared, over the operator's own login, held to the host's recorded
// SSH key, and changes nothing else (SPEC §9).
func (r *runner) redUpgrade(a redUpgradeArgs) int {
	// 1. The red, its host and that host's key; what the operator typed.
	red, host, hostKey, code := r.upgradeTarget(a.name)
	if code != exitOK {
		return code
	}
	s, why := checkInitArgs(redInitArgs{name: red.Name, login: a.login, zone: red.Zone, pushHost: host,
		binary: a.binary, sshConfig: a.sshConfig}, true)
	if why != "" {
		return r.fail(why)
	}
	s.pin = pinOptions(filepath.Join(r.dir.Path(), knownHostsFile), host)
	signer, err := r.loadSigner()
	if err != nil {
		return r.fail(err.Error())
	}
	// A grant that needs format 2 is left out by an older portal-red: say
	// so before anything is copied (the binary's version is not known here,
	// and a newer one is fine).
	if err := r.warnRollback(red.Name); err != nil {
		return r.regErr(err)
	}
	r.say("the host's SSH key must be the one recorded for %s: %s", host, ssh.FingerprintSHA256(hostKey))

	// 2. The binary, over the operator's login.
	cp := r.loginSession(s, copyCommand, bytes.NewReader(s.binary), maxTempAnswer, copyLimit)
	if cp.code != 0 {
		return r.failHost("the binary could not be copied over the login given, or the host's SSH key is not the one recorded; nothing was changed", cp)
	}
	temp, err := parseTempPath(cp.out)
	if err != nil {
		return r.fail(err.Error() + "; nothing was changed")
	}
	r.say("copied the new portal-red to the host; its SHA-256 is %s", s.sha256)

	// 3. The upgrade script, as root.
	args, err := upgradeArgs(s.zone.String(), signer.Public().String(), temp, s.sha256)
	if err != nil {
		return r.fail(err.Error() + "; nothing was changed")
	}
	command := rootCommand + " " + strings.Join(args, " ")
	st := r.loginSession(s, command, strings.NewReader(hostScript(upgradeScript)), maxHostAnswer, upgradeLimit)
	switch st.code {
	case 0:
	case upgradeDiffers:
		paths, err := parseDiffers(st.out)
		if err != nil {
			return r.fail(err.Error() + "; nothing was changed")
		}
		for _, p := range paths {
			r.say("differs from what this version installs: %s", p)
		}
		return r.fail("refused: the host's units or firewall rules are not the ones this version needs; `gateway add` must be run again, which also replaces the tunnel key and the SSH key; nothing was changed")
	default:
		return r.failHost(upgradeFailure(st.code), st)
	}

	// 4. What the host answered.
	ans, err := parseUpgradeAnswer(st.out)
	if err != nil {
		return r.fail(err.Error() + "; the new portal-red may be in place")
	}
	r.logAction("gateway upgrade " + red.Name)
	r.say("the old portal-red's SHA-256 was %s", ans.oldSHA256)
	r.say("the new portal-red's SHA-256 is %s", s.sha256)
	r.say("the service was restarted and answered through the locked account %d ms after the restart was asked for; it was down for at most that long", ans.downMs)
	if ans.tunnelKey.String() != red.TunnelKey {
		return r.fail("the gateway's state on the host holds a tunnel key other than the one the registry records; the new portal-red is in place; the machines will not take this gateway until `gateway add` is run again")
	}
	r.say("the gateway's state holds the tunnel key the registry records; the machines reconnect by themselves")
	return exitOK
}

// showUpgrade prints, for --show, the commands gateway upgrade would run on the
// host and the files it would compare, exactly.
func showUpgrade(w io.Writer) {
	section := func(title, body string) {
		fmt.Fprintf(w, "==== %s ====\n%s", title, body)
		if !strings.HasSuffix(body, "\n") {
			io.WriteString(w, "\n")
		}
	}
	section("the options both sessions have besides gateway add's: the host's SSH key must be the one recorded",
		strings.Join(pinOptions("<the admin directory>/"+knownHostsFile, "<the push host>"), " ")+"\n")
	section("the copy of portal-red: the remote command, with the binary on its standard input", copyCommand+"\n")
	section("the upgrade: the remote command, with the script below on its standard input",
		rootCommand+" <the gateway's zone> <the admin's public key> "+
			"<the temporary file the copy printed> <portal-red's SHA-256> "+
			"<the base64 of "+hostUnitPath+"> <the base64 of "+hostFirewallUnitPath+"> <the base64 of "+hostFirewallPath+">\n")
	section("the upgrade script, run as root, after the functions it shares", hostScript(upgradeScript))
	section("compared with the host's, not written: "+hostUnitPath, redUnit)
	section("compared with the host's, not written: "+hostFirewallUnitPath, firewallUnit)
	section("compared with the host's, not written: "+hostFirewallPath, firewallRules)
}
