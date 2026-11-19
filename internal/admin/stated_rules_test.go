package admin

import (
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/pairing"
)

// unitDirectives reads the directives of a systemd unit file as lines of
// "Key=value" in the order written, comments and section headers left out.
func unitDirectives(unit string) map[string][]string {
	out := map[string][]string{}
	for _, l := range strings.Split(unit, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "[") {
			continue
		}
		k, v, _ := strings.Cut(l, "=")
		out[k] = append(out[k], v)
	}
	return out
}

// Proves SPEC §9 "accounts and confinement": the red unit runs as portal-red, never root, bounded to the capability for binding low ports, with no new privileges, a read-only view of the system, and write access to its state and spool alone.
func TestRedUnitConfinement(t *testing.T) {
	d := unitDirectives(redUnit)
	one := func(k string) string {
		t.Helper()
		if len(d[k]) != 1 {
			t.Fatalf("%s is set %d times; want once", k, len(d[k]))
		}
		return d[k][0]
	}
	if one("User") != "portal-red" || one("Group") != "portal-red" {
		t.Errorf("runs as %s:%s", one("User"), one("Group"))
	}
	if one("CapabilityBoundingSet") != "CAP_NET_BIND_SERVICE" {
		t.Errorf("capability bound %q", one("CapabilityBoundingSet"))
	}
	if one("AmbientCapabilities") != "CAP_NET_BIND_SERVICE" {
		t.Errorf("ambient capabilities %q", one("AmbientCapabilities"))
	}
	if one("NoNewPrivileges") != "yes" {
		t.Error("NoNewPrivileges is not yes")
	}
	if one("ProtectSystem") != "strict" {
		t.Error("ProtectSystem is not strict")
	}
	if one("ProtectHome") != "yes" {
		t.Error("ProtectHome is not yes")
	}
	if got := one("ReadWritePaths"); got != "/var/lib/portal-red /var/spool/portal-red" {
		t.Errorf("ReadWritePaths %q; want red's state and spool alone", got)
	}
	for _, k := range []string{"InaccessiblePaths", "BindPaths", "ExecPaths"} {
		if len(d[k]) != 0 {
			t.Errorf("%s is set", k)
		}
	}
	// Proves SPEC §11 ("Proposed for phase P"): red's unit bounds the process's memory at 1 GB, its threads and its descriptors, and starts red again, without end, after any stop not asked for, an out-of-memory kill included (P-C15).
	for k, want := range map[string]string{
		"MemoryMax":             "1G",
		"TasksMax":              "256",
		"LimitNOFILE":           "8192",
		"Restart":               "always",
		"RestartSec":            "5",
		"StartLimitIntervalSec": "0",
	} {
		if got := one(k); got != want {
			t.Errorf("%s=%q; want %q", k, got, want)
		}
	}
}

// Proves SPEC §9 "accounts and confinement": the set-up script makes red's state directory private to red's account (0700, owned by portal-red), so that the locked account cannot read red's tunnel key.
func TestSetupMakesStatePrivate(t *testing.T) {
	const own = "chown portal-red:portal-red /var/lib/portal-red\n\tchmod 0700 /var/lib/portal-red\n"
	if !strings.Contains(setupScript, own) {
		t.Fatal("the script does not make /var/lib/portal-red owned by portal-red with mode 0700")
	}
	// No other line of the script loosens it.
	for _, l := range strings.Split(setupScript, "\n") {
		if strings.Contains(l, "/var/lib/portal-red") && (strings.Contains(l, "chmod 07") && !strings.Contains(l, "chmod 0700")) {
			t.Errorf("a line loosens the state directory: %q", l)
		}
	}
}

// Proves SPEC §5 "Names": a name typed to a command must already be in lower case; one with a capital is refused with a fixed line that does not repeat it.
func TestCapitalsInTypedNamesRefused(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	pair, _ := f.pairString()
	prep := f.red.pub.String()
	rows := []struct {
		args []string
		line string
	}{
		{[]string{"open", "b1", "80", "--open", "--name", "App"},
			"portalgun: refused: registry: invalid: a name must be valid and in canonical form\n"},
		{[]string{"open", "b1", "80", "--open", "--name", "app.Wild"},
			"portalgun: refused: registry: invalid: a name must be valid and in canonical form\n"},
		{[]string{"gateway", "add", "Rcap", testDest, "--zone", testZone, "--prepared", prep},
			"portalgun: refused: the gateway's name or its zone is not valid\n"},
		{[]string{"gateway", "add", "r2", testDest, "--zone", "Other.test", "--prepared", prep},
			"portalgun: refused: the gateway's name or its zone is not valid\n"},
		{[]string{"gateway", "add", "Rcap", testDest, "--zone", "other.test", "--by-hand"},
			"portalgun: refused: the gateway's name or its zone is not valid\n"},
	}
	for _, r := range rows {
		got := f.run(r.args...)
		if got.code != 1 || got.out != "" || got.err != r.line {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit 1 and %q", r.args[:3], got.code, got.out, got.err, r.line)
		}
		for _, a := range r.args {
			if a != strings.ToLower(a) && (strings.Contains(got.all(), a) || strings.Contains(strings.ToLower(got.all()), strings.ToLower(a))) {
				t.Errorf("%v: the refusal repeats %q", r.args[:3], a)
			}
		}
	}
	if got := f.machineAdd("Bcap", pair); got.code != 1 || got.out != "" ||
		got.err != "portalgun: refused: registry: invalid: a machine's name is one label in canonical form\n" {
		t.Errorf("machine add Bcap: exit %d, stdout %q, stderr %q", got.code, got.out, got.err)
	}
	// The same commands with the names in lower case are not refused for it.
	if got := f.run("open", "b1", "80", "--open", "--name", "app"); got.code != 0 {
		t.Errorf("the lower-case name: exit %d %q", got.code, got.err)
	}
}

// Proves SPEC §4 "Pairing": replacing a machine's key is pairing again (machine rm, then machine add); after the push the file red holds carries only the new key, and red refuses the old one (the tunnel half is TestReplacedKeyStopsWorkingAtThePush in internal/red).
func TestRePairedKeyReachesRedAndTheOldOneIsGone(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	oldKey := f.addBlue("b1")
	if g := f.red.open(f.adminKey).Grants; len(g) != 1 || g[0].Grant.PortalKey != oldKey.String() {
		t.Fatalf("red does not hold the first key: %+v", g)
	}

	text, _ := f.pairString()
	np, err := pairing.ParsePair(text)
	if err != nil {
		t.Fatal(err)
	}
	f.must(0, "machine", "rm", "b1")
	f.mustMachineAdd(0, "b1", text)

	grants := f.red.open(f.adminKey).Grants
	if len(grants) != 1 {
		t.Fatalf("red holds %d grants", len(grants))
	}
	if got := grants[0].Grant.PortalKey; got != np.PortalKey {
		t.Fatalf("red's grant carries %q; want the new key", got)
	}
	if grants[0].Grant.PortalKey == oldKey.String() {
		t.Error("the file red holds still carries the old key")
	}
}
