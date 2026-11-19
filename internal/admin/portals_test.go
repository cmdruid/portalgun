package admin

import (
	"slices"
	"strings"
	"testing"
)

// lastLines returns the last n lines of out.
func lastLines(out string, n int) []string {
	ls := lines(out)
	if len(ls) < n {
		return ls
	}
	return ls[len(ls)-n:]
}

// Proves SPEC §9 ("Proposed for phase L"): with no command, an unknown command, or `help`, the usage shows the commands in three groups, one line each, without flags; `help` prints to standard output and exits 0, and a usage error prints to standard error and exits 2 (L-1, L-16).
func TestUsageIsGrouped(t *testing.T) {
	f := newFixture(t)
	for _, args := range [][]string{{}, {"frobnicate"}, {"help", "frobnicate"}, {"help", "open", "x", "y"}} {
		r := f.run(args...)
		if r.code != exitUsage || r.out != "" || !strings.Contains(r.err, "set-up, once\n") {
			t.Errorf("%v: %d %q %q", args, r.code, r.out, r.err)
		}
	}
	r := f.run("help")
	if r.code != exitOK || r.err != "" || r.out != groupedUsage() {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	for _, group := range []string{"set-up, once\n", "every day\n", "upkeep\n"} {
		if !strings.Contains(r.out, "\n"+group) {
			t.Errorf("no group %q in %q", group, r.out)
		}
	}
	for _, l := range strings.Split(r.out, "\n") {
		if strings.HasPrefix(l, "  ") && strings.Contains(l, "[--") {
			t.Errorf("a group line holds flags: %q", l)
		}
	}
	// help <command> shows that command's full forms, on standard output.
	r = f.run("help", "open")
	if r.code != exitOK || r.err != "" || r.out != "usage: portalgun <command>\n"+
		"  open <machine> <socket path | port> [--open | --restricted]\n"+
		"      [--name <label>[.<wildcard label>]] [--route <METHODS>:<path>] [--max-body <bytes>]\n"+
		"  open <machine> <socket path | port> --open --wildcard <label>\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	r = f.run("help", "gateway", "add")
	if r.code != exitOK || !strings.Contains(r.out, "--by-hand | --prepared <tunnel key>") || strings.Contains(r.out, "gateway rm") {
		t.Fatalf("%d %q", r.code, r.out)
	}
	if r = f.run("help", "gateway"); !strings.Contains(r.out, "gateway rm <gateway>") || !strings.Contains(r.out, "gateway upgrade") {
		t.Fatalf("%q", r.out)
	}
	// A command's own usage error shows its full forms, on standard error.
	r = f.run("close")
	if r.code != exitUsage || r.out != "" || !strings.Contains(r.err, "close <portal>") || strings.Contains(r.err, "set-up, once") {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	r = f.run("machine", "wildcard")
	if r.code != exitUsage || !strings.Contains(r.err, "machine wildcard <machine> --label <label>") {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the old command words are removed outright: each is an unknown command or flag, with no alias (L-15).
func TestOldWordsAreUnknown(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	for _, args := range [][]string{
		{"red", "list"},
		{"blue", "list"},
		{"name", "list"},
		{"name", "add", "x.example.test", "--blue", "b1", "--mode", "open", "--port", "80"},
		{"request", "list"},
		{"gateway", "init", "r2", testDest},
		{"machine", "wildcard-account", "b1"},
		{"open", "b1", "80", "--name", "x", "--port", "80"},
		{"open", "b1", "80", "--name", "x", "--socket", "app"},
		{"open", "b1", "80", "--name", "x", "--mode", "link"},
		{"machine", "add", "b9", "--red", "r1"},
		// Proves SPEC §9 ("Proposed for phase P"): the pairing string and the account line are never arguments; an argument in their place is a usage error (D-2a).
		{"machine", "add", "b9", "--gateway", "r1", "--pair", "x"},
		{"machine", "add", "b9", "--gateway", "r1", "x"},
		{"machine", "issuer-account", "b1", "x"},
	} {
		r := f.run(args...)
		if r.code != exitUsage || r.out != "" {
			t.Errorf("%v: %d %q %q", args, r.code, r.out, r.err)
		}
	}
	if l := f.must(0, "list").out; l != "" {
		t.Fatalf("%q", l)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): `machine wildcard` builds the name *.<label>.<zone> from the zone of the machine's gateway, and refuses a machine that is not registered (L-2).
func TestMachineWildcardBuildsTheName(t *testing.T) {
	f := wildFixture(t)
	r := f.must(0, "machine", "wildcard", "b2", "--label", "shops")
	if !strings.Contains(r.out, "*.shops.example.test. A/AAAA") {
		t.Fatalf("%q", r.out)
	}
	if l := f.must(0, "list").out; !strings.Contains(l, "*.shops.example.test b2 wildcard - - - pending - keys 0 links 0\n") {
		t.Fatalf("%q", l)
	}
	if r := f.run("machine", "wildcard", "nosuch", "--label", "x"); r.code != exitFail || r.err != "portalgun: refused: no such gateway, machine or portal is registered\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	for _, args := range [][]string{
		{"machine", "wildcard", "b2"},
		{"machine", "wildcard", "--label", "x"},
	} {
		if r := f.run(args...); r.code != exitUsage {
			t.Errorf("%v: %d", args, r.code)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): `open --name <label>` makes <label>.<zone>, the zone that of the machine's gateway, and the zone is never typed, so a name that holds it, or has more than two labels, is refused in fixed words (L-3).
func TestOpenNameIsBuiltFromTheZone(t *testing.T) {
	f := wildFixture(t)
	r := f.must(0, "open", "b1", "8080", "--open", "--name", "shop")
	if !strings.Contains(r.out, "shop.example.test. A/AAAA") {
		t.Fatalf("%q", r.out)
	}
	// Proves SPEC §9 ("Proposed for phase L"): a --name with an empty label is refused in the fixed words.
	for _, name := range []string{"shop.example.test", "a.b.c", "shop.example.test.example.test", "wiki.", ".apps", "."} {
		r := f.run("open", "b1", "8081", "--open", "--name", name)
		if r.code != exitUsage || r.err != "portalgun: "+msgNameShape+"\n" {
			t.Errorf("%s: %d %q", name, r.code, r.err)
		}
	}
	// A wildcard label that is not the machine's wildcard gets the registry's refusal for a name under no wildcard.
	f.must(0, "machine", "wildcard", "b1", "--label", "apps")
	r = f.run("open", "b1", "8082", "--open", "--name", "x.nowild")
	if r.code != exitFail || !strings.Contains(r.err, "a name is exactly one label directly under its gateway's zone") {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): a name under a wildcard is opened on the wildcard's machine (L-4).
func TestOpenMachineUnderAWildcard(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "machine", "wildcard", "b1", "--label", "apps")
	f.must(0, "open", "b1", "80")
	r := f.run("open", "b2", "80", "--name", "x.apps")
	if r.code != exitFail || r.err != "portalgun: "+msgWildcardMachine+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"), N-34: `verify` takes a full name or a prefix of exactly one name; none and more than one are two fixed refusals that do not repeat the input; a short form is answered with the full name on standard error.
func TestVerifyTakesAPrefix(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "open", "b1", "80", "--open", "--name", "alpha")
	f.must(0, "open", "b1", "81", "--open", "--name", "alps")
	f.must(0, "open", "b2", "82", "--open", "--name", "beta")
	for _, row := range []struct {
		arg, err string
	}{
		{"al", "portalgun: " + msgManyMatch + "\n"},
		{"zzz", "portalgun: " + msgNoMatch + "\n"},
	} {
		r := f.run("verify", row.arg)
		if r.code != exitFail || r.err != row.err || r.out != "" {
			t.Errorf("%s: %d %q %q", row.arg, r.code, r.out, r.err)
		}
	}
	// A prefix of exactly one is that one: it is looked up, and stays pending without records.
	r := f.run("verify", "bet")
	if r.code != exitFail || !strings.Contains(r.err, "portal beta.example.test stays pending") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	// An exact name that has a prefix in common with another is that one.
	r = f.run("verify", "alps.example.test")
	if !strings.Contains(r.err, "portal alps.example.test stays pending") {
		t.Fatalf("%q", r.err)
	}
	// close takes the full name, exactly: a prefix is no portal.
	if r := f.run("close", "alp"); r.code != exitFail || r.err != "portalgun: "+msgNoMatch+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.must(0, "close", "alps.example.test")
}

// Proves SPEC §9 ("Proposed for phase L"): `revoke --all` ends the keys and then the links, for the ways in the portal has, and pushes once; `--all` is refused for a portal that has neither (L-9).
// Proves SPEC §6 ("Proposed for phase N"): `revoke` ends credentials by removing them from the grant.
func TestRevokeAll(t *testing.T) {
	f := credFixture(t)
	f.activeProtected("lk.example.test", "b1", "--route", "GET:/", "8083")
	f.activeName("o.example.test", "b1")
	f.must(0, "key", "generate", "lk.example.test")
	f.must(0, "link", "generate", "lk.example.test")
	f.newLink()
	f.clk.Advance(60e9)
	r := f.must(0, "revoke", "lk.example.test", "--all")
	keys := strings.Index(r.out, "every key of lk.example.test ends")
	links := strings.Index(r.out, "every link and session of lk.example.test ends")
	if keys < 0 || links < keys || strings.Count(r.out, "gateway r1: accepted") != 1 {
		t.Fatalf("%q", r.out)
	}
	if e := f.pushedEntry("lk.example.test"); e.Keys != nil || e.Links != nil {
		t.Fatalf("%+v", e)
	}
	// A portal with only links: --all ends its links, --keys is refused.
	f.clk.Advance(60e9)
	if r := f.must(0, "revoke", "l.example.test", "--all"); strings.Contains(r.out, "every key") || !strings.Contains(r.out, "every link and session of l.example.test ends") {
		t.Fatalf("%q", r.out)
	}
	if r := f.run("revoke", "l.example.test", "--keys"); r.code != exitFail || !strings.Contains(r.err, "has no keys") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	// An open portal has neither.
	before := f.red.pushedBytes()
	if r := f.run("revoke", "o.example.test", "--all"); r.code != exitFail || r.err != "portalgun: "+msgNothingToRevoke+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("a refusal pushed")
	}
	// revoke takes the full name, exactly.
	if r := f.run("revoke", "lk", "--all"); r.code != exitFail {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the next-step lines end what a command leaves to do, each a command that can be pasted (L-13).
func TestNextStepLines(t *testing.T) {
	f := wildFixture(t)
	line := f.accountLine("b1", wildAuthority, wildAcct1)
	r := f.mustIssuerAccount(0, "b1", line)
	if got := lastLines(r.out, 1)[0]; got != "Next: portalgun machine wildcard b1 --label <label>" {
		t.Fatalf("%q", got)
	}
	f = wildFixture(t)
	r = f.must(0, "machine", "wildcard", "b1", "--label", "apps")
	if got := lastLines(r.out, 1)[0]; got != "Next: portalgun verify '*.apps.example.test'" {
		t.Fatalf("%q", got)
	}
	// A portal under a wildcard that is not yet active: verify the wildcard.
	// Proves SPEC §6 ("Proposed for phase O"): the next-step lines of a restricted portal name `portalgun key add`, `portalgun key generate` and `portalgun link generate` on the admin host.
	r = f.must(0, "open", "b1", "8080", "--name", "www.apps")
	if got := lastLines(r.out, 4); !slices.Equal(got, append([]string{"Next: portalgun verify '*.apps.example.test'"}, []string{"Next: portalgun key add www.apps.example.test", "Next: portalgun key generate www.apps.example.test", "Next: portalgun link generate www.apps.example.test"}...)) {
		t.Fatalf("%q", got)
	}
	// A named portal that needs DNS: the records, then verify.
	r = f.must(0, "open", "b2", "8081", "--open", "--name", "shop")
	ls := lastLines(r.out, 2)
	if !strings.Contains(r.out, "shop.example.test. CAA 0 issue") || ls[1] != "Next: portalgun verify shop.example.test" {
		t.Fatalf("%q", r.out)
	}
	f.publishWildcard("apps", "b1")
	f.must(0, "verify", wildName)
	f.clk.Advance(60e9)
	// Already active: the key and link steps, on the admin host.
	r = f.must(0, "open", "b1", "8082", "--route", "GET:/", "--name", "k.apps")
	if got := lastLines(r.out, 3); !slices.Equal(got, []string{"Next: portalgun key add k.apps.example.test", "Next: portalgun key generate k.apps.example.test", "Next: portalgun link generate k.apps.example.test"}) {
		t.Fatalf("%q", r.out)
	}
	r = f.must(0, "open", "b1", "8083", "--restricted", "--name", "l.apps")
	if got := lastLines(r.out, 3); !slices.Equal(got, []string{"Next: portalgun key add l.apps.example.test", "Next: portalgun key generate l.apps.example.test", "Next: portalgun link generate l.apps.example.test"}) {
		t.Fatalf("%q", r.out)
	}
	// An open portal has nothing to do.
	r = f.must(0, "open", "b1", "8085", "--open", "--name", "p.apps")
	if strings.Contains(r.out, "Next") {
		t.Fatalf("%q", r.out)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): `gateway add` ends with three lines: the invite is shown by `gateway show`, the private machine's `portal-blue setup` prints a pairing string, and then `machine add` (L-13).
func TestGatewayAddSaysWhatIsNext(t *testing.T) {
	f := newFixture(t)
	f.adminKey = f.adminKeyFromInit()
	f.red = startRed(f.t, f.adminKey, f.clk)
	f.tr.inner = f.red
	r := f.must(0, "gateway", "add", "r1", testDest, "--zone", testZone, "--prepared", f.red.pub.String())
	want := []string{
		"The invite is shown by `portalgun gateway show r1`.",
		"On the private machine, `portal-blue setup <invite> --agree-tos` prints a pairing string.",
		"Next: portalgun machine add <machine> --gateway r1, with the pairing string on standard input",
	}
	got := lastLines(r.out, 3)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d: %q, want %q", i, got[i], want[i])
		}
	}
}
