package admin

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/registry"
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
	if r.code != exitOK || r.err != "" || !strings.Contains(r.out, "--access public|link|key|link+key") || !strings.Contains(r.out, "[--key-max-ttl <duration>|<days>d]") {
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
	r = f.run("approve")
	if r.code != exitUsage || r.out != "" || !strings.Contains(r.err, "approve <machine>/<id> [--yes]") || strings.Contains(r.err, "set-up, once") {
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
		{"request", "approve", "b1", reqID(1)},
		{"link", "revoke", "--all", "x.example.test"},
		{"key", "revoke", "--all", "x.example.test"},
		{"gateway", "init", "r2", testDest},
		{"machine", "wildcard-account", "b1"},
		{"open", "--on", "b1", "--to", "port:80", "--access", "link", "--account", "svc:1001", "--name", "x", "--port", "80"},
		{"open", "--on", "b1", "--to", "port:80", "--access", "link", "--account", "svc:1001", "--name", "x", "--socket", "app"},
		{"open", "--on", "b1", "--to", "port:80", "--access", "link", "--account", "svc:1001", "--name", "x", "--mode", "link"},
		{"machine", "add", "b9", "--red", "r1", "--pair", "x"},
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
	r := f.must(0, "machine", "wildcard", "b2", "--label", "shops", "--account", "svc:1001")
	if !strings.Contains(r.out, "*.shops.example.test. A/AAAA") {
		t.Fatalf("%q", r.out)
	}
	if l := f.must(0, "list").out; !strings.Contains(l, "*.shops.example.test\tb2\t-\t-\tsvc:1001\tpending\n") {
		t.Fatalf("%q", l)
	}
	if r := f.run("machine", "wildcard", "nosuch", "--label", "x", "--account", "svc:1001"); r.code != exitFail || r.err != "portalgun: refused: no such gateway, machine or portal is registered\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	for _, args := range [][]string{
		{"machine", "wildcard", "b2", "--account", "svc:1001"},
		{"machine", "wildcard", "--label", "x", "--account", "svc:1001"},
		{"machine", "wildcard", "b2", "--label", "x", "--account", "svc"},
	} {
		if r := f.run(args...); r.code != exitUsage {
			t.Errorf("%v: %d", args, r.code)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): `open --name <label>` makes <label>.<zone>, the zone that of the machine's gateway, and the zone is never typed, so a name that holds it, or has more than two labels, is refused in fixed words (L-3).
func TestOpenNameIsBuiltFromTheZone(t *testing.T) {
	f := wildFixture(t)
	r := f.must(0, "open", "--on", "b1", "--to", "port:8080", "--access", "public", "--name", "shop")
	if !strings.Contains(r.out, "shop.example.test. A/AAAA") {
		t.Fatalf("%q", r.out)
	}
	// Proves SPEC §9 ("Proposed for phase L"): a --name with an empty label is refused in the fixed words.
	for _, name := range []string{"shop.example.test", "a.b.c", "shop.example.test.example.test", "wiki.", ".apps", "."} {
		r := f.run("open", "--on", "b1", "--to", "port:8081", "--access", "public", "--name", name)
		if r.code != exitUsage || r.err != "portalgun: "+msgNameShape+"\n" {
			t.Errorf("%s: %d %q", name, r.code, r.err)
		}
	}
	// A wildcard label that is not the machine's wildcard gets the registry's refusal for a name under no wildcard.
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	r = f.run("open", "--on", "b1", "--to", "port:8082", "--access", "public", "--name", "x.nowild")
	if r.code != exitFail || !strings.Contains(r.err, "a name is exactly one label directly under its gateway's zone") {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): --account is refused for an unlisted portal and for a name under a wildcard, as it was for an unlisted portal and a named portal (L-3), and a name under a wildcard is opened on the wildcard's machine (L-4).
func TestOpenAccountAndMachineUnderAWildcard(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	r := f.run("open", "--on", "b1", "--to", "port:80", "--access", "link", "--account", "svc:1001")
	if r.code != exitUsage || r.err != "portalgun: "+msgUnlistedAccount+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	r = f.run("open", "--on", "b1", "--to", "port:80", "--access", "link", "--name", "x.apps", "--account", "svc:1001")
	if r.code != exitFail || r.err != "portalgun: "+msgFixedGiven+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	r = f.run("open", "--on", "b2", "--to", "port:80", "--access", "link", "--name", "x.apps")
	if r.code != exitFail || r.err != "portalgun: "+msgWildcardMachine+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): `verify` takes a full name or a prefix of exactly one of the names it can act on; an exact full name wins over any prefix; none and more than one are two fixed refusals that do not repeat the input; the other names under a wildcard are not candidates (L-8).
func TestVerifyTakesAPrefix(t *testing.T) {
	cands := []string{"app.example.test", "apps.example.test", "*.shop.example.test"}
	all := append([]string{"x.shop.example.test"}, cands...)
	for _, row := range []struct {
		arg, want, why string
	}{
		{"app.example.test", "app.example.test", ""},
		{"apps", "apps.example.test", ""},
		{"*.sh", "*.shop.example.test", ""},
		{"a", "", msgManyMatch},
		{"app", "", msgManyMatch},
		{"zzz", "", msgNoMatch},
		{"x.shop", "", msgNoMatch},
		{"", "", msgNoMatch},
	} {
		got, why := pickPortal(row.arg, all, cands)
		if got != row.want || why != row.why {
			t.Errorf("%q: %q %q, want %q %q", row.arg, got, why, row.want, row.why)
		}
	}
	// An exact full name beats a longer name it is a prefix of.
	if got, why := pickPortal("app.example.test", []string{"app.example.test", "app.example.test.x"}, []string{"app.example.test", "app.example.test.x"}); got != "app.example.test" || why != "" {
		t.Errorf("exact: %q %q", got, why)
	}
	f := wildFixture(t)
	f.must(0, "open", "--on", "b1", "--to", "port:80", "--access", "public", "--name", "alpha")
	f.must(0, "open", "--on", "b1", "--to", "port:81", "--access", "public", "--name", "alps")
	f.must(0, "open", "--on", "b2", "--to", "port:82", "--access", "public", "--name", "beta")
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
	if r := f.run("close", "alp"); r.code != exitFail || r.err != "portalgun: refused: no such gateway, machine or portal is registered\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.must(0, "close", "alps.example.test")
}

// Proves SPEC §9 ("Proposed for phase L"): `revoke --all` ends the keys and then the links, for the ways in the portal has, and pushes once; `--all` is refused for a portal that has neither (L-9).
func TestRevokeAll(t *testing.T) {
	f := keyFixture(t)
	f.activeProtected("lk.example.test", "b1", "--access", "link+key", "--to", "port:8082", "--route", "GET:/", "--account", "svc:1001")
	f.activeProtected("l.example.test", "b1", "--access", "link", "--to", "port:8083", "--account", "svc:1001")
	f.activeName("o.example.test", "b1")
	f.clk.Advance(60e9)
	start := f.pushedEntry("lk.example.test")
	r := f.must(0, "revoke", "lk.example.test", "--all")
	keys := strings.Index(r.out, "every key of lk.example.test ends")
	links := strings.Index(r.out, "every link and session of lk.example.test ends")
	if keys < 0 || links < keys || strings.Count(r.out, "gateway r1: accepted") != 1 {
		t.Fatalf("%q", r.out)
	}
	end := f.pushedEntry("lk.example.test")
	if end.KeyGeneration <= start.KeyGeneration || end.Generation <= start.Generation {
		t.Fatalf("%d,%d -> %d,%d", start.Generation, start.KeyGeneration, end.Generation, end.KeyGeneration)
	}
	// A link portal has no keys: --all ends its links, --keys is refused.
	f.clk.Advance(60e9)
	if r := f.must(0, "revoke", "l.example.test", "--all"); strings.Contains(r.out, "every key") || !strings.Contains(r.out, "every link and session of l.example.test ends") {
		t.Fatalf("%q", r.out)
	}
	if r := f.run("revoke", "l.example.test", "--keys"); r.code != exitFail || !strings.Contains(r.err, "has no keys") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	// A public portal has neither.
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
	r := f.must(0, "machine", "issuer-account", "b1", line)
	if got := lastLines(r.out, 1)[0]; got != "Next: portalgun machine wildcard b1 --label <label> --account <name>:<number>" {
		t.Fatalf("%q", got)
	}
	f = wildFixture(t)
	r = f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	if got := lastLines(r.out, 1)[0]; got != "Next: portalgun verify '*.apps.example.test'" {
		t.Fatalf("%q", got)
	}
	// A portal under a wildcard that is not yet active: verify the wildcard.
	r = f.must(0, "open", "--on", "b1", "--to", "port:8080", "--access", "link", "--name", "www.apps")
	if got := lastLines(r.out, 1)[0]; got != "Next: portalgun verify '*.apps.example.test'" {
		t.Fatalf("%q", got)
	}
	// A named portal that needs DNS: the records, then verify.
	r = f.must(0, "open", "--on", "b2", "--to", "port:8081", "--access", "public", "--name", "shop")
	ls := lastLines(r.out, 2)
	if !strings.Contains(r.out, "shop.example.test. CAA 0 issue") || ls[1] != "Next: portalgun verify shop.example.test" {
		t.Fatalf("%q", r.out)
	}
	f.publishWildcard("apps", "b1")
	f.must(0, "verify", wildName)
	f.clk.Advance(60e9)
	// Already active: the key and link steps, on the machine and as its account.
	r = f.must(0, "open", "--on", "b1", "--to", "port:8082", "--access", "key", "--name", "k.apps", "--route", "GET:/")
	if got := lastLines(r.out, 1)[0]; got != "Next, on b1 as svc: portal-blue key new k.apps.example.test" {
		t.Fatalf("%q", r.out)
	}
	r = f.must(0, "open", "--on", "b1", "--to", "port:8083", "--access", "link", "--name", "l.apps")
	if got := lastLines(r.out, 1)[0]; got != "Next, on b1 as svc: portal-blue link new l.apps.example.test" {
		t.Fatalf("%q", r.out)
	}
	r = f.must(0, "open", "--on", "b1", "--to", "port:8084", "--access", "link+key", "--name", "lk.apps", "--route", "GET:/")
	ls = lastLines(r.out, 2)
	if ls[0] != "Next, on b1 as svc: portal-blue link new lk.apps.example.test" || ls[1] != "Next, on b1 as svc: portal-blue key new lk.apps.example.test" {
		t.Fatalf("%q", r.out)
	}
	// A public portal has nothing to do.
	r = f.must(0, "open", "--on", "b1", "--to", "port:8085", "--access", "public", "--name", "p.apps")
	if strings.Contains(r.out, "Next") {
		t.Fatalf("%q", r.out)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): where there is no account to name, or it is root, the next-step line leaves out "as <account>" (L-13).
func TestNextStepWithoutAnAccount(t *testing.T) {
	for _, owner := range []*grant.Account{nil, {Name: "root", UID: 0}} {
		var out bytes.Buffer
		r := &runner{env: Env{Stdout: &out}}
		r.sayNextAccess(registry.Name{Name: "x.example.test", Mode: grant.ModeLinkKey}, "b1", owner)
		want := "Next, on b1: portal-blue link new x.example.test\nNext, on b1: portal-blue key new x.example.test\n"
		if out.String() != want {
			t.Errorf("%v: %q", owner, out.String())
		}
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
		"Next: portalgun machine add <machine> --gateway r1 --pair <string>",
	}
	got := lastLines(r.out, 3)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d: %q, want %q", i, got[i], want[i])
		}
	}
}
