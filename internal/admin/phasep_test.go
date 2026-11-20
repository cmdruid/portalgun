package admin

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The wildcard portal of the tests of phase P: label sites, on a socket.
const (
	wpName   = "*.sites.example.test"
	wpEntry  = "sites.example.test"
	wpSocket = "/run/router/http.sock"
)

// wpFixture is a red and two machines that take ports, b1 and b2.
func wpFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.addBlue("b2")
	return f
}

// pushedEntryOf returns machine blue's pushed grant entry named name, or nil.
func (f *fixture) pushedEntryOf(blue, name string) *grant.Entry {
	f.t.Helper()
	g := f.pushedGrant(blue)
	for i := range g.Entries {
		if g.Entries[i].Name == name {
			return &g.Entries[i]
		}
	}
	return nil
}

func TestWildPortalOpenUsage(t *testing.T) {
	f := wpFixture(t)
	rows := []struct {
		args []string
		want string
	}{
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal is open; without --open, or with --restricted, it is a usage error (P-C1).
		{[]string{"open", "b1", wpSocket, "--wildcard", "sites"}, msgWildOpen},
		{[]string{"open", "b1", wpSocket, "--restricted", "--wildcard", "sites"}, msgWildOpen},
		{[]string{"open", "b1", wpSocket, "--open", "--restricted", "--wildcard", "sites"}, msgWildOpen},
		// Proves SPEC §6 ("Proposed for phase P"): --route does not go with a wildcard portal, nor --max-body (P-C1).
		{[]string{"open", "b1", wpSocket, "--open", "--wildcard", "sites", "--route", "GET:/"}, msgWildRoute},
		{[]string{"open", "b1", wpSocket, "--open", "--wildcard", "sites", "--route", "GET:/", "--max-body", "5"}, msgWildRoute},
		{[]string{"open", "b1", wpSocket, "--open", "--wildcard", "sites", "--max-body", "5"}, msgWildRoute},
		// Proves SPEC §6 ("Proposed for phase P"): --wildcard and --name go apart (P-C1).
		{[]string{"open", "b1", wpSocket, "--open", "--wildcard", "sites", "--name", "x"}, msgWildName},
		// Proves SPEC §6 ("Proposed for phase P"): the label is one label, in lower case, never with the zone (P-C1).
		{[]string{"open", "b1", wpSocket, "--open", "--wildcard", "a.b"}, msgWildLabel},
		{[]string{"open", "b1", wpSocket, "--open", "--wildcard", "Sites"}, msgWildLabel},
		{[]string{"open", "b1", wpSocket, "--open", "--wildcard", ""}, msgWildLabel},
		{[]string{"open", "b1", wpSocket, "--open", "--wildcard", "sites.example.test"}, msgWildLabel},
	}
	for _, r := range rows {
		got := f.run(r.args...)
		if got.code != exitUsage || got.out != "" || !strings.HasPrefix(got.err, "portalgun: "+r.want+"\n") {
			t.Errorf("%v: exit %d %q %q", r.args[3:], got.code, got.out, got.err)
		}
		if strings.Contains(got.err, "Sites") {
			t.Errorf("%v: repeats the input", r.args)
		}
	}
	if l := f.must(0, "list").out; l != "" {
		t.Fatalf("a usage error recorded something: %q", l)
	}
}

func TestWildPortalOpenRefusals(t *testing.T) {
	f := wpFixture(t)
	f.must(0, "machine", "wildcard", "b1", "--label", "apps")
	f.must(0, "open", "b1", "81", "--open", "--name", "shop")
	f.must(0, "open", "b1", wpSocket, "--open", "--wildcard", "sites")
	f.must(0, "open", "b1", "/run/r.sock", "--name", "restr")
	rows := []struct {
		args []string
		want string
	}{
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal's label is never reserved (P-C1).
		{[]string{"open", "b1", "/run/a.sock", "--open", "--wildcard", "tunnel"}, "portalgun: refused: registry: invalid: a reserved label cannot be a wildcard portal's\n"},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal never takes a machine wildcard's label (P-C1).
		{[]string{"open", "b2", "/run/a.sock", "--open", "--wildcard", "apps"}, "portalgun: refused: registry: already exists: this wildcard is registered\n"},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal is registered once (P-C1).
		{[]string{"open", "b2", "/run/a.sock", "--open", "--wildcard", "sites"}, "portalgun: refused: registry: already exists: this wildcard is registered\n"},
		// Proves SPEC §6 ("Proposed for phase P"): a static name's label is never a wildcard portal's (P-C1).
		{[]string{"open", "b2", "/run/a.sock", "--open", "--wildcard", "shop"}, "portalgun: refused: registry: already exists: a static name has this label\n"},
		// Proves SPEC §6 ("Proposed for phase P"): a static name never takes a wildcard portal's label (P-C1).
		{[]string{"open", "b2", "82", "--open", "--name", "sites"}, ""},
		// Proves SPEC §6 ("Proposed for phase P"): a machine that is not registered is refused (P-C1).
		{[]string{"open", "b9", "/run/a.sock", "--open", "--wildcard", "other"}, "portalgun: refused: no such gateway, machine or portal is registered\n"},
	}
	for _, r := range rows {
		got := f.run(r.args...)
		if r.want == "" {
			if got.code != exitFail || !strings.HasPrefix(got.err, "portalgun: refused: ") {
				t.Errorf("%v: exit %d %q", r.args, got.code, got.err)
			}
			continue
		}
		if got.code != exitFail || got.out != "" || got.err != r.want {
			t.Errorf("%v: exit %d %q %q", r.args, got.code, got.out, got.err)
		}
	}
	// Proves SPEC §6 ("Proposed for phase P"): an open portal never shares a destination with a restricted one, a wildcard portal included (P-C1).
	if got := f.run("open", "b1", "/run/r.sock", "--open", "--wildcard", "other"); got.code != exitFail ||
		!strings.Contains(got.err, "refused: registry: invalid:") {
		t.Errorf("shared destination: exit %d %q", got.code, got.err)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal is pending at open, which prints the three records of a wildcard and verify as the next step; verify applies the wildcard's checks; the grant then holds its wildcard entry; list prints its line (P-C2, P-C4, P-C13).
func TestWildPortalOpenVerifyList(t *testing.T) {
	f := wpFixture(t)
	r := f.must(0, "open", "b1", wpSocket, "--open", "--wildcard", "sites")
	ls := lines(r.out)
	want := []string{
		"Add these three records:",
		wpName + ". A/AAAA <the same address records as tunnel.example.test.>",
		"_acme-challenge.sites.example.test. NS tunnel.example.test.",
		`sites.example.test. CAA 0 issue "` + testAuthority + "; accounturi=" + f.accountOf("b1") + `; validationmethods=dns-01"`,
	}
	if !slices.Equal(ls[:4], want) || ls[len(ls)-1] != "Next: portalgun verify '"+wpName+"'" ||
		!strings.Contains(r.out, msgOpenNote) || !strings.Contains(r.out, msgSocketLine) {
		t.Fatalf("%q", r.out)
	}
	if l := f.must(0, "list").out; l != wpName+" b1 "+wpSocket+" open - - pending - keys 0 links 0\n" {
		t.Fatalf("%q", l)
	}
	if r := f.run("verify", wpName); r.code != exitFail || !strings.Contains(r.err, "stays pending: "+msgNoWildAddress) {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.publishWildcard("sites", "b1")
	f.res.caa[wpEntry] = []CAARecord{caaRecord(testAuthority, f.accountOf("b2"), "dns-01")}
	if r := f.run("verify", wpName); r.code != exitFail || !strings.Contains(r.err, msgWrongCAA) {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.publishWildcard("sites", "b1")
	r = f.must(0, "verify", wpName)
	if r.out != "portal "+wpName+" is active\ngateway r1: accepted\n" {
		t.Fatalf("%q", r.out)
	}
	e := f.pushedEntryOf("b1", wpEntry)
	if e == nil || e.Kind != grant.KindWildcard || e.Access != grant.AccessOpen || e.Socket != wpSocket || e.Port != 0 || e.Issuer != "" {
		t.Fatalf("%+v", e)
	}
	if l := f.must(0, "list").out; l != wpName+" b1 "+wpSocket+" open - - active - keys 0 links 0\n" {
		t.Fatalf("%q", l)
	}
	// An open portal: no keys or links.
	if r := f.run("key", "generate", wpName); r.code != exitFail {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// caaRecord is a CAA record naming authority and account with method.
func caaRecord(authority, account, method string) CAARecord {
	return CAARecord{Tag: "issue", Value: authority + "; accounturi=" + account + "; validationmethods=" + method}
}

// activeWildPortal opens and verifies the wildcard portal of b1.
func (f *fixture) activeWildPortal() {
	f.t.Helper()
	f.must(0, "open", "b1", wpSocket, "--open", "--wildcard", "sites")
	f.publishWildcard("sites", "b1")
	f.must(0, "verify", wpName)
}

// Proves SPEC §6 ("Proposed for phase P"): after machine issuer-account, a wildcard portal's CAA record names the issuer account, and its grant entry carries that account as its issuer (P-C2, P-C9).
func TestWildPortalIssuerAccount(t *testing.T) {
	f := wpFixture(t)
	f.mustIssuerAccount(0, "b1", f.accountLine("b1", wildAuthority, wildAcct1))
	r := f.must(0, "open", "b1", wpSocket, "--open", "--wildcard", "sites")
	if !strings.Contains(r.out, `sites.example.test. CAA 0 issue "`+wildAuthority+"; accounturi="+wildAcct1+`; validationmethods=dns-01"`) {
		t.Fatalf("%q", r.out)
	}
	f.publishWildcard("sites", "b1")
	f.res.caa[wpEntry] = []CAARecord{secondCAA(wildAcct1, "dns-01")}
	f.must(0, "verify", wpName)
	if e := f.pushedEntryOf("b1", wpEntry); e == nil || e.Issuer != wildAcct1 {
		t.Fatalf("%+v", e)
	}
	// The test's authorities are in no table of known ones: the grant
	// lists neither (stage (ii) review, finding 8).
	if g := f.pushedGrant("b1"); len(g.Authorities) != 0 || g.WildcardIssuer != "" {
		t.Fatalf("%+v", g)
	}
	// The issuer account cannot change while the wildcard portal is held.
	if r := f.issuerAccount("b1", f.accountLine("b1", wildAuthority, wildAcct2)); r.code != exitFail || !strings.Contains(r.err, "wildcard portal") {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): set --to changes a wildcard portal's destination, found by its socket's short name; --route, --no-route and --max-body are refused on it (P-C14).
func TestWildPortalSet(t *testing.T) {
	f := wpFixture(t)
	f.activeWildPortal()
	for _, args := range [][]string{
		{"set", wpName, "--route", "GET:/"},
		{"set", wpName, "--no-route"},
		{"set", wpName, "--max-body", "5"},
		{"set", wpName, "--to", "/run/router/other.sock", "--route", "GET:/"},
	} {
		if r := f.run(args...); r.code != exitFail || r.err != "portalgun: refused: "+msgWildRoute+"\n" {
			t.Errorf("%v: %d %q", args, r.code, r.err)
		}
	}
	f.clk.Advance(time.Minute)
	r := f.must(0, "set", "http.sock", "--to", "/run/router/other.sock")
	if r.err != "portal "+wpName+"\n" || !strings.Contains(r.out, wpName+" b1 /run/router/other.sock open - - active - keys 0 links 0\n") {
		t.Fatalf("%q %q", r.out, r.err)
	}
	if e := f.pushedEntryOf("b1", wpEntry); e == nil || e.Socket != "/run/router/other.sock" {
		t.Fatalf("%+v", e)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): close prints a wildcard portal's records to remove and holds its label back; release frees it once the CAA records at <label>.<zone> forbid every authority (P-C2).
func TestWildPortalCloseAndRelease(t *testing.T) {
	f := wpFixture(t)
	f.res.caa[testZone] = []CAARecord{{Tag: "issue", Value: ";"}}
	f.activeWildPortal()
	f.clk.Advance(time.Minute)
	r := f.must(0, "close", "http.sock")
	want := []string{
		"portal " + wpName + " closed",
		"remove this record from DNS: " + wpName + ". A/AAAA <the same address records as tunnel.example.test.>",
		"remove this record from DNS: _acme-challenge.sites.example.test. NS tunnel.example.test.",
		`remove this record from DNS: sites.example.test. CAA 0 issue "` + testAuthority + "; accounturi=" + f.accountOf("b1") + `; validationmethods=dns-01"`,
		msgBackup,
		"gateway r1: accepted",
	}
	if !slices.Equal(lines(r.out), want) {
		t.Fatalf("%q", r.out)
	}
	if g := f.pushedGrant("b1"); len(g.Entries) != 0 {
		t.Fatalf("%+v", g.Entries)
	}
	if l := f.must(0, "list", "--held").out; !strings.HasPrefix(l, wpName+" b1 closed ") {
		t.Fatalf("%q", l)
	}
	if r := f.run("open", "b2", "/run/a.sock", "--open", "--wildcard", "sites"); r.code != exitFail || !strings.Contains(r.err, "held back") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if r := f.run("release", wpName); r.code != exitFail || r.err != "portalgun: "+msgCAAAllows+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	delete(f.res.caa, wpEntry)
	r = f.must(0, "release", wpName)
	if !strings.HasPrefix(r.out, "name "+wpName+" is released") {
		t.Fatalf("%q", r.out)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): machine rm prints the records of an active wildcard portal to remove (P-C2).
func TestWildPortalMachineRm(t *testing.T) {
	f := wpFixture(t)
	f.activeWildPortal()
	r := f.must(0, "machine", "rm", "b1")
	if !strings.Contains(r.out, "remove this record from DNS: _acme-challenge.sites.example.test. NS tunnel.example.test.\n") {
		t.Fatalf("%q", r.out)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): status prints a served wildcard portal as "serves *.<label>.<zone>: open, socket <path>, path <word>", and check applies a wildcard's DNS findings to it and expects its certificate (P-C12, P-C13).
func TestWildPortalStatusAndCheck(t *testing.T) {
	w := newWorld(t)
	w.res.caa[testZone] = []CAARecord{{Tag: "issue", Value: ";"}}
	w.activeWildPortal()
	cert := func(r *grant.Report) {
		r.Certificates = append(r.Certificates, grant.Certificate{Name: wpEntry, Wildcard: true, NotAfter: w.nowUnix() + 30*86400})
		r.Served = []grant.Served{
			{Name: "app.example.test", Port: 8080},
			{Name: wpEntry, Wildcard: true, Socket: wpSocket, Path: grant.WordOK},
		}
	}
	w.refresh("b1", cert)
	w.refresh("b2", nil)
	r := w.run("status")
	if r.code != 0 || !strings.Contains(r.out, "machine b1: serves "+wpName+": open, socket "+wpSocket+", path ok\n") {
		t.Fatalf("%d %s", r.code, r.out)
	}
	w.wantCheck()
	w.res.caa[wpEntry] = []CAARecord{{Tag: "issue", Value: "evil.example.test"}}
	delete(w.res.challenge, wpEntry)
	w.wantCheck("portal "+wpName+": "+msgWrongCAA, "portal "+wpName+": "+msgNoDelegation)
	w.publishWildcard("sites", "b1")
	// Without its certificate, an hour after it became active.
	w.clk.Advance(2 * time.Hour)
	w.must(0, "push")
	w.refresh("b1", func(r *grant.Report) { cert(r); r.Certificates = r.Certificates[:1] })
	w.refresh("b2", nil)
	w.wantCheck("portal " + wpName + ": its machine reports no certificate for it")
}

func TestSocketsOnlyMachine(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	text, _ := f.pairStringWith(false, true)
	r := f.mustMachineAdd(0, "b1", text)
	if !strings.HasPrefix(r.out, "machine b1 added to gateway r1: its portals lead to sockets only (set up without --allow-ports); it was set up to run only where its unit confines the network (set up without --allow-unconfined), which this version of portal-blue does not test\n") {
		t.Fatalf("%q", r.out)
	}
	const refusal = "portalgun: refused: this machine takes sockets only; it was set up without --allow-ports\n"
	f.must(0, "open", "b1", "/run/svc/a.sock", "--open", "--name", "a")
	for _, args := range [][]string{
		// Proves SPEC §6 ("Proposed for phase P"): on a machine set up without --allow-ports, open to a port is refused in one fixed sentence that names --allow-ports (D-6).
		{"open", "b1", "8080", "--open", "--name", "x"},
		{"open", "b1", "8080", "--restricted", "--name", "y"},
		{"open", "b1", "8080", "--open", "--wildcard", "sites"},
		// Proves SPEC §6 ("Proposed for phase P"): so is set --to a port (D-6).
		{"set", "a.example.test", "--to", "8080"},
	} {
		if r := f.run(args...); r.code != exitFail || r.out != "" || r.err != refusal {
			t.Errorf("%v: %d %q %q", args, r.code, r.out, r.err)
		}
	}
	f.must(0, "open", "b1", wpSocket, "--open", "--wildcard", "sites")
}

// Proves SPEC §6 ("Proposed for phase P"): machine list shows each machine's two choices: ports or sockets-only, and unconfined when set up with --allow-unconfined (D-2, D-6).
func TestMachineListChoices(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	for _, c := range []struct {
		name            string
		ports, confines bool
	}{{"a", true, true}, {"b", false, true}, {"c", false, false}, {"d", true, false}} {
		text, _ := f.pairStringWith(c.ports, c.confines)
		f.mustMachineAdd(0, c.name, text)
	}
	want := map[string]string{"a": "\tports", "b": "\tsockets-only", "c": "\tsockets-only\tunconfined", "d": "\tports\tunconfined"}
	for _, l := range lines(f.must(0, "machine", "list").out) {
		name, _, _ := strings.Cut(l, "\t")
		if !strings.HasSuffix(l, want[name]) {
			t.Errorf("%s: %q, want the suffix %q", name, l, want[name])
		}
	}
}

// Proves SPEC §9 ("Proposed for phase P"): a pasted line is one line, with at most one line ending, \n or \r\n; anything after it, or no line, is refused (D-2a).
func TestLineOfInput(t *testing.T) {
	for _, c := range []struct {
		in, line, why string
	}{
		{"portalgun-pair.x", "portalgun-pair.x", ""},
		{"portalgun-pair.x\n", "portalgun-pair.x", ""},
		{"portalgun-pair.x\r\n", "portalgun-pair.x", ""},
		{"", "", pastedPair.empty},
		{"\n", "", pastedPair.empty},
		{"\r\n", "", pastedPair.empty},
		{"portalgun-pair.x\n\n", "", pastedPair.lines},
		{"portalgun-pair.x\nmore", "", pastedPair.lines},
		{"\nportalgun-pair.x", "", pastedPair.lines},
	} {
		line, why := lineOfInput([]byte(c.in), pastedPair)
		if line != c.line || why != c.why {
			t.Errorf("%q: %q %q", c.in, line, why)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase P"): a pasted line, text another
// machine wrote, is judged without a panic, its refusals are fixed texts
// that repeat nothing of it, and a line accepted holds no line ending and is
// what the parsers then read within their limit (D-2a).
func FuzzPastedLine(f *testing.F) {
	f.Add([]byte("portalgun-pair.eyJ4IjoxfQ\n"))
	f.Add([]byte("portalgun-account.x\r\n"))
	f.Add([]byte("a\nb"))
	f.Add([]byte(""))
	f.Add([]byte(strings.Repeat("z", maxPastedLine+3)))
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > maxPastedLine+3 {
			in = in[:maxPastedLine+3]
		}
		for _, p := range []pasted{pastedPair, pastedAccount} {
			line, why := lineOfInput(in, p)
			if why != "" {
				if line != "" || (why != p.empty && why != p.lines) {
					t.Fatalf("%q %q", line, why)
				}
				continue
			}
			if line == "" || strings.ContainsAny(line, "\n") {
				t.Fatalf("%q", line)
			}
			if _, err := pairing.ParsePair(line); err != nil && len(line) > 16 && strings.Contains(err.Error(), line) {
				t.Fatalf("the refusal repeats the input: %v", err)
			}
			if _, err := pairing.ParseWildcardAccount(line); err != nil && len(line) > 16 && strings.Contains(err.Error(), line) {
				t.Fatalf("the refusal repeats the input: %v", err)
			}
		}
	})
}

// Proves SPEC §9 ("Proposed for phase P"): machine add reads the pairing string from standard input, or from a prompt when standard input is a terminal, and refuses a second line, no line, and a string too long, in fixed words that repeat nothing (D-2a).
func TestMachineAddFromStandardInput(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	text, _ := f.pairString()
	for _, c := range []struct{ in, want string }{
		{"", pastedPair.empty},
		{text + "\n" + text + "\n", pastedPair.lines},
		{text + "\nzzz", pastedPair.lines},
		{strings.Repeat("z", 5000), "refused: the pairing string is not in the accepted spelling"},
	} {
		r := f.runIn(c.in, "machine", "add", "b1", "--gateway", "r1")
		if r.code != exitFail || r.out != "" || r.err != "portalgun: "+c.want+"\n" {
			t.Errorf("%.20q: %d %q %q", c.in, r.code, r.out, r.err)
		}
	}
	f.mustMachineAdd(0, "b1", text+"\r")
	t2, _ := f.pairString()
	f.term = &fakeTerminal{line: t2 + "\n"}
	r := f.must(0, "machine", "add", "b2", "--gateway", "r1")
	if !strings.HasPrefix(r.err, pastedPair.prompt) || strings.Contains(r.all(), t2) {
		t.Fatalf("%q %q", r.out, r.err)
	}
	// Proves SPEC §9 ("Proposed for phase P"): the pairing string is read with the terminal's echo on, so that a bad paste is seen (D-2a).
	if tt := f.term.(*fakeTerminal); tt.visible != 1 || tt.reads != 0 {
		t.Fatalf("visible %d, hidden %d", tt.visible, tt.reads)
	}
	f.term = nil
	// The account line likewise.
	line := f.accountLine("b1", wildAuthority, wildAcct1)
	for _, c := range []struct{ in, want string }{
		{"", pastedAccount.empty},
		{line + "\n" + line, pastedAccount.lines},
	} {
		r := f.runIn(c.in, "machine", "issuer-account", "b1")
		if r.code != exitFail || r.err != "portalgun: "+c.want+"\n" {
			t.Errorf("%.20q: %d %q", c.in, r.code, r.err)
		}
	}
	f.mustIssuerAccount(0, "b1", line)
}

// Proves SPEC §6 ("Proposed for phase P"): a report that says the unit does not confine the network is a finding, worded by whether the registry agrees; a machine set up with --allow-unconfined whose report does not say so is one too, as the two disagree (D-14, D-6).
func TestNetworkFinding(t *testing.T) {
	unmeasured := &grant.Report{}
	unconfined := &grant.Report{Network: grant.NetworkUnconfined}
	for _, c := range []struct {
		hostConfines bool
		rep          *grant.Report
		want         string
	}{
		{true, nil, ""},
		{false, nil, ""},
		{true, unmeasured, ""},
		{true, unconfined, msgNetworkDisagrees},
		{false, unconfined, msgNetworkUnconfined},
		{false, unmeasured, msgNetworkConfined},
	} {
		if got := networkFinding(c.hostConfines, c.rep); got != c.want {
			t.Errorf("%v %+v: %q", c.hostConfines, c.rep, got)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase P"): status shows a machine's choices and what its report says of the network, and check raises a report that disagrees with the registry (D-6, D-14).
func TestStatusAndCheckOfTheNetwork(t *testing.T) {
	w := newWorld(t)
	w.res.caa[testZone] = []CAARecord{{Tag: "issue", Value: ";"}}
	r := w.run("status")
	if !strings.Contains(r.out, "machine b1: its portals may lead to ports (set up with --allow-ports); it was set up to run only where its unit confines the network (set up without --allow-unconfined), which this version of portal-blue does not test\n"+
		"machine b1: "+msgNetworkNotMeasured+"\n") {
		t.Fatalf("%s", r.out)
	}
	w.wantCheck()
	w.clk.Advance(time.Minute)
	w.refresh("b1", func(r *grant.Report) { r.Network = grant.NetworkUnconfined })
	r = w.run("status")
	if !strings.Contains(r.out, "machine b1: its report says its unit does not confine the network\nmachine b1: "+msgNetworkDisagrees+"\n") {
		t.Fatalf("%s", r.out)
	}
	w.wantCheck("machine b1: " + msgNetworkDisagrees)
	// A machine set up with --allow-unconfined, judged as check judges it.
	b := blueFacts{Name: "b3", Unconfined: true, Report: &grant.Report{Time: w.nowUnix()}}
	if f := judgeBlue(w.nowUnix(), redFacts{}, b); !slices.Contains(f, "machine b3: "+msgNetworkConfined) {
		t.Fatalf("%q", f)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a grant's authorities are the hosts of the machine's account addresses that are known authorities' hosts (Let's Encrypt's production and staging), lower case, without a port, one for each host, ascending, at most two; an address given as a number is not listed (D-12.4; stage (ii) review, finding 8).
func TestGrantAuthorities(t *testing.T) {
	const (
		prodHost    = "acme-v02.api.letsencrypt.org"
		stagingHost = "acme-staging-v02.api.letsencrypt.org"
		prodAcct    = "https://" + prodHost + "/acme/acct/1"
		stagingAcct = "https://" + stagingHost + "/acme/acct/1"
	)
	blue := func(first, second string) registry.Blue {
		b := registry.Blue{Pair: pairing.Pair{Account: first}}
		if second != "" {
			b.WildcardAuthority, b.WildcardAccount = "ca2.example.test", second
		}
		return b
	}
	for _, c := range []struct {
		b    registry.Blue
		want []string
	}{
		{blue(prodAcct, ""), []string{prodHost}},
		{blue(prodAcct, stagingAcct), []string{stagingHost, prodHost}},
		{blue(stagingAcct, prodAcct), []string{stagingHost, prodHost}},
		{blue(prodAcct, "https://acme-v02.api.letsencrypt.org/acme/acct/2"), []string{prodHost}},
		{blue("https://ACME-V02.Api.LetsEncrypt.Org:443/acme/acct/1", ""), []string{prodHost}},
		{blue("https://127.0.0.1:14000/acct/1", prodAcct), []string{prodHost}},
		{blue("https://[::1]:14000/acct/1", ""), nil},
		// Proves SPEC §6 ("Proposed for phase P"): a host the machine's pairing string chose that is not a known authority's is never listed: not another name, not localhost, not a name on the gateway's own network (D-12.4; stage (ii) review, finding 8).
		{blue("https://acme.example.test/acct/1", ""), nil},
		{blue("https://localhost/acct/1", "https://internal.example.test/a"), nil},
		{blue("https://letsencrypt.org.example.test/acct/1", prodAcct), []string{prodHost}},
		{blue("https://api.letsencrypt.org/acct/1", ""), nil},
	} {
		if got := grantAuthorities(c.b, registry.KnownAuthorityHost); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %q", c.b, got)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase P"): set's warning says "1 key ... is" and "N keys ... are" (P-B10).
func TestKeysReachNewWording(t *testing.T) {
	if got := keysReachNew(1); got != "1 key made for the old destination is now sent to the new one; remove it if the new service must not see it (key revoke)" {
		t.Error(got)
	}
	if got := keysReachNew(2); got != "2 keys made for the old destination are now sent to the new one; remove those the new service must not see (key revoke)" {
		t.Error(got)
	}
}
