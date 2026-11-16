package admin

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/registry"
)

// Proves SPEC §6 ("Proposed for phase M"): a grant is format 1 unless it needs format 2, and then format 2 only if the gateway and the machine both read it; otherwise the gateway, upgraded first, is named first.
func TestGrantFormat(t *testing.T) {
	rows := []struct {
		name             string
		needs2           bool
		machine, gateway []int
		want             int
		gap              formatGap
	}{
		{"format 1, old programs", false, []int{1}, []int{1}, 1, gapNone},
		{"format 1, new programs", false, []int{1, 2}, []int{1, 2}, 1, gapNone},
		// Proves SPEC §6 ("Proposed for phase M"): format 1 is never stopped by what a program says it reads: the gateway's formats are advice for it.
		{"format 1, gateway says it reads 2 and 3", false, []int{1}, []int{2, 3}, 1, gapNone},
		{"format 2, both read it", true, []int{1, 2}, []int{1, 2}, 2, gapNone},
		{"format 2, machine reads 2 alone", true, []int{2}, []int{1, 2}, 2, gapNone},
		{"format 2, old gateway", true, []int{1, 2}, []int{1}, 0, gapGateway},
		{"format 2, old machine", true, []int{1}, []int{1, 2}, 0, gapMachine},
		{"format 2, both old: the gateway first", true, []int{1}, []int{1}, 0, gapGateway},
		{"format 2, nothing known", true, nil, nil, 0, gapGateway},
		{"format 2, gateway reads 2 and 3", true, []int{1, 2}, []int{2, 3}, 2, gapNone},
	}
	for _, row := range rows {
		f, gap := grantFormat(row.needs2, row.machine, row.gateway)
		if f != row.want || gap != row.gap {
			t.Errorf("%s: format %d gap %d, want %d %d", row.name, f, gap, row.want, row.gap)
		}
	}
	if got := formatRefusal(gapMachine, "b1"); got != "refused: portal-blue on b1 does not read this yet: upgrade it, then run portalgun status" {
		t.Errorf("%q", got)
	}
	if got := formatRefusal(gapGateway, "b1"); got != "refused: the gateway does not read this yet; upgrade it with portalgun gateway upgrade, then run portalgun push" {
		t.Errorf("%q", got)
	}
	if formatRefusal(gapNone, "b1") != "" {
		t.Error("a refusal without a gap")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): whatever the machine and the gateway are said to read, a grant is format 2 only when it needs it and both read it, format 1 only when it does not need 2, and otherwise refused naming a program that does not read 2, the gateway first.
func FuzzGrantFormat(f *testing.F) {
	f.Add(false, []byte{1}, []byte{1})
	f.Add(true, []byte{1, 2}, []byte{1, 2})
	f.Add(true, []byte{1}, []byte{1, 2})
	f.Add(true, []byte{2, 3}, []byte{})
	f.Add(true, []byte{0xff, 2}, []byte{2, 0x80})
	ints := func(b []byte) []int {
		out := make([]int, 0, min(len(b), 8))
		for _, x := range b[:min(len(b), 8)] {
			out = append(out, int(int8(x)))
		}
		return out
	}
	f.Fuzz(func(t *testing.T, needs2 bool, mb, gb []byte) {
		m, g := ints(mb), ints(gb)
		got, gap := grantFormat(needs2, m, g)
		switch {
		case !needs2:
			if got != grant.Format || gap != gapNone {
				t.Fatalf("not needed: %d %d", got, gap)
			}
		case gap == gapNone:
			if got != grant.NewestFormat || !slices.Contains(m, got) || !slices.Contains(g, got) {
				t.Fatalf("needed: format %d for %v %v", got, m, g)
			}
		case gap == gapGateway:
			if got != 0 || slices.Contains(g, grant.NewestFormat) {
				t.Fatalf("gateway named: %d %v", got, g)
			}
		case gap == gapMachine:
			if got != 0 || slices.Contains(m, grant.NewestFormat) || !slices.Contains(g, grant.NewestFormat) {
				t.Fatalf("machine named: %d %v %v", got, m, g)
			}
		default:
			t.Fatalf("gap %d", gap)
		}
	})
}

// Proves SPEC §6 ("Proposed for phase M"): what a machine reads is what its pairing string said until a valid report of it is stored, then the newest stored report's format and the one before it.
func TestMachineReads(t *testing.T) {
	rows := []struct {
		name     string
		paired   []int
		reported int
		want     []int
	}{
		{"no report: the pairing string", []int{1}, 0, []int{1}},
		{"no report: a new pairing string", []int{1, 2}, 0, []int{1, 2}},
		{"a format-2 report", []int{1}, 2, []int{1, 2}},
		// Proves SPEC §6 ("Proposed for phase M"): a machine put back to an older program is known by its newest report, whatever its pairing string said.
		{"a format-1 report after a new pairing string", []int{1, 2}, 1, []int{1}},
		{"a format-1 report", []int{1}, 1, []int{1}},
	}
	for _, row := range rows {
		if got := machineReads(row.paired, row.reported); !slices.Equal(got, row.want) {
			t.Errorf("%s: %v, want %v", row.name, got, row.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a machine's grant needs format 2 exactly when its wildcard has no account, or an unlisted portal under it has an account that is not the wildcard's.
func TestNeedsFormat2(t *testing.T) {
	a := &grant.Account{Name: "svc", UID: 1001}
	b := &grant.Account{Name: "other", UID: 1002}
	sameName := &grant.Account{Name: "svc", UID: 1002}
	wild := func(acct *grant.Account) registry.Name {
		return registry.Name{Name: wildName, Kind: registry.KindWildcard, Account: acct}
	}
	door := func(acct *grant.Account) registry.Name {
		return registry.Name{Name: "d.apps.example.test", Kind: registry.KindFixed, Door: true, Mode: grant.ModeLink, Account: acct}
	}
	chosen := registry.Name{Name: "c.apps.example.test", Kind: registry.KindFixed, Mode: grant.ModeLink}
	static := registry.Name{Name: "s.example.test", Kind: registry.KindStatic, Mode: grant.ModeLink, Account: b}
	rows := []struct {
		name string
		rows []registry.Name
		want bool
	}{
		{"nothing", nil, false},
		{"static names of any account", []registry.Name{static}, false},
		{"a wildcard with an account", []registry.Name{wild(a)}, false},
		{"unlisted of the wildcard's account", []registry.Name{wild(a), door(a), chosen, static}, false},
		{"unlisted with no account of its own", []registry.Name{wild(a), door(nil)}, false},
		{"a wildcard without an account", []registry.Name{wild(nil)}, true},
		{"unlisted of another account", []registry.Name{wild(a), door(a), door(b)}, true},
		{"unlisted of an account of the same name, another number", []registry.Name{wild(a), door(sameName)}, true},
		{"unlisted under a wildcard without an account", []registry.Name{door(a), wild(nil)}, true},
	}
	for _, row := range rows {
		if got := needsFormat2(row.rows); got != row.want {
			t.Errorf("%s: %v", row.name, got)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): in a grant of format 2 every unlisted portal carries its own account, and a chosen name under the wildcard never does; in one of format 1 no fixed name does.
func TestGrantEntriesOwnAccounts(t *testing.T) {
	a := &grant.Account{Name: "svc", UID: 1001}
	b := &grant.Account{Name: "other", UID: 1002}
	act := []registry.Name{
		{Name: wildName, Kind: registry.KindWildcard, Account: a},
		{Name: "d1.apps.example.test", Kind: registry.KindFixed, Door: true, Mode: grant.ModeLink, Port: 81, Account: a},
		{Name: "d2.apps.example.test", Kind: registry.KindFixed, Door: true, Mode: grant.ModeLink, Port: 82, Account: b},
		{Name: "c.apps.example.test", Kind: registry.KindFixed, Mode: grant.ModeLink, Port: 83},
	}
	entries, _, _ := grantEntries(act, true)
	got := map[string]*grant.Account{}
	for _, e := range entries {
		got[e.Name] = e.Account
	}
	if got["d1.apps.example.test"] == nil || *got["d1.apps.example.test"] != *a ||
		got["d2.apps.example.test"] == nil || *got["d2.apps.example.test"] != *b || got["c.apps.example.test"] != nil {
		t.Fatalf("%+v", entries)
	}
	entries, _, _ = grantEntries(act, false)
	for _, e := range entries {
		if e.Account != nil {
			t.Fatalf("%+v", entries)
		}
	}
}

// fmtWorld is a world whose far end accepts every pushed file, stating the
// formats in formats and leaving out the grants leaveOut names, and keeps
// each file it is sent; bytes that are not a pushed file it refuses
// "spelling", stating the same formats, as red does, and counts in probes.
// Its machine b1 has an active wildcard apps of account svc:1001, or,
// issuer-only, an issuer account and no wildcard yet.
type fmtWorld struct {
	*world
	formats  []int
	leaveOut []push.LeftOut
	files    [][]byte
	probes   int
}

func newFmtWorld(t *testing.T, issuerOnly bool) *fmtWorld {
	t.Helper()
	w := &fmtWorld{world: newWorld(t), formats: []int{1}}
	w.far.pushFn = func(file []byte) ([]byte, error) {
		if _, err := grant.OpenPushed(file, w.adminKey, w.red.pub); err != nil {
			w.probes++
			a := push.NewRefused(file, push.ReasonSpelling, "")
			a.Formats = w.formats
			return a.Marshal()
		}
		w.files = append(w.files, file)
		left := w.leaveOut
		if left == nil {
			left = []push.LeftOut{}
		}
		a := push.Answer{Format: push.Format, Formats: w.formats, File: push.FileHash(file), Result: push.Accepted,
			Held: stmtHashOf(file), LeftOut: left}
		return a.Marshal()
	}
	// The in-process gateway that newWorld pushed to states the formats
	// this build reads; start instead from a gateway known to read only 1.
	w.clk.Advance(time.Second)
	w.must(0, "push")
	if issuerOnly {
		w.must(0, "machine", "issuer-account", "b1", w.accountLine("b1", wildAuthority, wildAcct1))
		return w
	}
	w.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	w.publishWildcard("apps", "b1")
	w.must(0, "verify", wildName)
	return w
}

// gatewayReads2 makes the gateway's answers state formats 1 and 2, and
// pushes once so that the admin records them.
func (w *fmtWorld) gatewayReads2() {
	w.t.Helper()
	w.formats = []int{1, 2}
	w.clk.Advance(time.Second)
	w.must(0, "push")
}

// machineReports makes the gateway relay a report of b1 in format, and
// reads it back so that the admin stores it.
func (w *fmtWorld) machineReports(format int) {
	w.t.Helper()
	w.clk.Advance(time.Second)
	w.refresh("b1", func(r *grant.Report) { r.Format = format })
	if r := w.run("status"); r.code != 0 || strings.Contains(r.out, "not this machine's report") {
		w.t.Fatalf("status: %d %q %q", r.code, r.out, r.err)
	}
}

// lastGrant is the grant of blue in the last file pushed, and that file's
// statement.
func (w *fmtWorld) lastGrant(blue string) (*grant.Grant, *grant.Statement) {
	w.t.Helper()
	if len(w.files) == 0 {
		w.t.Fatal("nothing pushed")
	}
	p, err := grant.OpenPushed(w.files[len(w.files)-1], w.adminKey, w.red.pub)
	if err != nil {
		w.t.Fatalf("OpenPushed: %v", err)
	}
	if len(p.Rejected) != 0 {
		w.t.Fatalf("rejected: %+v", p.Rejected)
	}
	for _, pg := range p.Grants {
		if pg.Grant.Portal == blue {
			return pg.Grant, p.Statement
		}
	}
	w.t.Fatal("no grant of the machine")
	return nil, nil
}

// unchanged is what a refused command must leave as it was.
type unchanged struct {
	list    string
	actions int
	signing registry.Signing
	issued  int
	pushes  int
}

func (w *fmtWorld) snapshot() unchanged {
	w.t.Helper()
	u := unchanged{list: w.must(0, "list").out, actions: w.actionCount(), pushes: len(w.files)}
	w.withReg(func(r *registry.Registry) {
		var err error
		if u.signing, err = r.GetSigning(); err != nil {
			w.t.Fatal(err)
		}
		for _, b := range []string{"b1", "b2"} {
			g, err := r.IssuedGrants(b)
			if err != nil {
				w.t.Fatal(err)
			}
			u.issued += len(g)
		}
	})
	return u
}

// refused runs args, wants exit 1 with the refusal want alone, and wants
// nothing recorded, signed or pushed.
func (w *fmtWorld) refused(want string, args ...string) {
	w.t.Helper()
	before := w.snapshot()
	r := w.run(args...)
	if r.code != exitFail || r.err != "portalgun: "+want+"\n" {
		w.t.Fatalf("%v: exit %d\nstdout: %q\nstderr: %q", args, r.code, r.out, r.err)
	}
	if after := w.snapshot(); after != before {
		w.t.Fatalf("%v changed something:\n%+v\n%+v", args, before, after)
	}
}

const msgMachineOld = "refused: portal-blue on b1 does not read this yet: upgrade it, then run portalgun status"

// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal of an account other than its wildcard's is refused, with nothing recorded and nothing signed, while the gateway's last answer or the machine's newest report does not show format 2; once both do, it is opened, its grant is format 2 with oldest format 1, every unlisted portal in it carries its own account, the statement and the pushed file stay format 1, and `list` and the next-step line name its own account.
func TestUnlistedOfAnotherAccount(t *testing.T) {
	w := newFmtWorld(t, false)
	// One of the wildcard's account: format 1, as before, while nothing reads 2.
	w.clk.Advance(time.Second)
	r := w.must(0, "open", "--on", "b1", "--to", "port:8090", "--access", "link")
	if g, _ := w.lastGrant("b1"); g.Format != 1 || g.LowestFormat() != 1 {
		t.Fatalf("%+v", g)
	}
	if got := lastLines(r.out, 1)[0]; !strings.HasPrefix(got, "Next, on b1 as svc: portal-blue link new ") {
		t.Fatalf("%q", r.out)
	}
	other := []string{"open", "--on", "b1", "--to", "port:8091", "--access", "link", "--account", "other:1002"}
	w.refused(msgGatewayOld, other...)
	// A format-1 report does not show that the machine reads 2.
	w.machineReports(1)
	w.refused(msgGatewayOld, other...)
	w.gatewayReads2()
	w.refused(msgMachineOld, other...)
	w.machineReports(2)
	w.clk.Advance(time.Second)
	r = w.must(0, other...)
	g, s := w.lastGrant("b1")
	if g.Format != 2 || g.OldestFormat != 1 || s.Format != 1 || g.WildcardAccount == nil || *g.WildcardAccount != (grant.Account{Name: "svc", UID: 1001}) {
		t.Fatalf("%+v %+v", g, s)
	}
	if !strings.HasPrefix(string(w.files[len(w.files)-1]), `{"format":1,`) {
		t.Fatal("the pushed file is not format 1")
	}
	owners := map[uint32]int{}
	for _, e := range g.Entries {
		if e.Door {
			if e.Account == nil {
				t.Fatalf("an unlisted entry without its account: %+v", e)
			}
			owners[e.Account.UID]++
		}
	}
	if owners[1001] != 1 || owners[1002] != 1 {
		t.Fatalf("%+v", g.Entries)
	}
	if got := lastLines(r.out, 1)[0]; !strings.HasPrefix(got, "Next, on b1 as other: portal-blue link new ") {
		t.Fatalf("%q", r.out)
	}
	if !strings.Contains(r.out, "the account other makes on the private machine") {
		t.Fatalf("the access note: %q", r.out)
	}
	list := w.must(0, "list").out
	if !strings.Contains(list, "\tb1\tlink\tport 8091\tother:1002\tactive\tunlisted\n") ||
		!strings.Contains(list, "\tb1\tlink\tport 8090\tsvc:1001\tactive\tunlisted\n") {
		t.Fatalf("%q", list)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): when a machine's grant needs format 2 and its machine or the gateway is no longer known to read it, `push` refuses the whole push and signs nothing, for every machine of the gateway, so the gateway keeps the file it has.
func TestPushRefusedWholeForOneMachine(t *testing.T) {
	w := newFmtWorld(t, false)
	w.gatewayReads2()
	w.machineReports(2)
	w.clk.Advance(time.Second)
	w.must(0, "open", "--on", "b1", "--to", "port:8091", "--access", "link", "--account", "other:1002")
	// The machine is put back to an older program: its newest report is format 1.
	w.machineReports(1)
	w.clk.Advance(time.Second)
	w.refused(msgMachineOld+"; nothing was signed", "push")
	w.refused(msgMachineOld+"; nothing was signed", "push", "r1")
	// And a gateway that reads format 1 alone, while it serves the machines:
	// asked, it says so, and the whole push is refused as before.
	w.machineReports(2)
	w.formats = []int{1}
	w.withReg(func(r *registry.Registry) {
		p, err := r.GetPush("r1")
		if err != nil {
			t.Fatal(err)
		}
		if err := r.RecordPush("r1", w.nowUnix(), registry.OutcomeAccepted, "", &registry.Accepted{
			Formats: []int{1}, Statement: p.Statement, StatementSigned: p.StatementSigned}); err != nil {
			t.Fatal(err)
		}
	})
	w.clk.Advance(time.Second)
	probes := w.probes
	w.refused(msgGatewayOld+"; nothing was signed", "push")
	if w.probes != probes+1 {
		t.Fatalf("the gateway was asked %d times", w.probes-probes)
	}
	// A command that pushes is refused at its push, after its own change.
	before := len(w.files)
	if r := w.run("close", "app.example.test"); r.code != exitFail || !strings.Contains(r.err, msgGatewayOld) || len(w.files) != before {
		t.Fatalf("%d %q", r.code, r.all())
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a machine with an issuer account may have a wildcard without an account, accepted only once the gateway and the machine read format 2 and refused with nothing changed before; its grant is format 2 with no wildcard account; an unlisted portal under it needs --account; a machine without an issuer account still needs --account, and random names always do.
func TestWildcardWithoutAccount(t *testing.T) {
	w := newFmtWorld(t, true)
	noAcct := []string{"machine", "wildcard", "b1", "--label", "apps"}
	w.refused(msgGatewayOld, noAcct...)
	w.refused(msgRandomNeedsAccount, "machine", "wildcard", "b1", "--label", "apps", "--random", "1", "--ports", "5000-5009")
	w.refused(msgNoWildAccount, "machine", "wildcard", "b2", "--label", "other")
	w.gatewayReads2()
	w.refused(msgMachineOld, noAcct...)
	w.machineReports(2)
	r := w.must(0, noAcct...)
	if got := lastLines(r.out, 1)[0]; got != "Next: portalgun verify '*.apps.example.test'" {
		t.Fatalf("%q", r.out)
	}
	if l := w.must(0, "list").out; !strings.Contains(l, wildName+"\tb1\t-\t-\t-\tpending\n") {
		t.Fatalf("%q", l)
	}
	w.publishWildcard("apps", "b1")
	w.res.caa["apps.example.test"] = []CAARecord{secondCAA(wildAcct1, "dns-01")}
	w.clk.Advance(time.Second)
	w.must(0, "verify", wildName)
	g, _ := w.lastGrant("b1")
	if g.Format != 2 || g.OldestFormat != 1 || g.WildcardAccount != nil || g.Wildcard != "apps" || g.WildcardIssuer != wildAcct1 {
		t.Fatalf("%+v", g)
	}
	w.refused(msgUnlistedNeedsAccount, "open", "--on", "b1", "--to", "port:8090", "--access", "link")
	w.clk.Advance(time.Second)
	r = w.must(0, "open", "--on", "b1", "--to", "port:8090", "--access", "link", "--account", "svc:1001")
	if got := lastLines(r.out, 1)[0]; !strings.HasPrefix(got, "Next, on b1 as svc: portal-blue link new ") {
		t.Fatalf("%q", r.out)
	}
	g, _ = w.lastGrant("b1")
	doors := 0
	for _, e := range g.Entries {
		if e.Door {
			doors++
			if e.Account == nil || *e.Account != (grant.Account{Name: "svc", UID: 1001}) {
				t.Fatalf("%+v", g.Entries)
			}
		}
	}
	if doors != 1 {
		t.Fatalf("%+v", g.Entries)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal opened with no --account under a wildcard with no account is refused in fixed words, before the formats are looked at; with --account it is refused while the machine does not read format 2.
func TestUnlistedNeedsAccountFirst(t *testing.T) {
	w := newFmtWorld(t, true)
	w.gatewayReads2()
	w.machineReports(2)
	w.must(0, "machine", "wildcard", "b1", "--label", "apps")
	// The wildcard is pending; the machine is then put back to an older program.
	w.machineReports(1)
	w.refused(msgUnlistedNeedsAccount, "open", "--on", "b1", "--to", "port:8090", "--access", "link")
	w.refused(msgMachineOld, "open", "--on", "b1", "--to", "port:8090", "--access", "link", "--account", "svc:1001")
}

// Proves SPEC §6 ("Proposed for phase M"): the admin reads a machine's report in format 2 as in format 1: `status`, `check` and `requests` work with it, and it is the evidence that the machine reads format 2.
func TestFormat2ReportIsRead(t *testing.T) {
	w := newWorld(t)
	w.wantCheck()
	q := req(1, "x.example.test", grant.ModeOpen, 8090, "svc", 1001)
	w.clk.Advance(time.Second)
	w.refresh("b1", func(r *grant.Report) { r.Format = 2; r.Requests = []grant.Request{q} })
	w.refresh("b2", func(r *grant.Report) { r.Format = 2 })
	r := w.must(0, "status")
	if strings.Contains(r.out, "not this machine's report") || strings.Contains(r.out, "no report") {
		t.Fatalf("%q", r.out)
	}
	w.wantCheck()
	if got := lines(w.must(0, "requests").out); len(got) != 1 || got[0] != requestLine("b1", q, "") {
		t.Fatalf("%q", got)
	}
	var reads []int
	w.withReg(func(reg *registry.Registry) {
		b, _ := reg.GetBlue("b1")
		stored, ok, err := reg.ReportAt("b1", w.nowUnix())
		if err != nil || !ok {
			t.Fatal("no report stored")
		}
		rep, good := openReport(stored.Envelope, b)
		if !good {
			t.Fatal("the stored report does not open")
		}
		reads = machineReads(b.Pair.Formats, rep.Format)
	})
	if !slices.Equal(reads, []int{1, 2}) {
		t.Fatalf("%v", reads)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a program older than a payload refuses a field it does not know as a spelling error, not as a format error, so the admin keeps both words as the gateway's reasons for a refused file, and its one word for a grant left out for either.
func TestOldProgramsRefusalWords(t *testing.T) {
	for _, word := range []string{push.ReasonFormat, push.ReasonSpelling} {
		if got := fileReason(word); got != word {
			t.Errorf("%s shown as %q", word, got)
		}
	}
	if got := grantReason(push.GrantForm); got != push.GrantForm {
		t.Errorf("form shown as %q", got)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the gateway's answer is judged by the format each grant was written in: an old gateway's answer ([1]) to grants of format 1 is good; an answer that passes on a grant of format 2 while stating formats without 2 contradicts itself, and is no answer, unless it leaves that grant out.
func TestJudgeByFormatsWritten(t *testing.T) {
	file := []byte("the file")
	stmt := push.FileHash([]byte("the file's statement"))
	answer := func(formats []int, left []push.LeftOut) []byte {
		a := push.Answer{Format: push.Format, Formats: formats, File: push.FileHash(file), Result: push.Accepted, Held: stmt, LeftOut: left}
		b, err := a.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	none := []push.LeftOut{}
	second := []push.LeftOut{{Index: 1, Reason: push.GrantForm}}
	rows := []struct {
		name    string
		reply   []byte
		written []int
		want    registry.Outcome
	}{
		{"old gateway, format-1 grants", answer([]int{1}, none), []int{1, 1}, registry.OutcomeAccepted},
		// Proves SPEC §6 ("Proposed for phase M"): a new gateway's answer ([1,2]) to a format-1 file of format-1 grants is accepted.
		{"new gateway, format-1 grants", answer([]int{1, 2}, none), []int{1, 1}, registry.OutcomeAccepted},
		// Proves SPEC §6 ("Proposed for phase M"): a new gateway's answer ([1,2]) that passes on a format-2 grant is accepted.
		{"new gateway, a format-2 grant", answer([]int{1, 2}, none), []int{1, 2}, registry.OutcomeAccepted},
		// Proves SPEC §6 ("Proposed for phase M"): an old gateway's answer ([1]) that passes on a format-2 grant contradicts itself and is not accepted.
		{"old gateway passes on a format-2 grant", answer([]int{1}, none), []int{1, 2}, registry.OutcomeNoAnswer},
		{"old gateway leaves a format-2 grant out", answer([]int{1}, second), []int{1, 2}, registry.OutcomeAccepted},
		{"a gateway of 2 and 3 accepts a format-1 file", answer([]int{2, 3}, none), []int{2}, registry.OutcomeNoAnswer},
	}
	for _, row := range rows {
		if got := judge(file, row.reply, nil, row.written, stmt).Outcome; got != row.want {
			t.Errorf("%s: %s, want %s", row.name, got, row.want)
		}
	}
}

// replaceHost records the gateway's host as replaced, as `gateway add` run
// again on it does: the same tunnel key at destination dest ("" keeps it),
// and the formats it reads forgotten.
func (w *fmtWorld) replaceHost(dest string) {
	w.t.Helper()
	w.withReg(func(r *registry.Registry) {
		red, err := r.GetRed("r1")
		if err != nil {
			w.t.Fatal(err)
		}
		if dest == "" {
			dest = red.Destination
		}
		if err := r.ReplaceRedHost("r1", dest, red.TunnelKey); err != nil {
			w.t.Fatal(err)
		}
		if red, err = r.GetRed("r1"); err != nil || !slices.Equal(red.Formats, []int{1}) {
			w.t.Fatalf("formats after the host was replaced: %v %v", red.Formats, err)
		}
	})
}

// openOther opens an unlisted portal of account other:1002 on b1, once the
// gateway and the machine are known to read format 2, so that b1's grant
// needs format 2.
func (w *fmtWorld) openOther() {
	w.t.Helper()
	w.gatewayReads2()
	w.machineReports(2)
	w.clk.Advance(time.Second)
	w.must(0, "open", "--on", "b1", "--to", "port:8091", "--access", "link", "--account", "other:1002")
	if g, _ := w.lastGrant("b1"); g.Format != 2 {
		w.t.Fatalf("%+v", g)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): when a grant needs format 2 and the record of the gateway does not show it (its host replaced), `push` asks the gateway which formats it reads before refusing, and to a gateway that reads format 2 one push sends every machine's grant, with no portal closed; the formats are then recorded and not asked again.
func TestPushAfterHostReplaced(t *testing.T) {
	w := newFmtWorld(t, false)
	w.openOther()
	list := w.must(0, "list").out
	w.replaceHost("")
	w.clk.Advance(time.Second)
	before, probes := len(w.files), w.probes
	r := w.must(0, "push")
	if r.err != "" || !strings.Contains(r.out, "gateway r1: accepted\n") || strings.Contains(r.out, "left out") {
		t.Fatalf("%q", r.all())
	}
	if w.probes != probes+1 || len(w.files) != before+1 {
		t.Fatalf("asked %d times, pushed %d files", w.probes-probes, len(w.files)-before)
	}
	if g, _ := w.lastGrant("b1"); g.Format != 2 {
		t.Fatalf("%+v", g)
	}
	w.lastGrant("b2")
	if got := w.must(0, "list").out; got != list {
		t.Fatalf("the names changed:\n%s\n%s", list, got)
	}
	w.withReg(func(r *registry.Registry) {
		red, err := r.GetRed("r1")
		if err != nil || !slices.Equal(red.Formats, []int{1, 2}) {
			t.Fatalf("%v %v", red.Formats, err)
		}
	})
	w.clk.Advance(time.Second)
	w.must(0, "push")
	if w.probes != probes+1 {
		t.Fatal("the gateway was asked again")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a gateway that states it reads format 2 when asked, and then leaves the format-2 grant out, only has that grant reported left out: every other grant is sent and nothing else changes.
func TestPushAskedGatewayLeavesOut(t *testing.T) {
	w := newFmtWorld(t, false)
	w.openOther()
	list := w.must(0, "list").out
	w.replaceHost("")
	w.leaveOut = []push.LeftOut{{Index: 0, Reason: push.GrantForm}}
	w.clk.Advance(time.Second)
	r := w.must(0, "push")
	if r.out != "gateway r1: accepted\ngateway r1: machine b1 was left out by the gateway: form\n" || r.err != "" {
		t.Fatalf("%q", r.all())
	}
	p, err := grant.OpenPushed(w.files[len(w.files)-1], w.adminKey, w.red.pub)
	if err != nil || len(p.Grants) != 2 || p.Grants[0].Grant.Portal != "b1" || p.Grants[0].Grant.Format != 2 {
		t.Fatalf("%v %+v", err, p)
	}
	w.lastGrant("b2")
	if got := w.must(0, "list").out; got != list {
		t.Fatalf("the names changed:\n%s\n%s", list, got)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): `gateway upgrade` warns, on standard error and before it goes on, of each machine of the gateway whose grant needs format 2, which an older portal-red cannot read; with no such grant it says nothing of it.
func TestRedUpgradeWarnsOfFormat2(t *testing.T) {
	warning := "portalgun: machine b1 has a grant in format 2: an older portal-red cannot read it, and installing one closes that machine's tunnel\n"
	for _, need := range []bool{false, true} {
		w := newFmtWorld(t, false)
		if need {
			w.openOther()
		}
		// A host that `gateway add` prepared, whose sessions cannot run.
		w.replaceHost(pushAccount + "@" + testPushHost)
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(w.dir, knownHostsFile), knownHosts(nil, testPushHost, k), 0o600); err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(t.TempDir(), "portal-red")
		if err := os.WriteFile(bin, []byte("binary"), 0o755); err != nil {
			t.Fatal(err)
		}
		w.ssh = filepath.Join(t.TempDir(), "no-ssh")
		r := w.run("gateway", "upgrade", "r1", testLogin, "--binary", bin)
		if r.code != exitFail || strings.Contains(r.err, warning) != need ||
			need && !strings.HasPrefix(r.err, warning) {
			t.Fatalf("need %v: exit %d\n%s", need, r.code, r.all())
		}
	}
}
