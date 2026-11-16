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

// fmtWorld is a world whose far end accepts every pushed file, stating the
// formats in formats and leaving out the grants leaveOut names, and keeps
// each file it is sent; bytes that are not a pushed file it refuses
// "spelling", stating the same formats, as red does, and counts in probes.
// Its machine b1 has an active wildcard apps.
type fmtWorld struct {
	*world
	formats  []int
	leaveOut []push.LeftOut
	files    [][]byte
	probes   int
}

func newFmtWorld(t *testing.T) *fmtWorld {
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
	w.must(0, "machine", "wildcard", "b1", "--label", "apps")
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

// Proves SPEC §6 ("Proposed for phase M"): when a machine's grant needs format 2 and its machine or the gateway is no longer known to read it, `push` refuses the whole push and signs nothing, for every machine of the gateway, so the gateway keeps the file it has.
func TestPushRefusedWholeForOneMachine(t *testing.T) {
	w := newFmtWorld(t)
	w.needFormat2()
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

// Proves SPEC §6 ("Proposed for phase M"): the admin reads a machine's report in format 2 as in format 1: `status` and `check` work with it, and it is the evidence that the machine reads format 2.
func TestFormat2ReportIsRead(t *testing.T) {
	w := newWorld(t)
	w.wantCheck()
	w.clk.Advance(time.Second)
	w.refresh("b1", func(r *grant.Report) { r.Format = 2 })
	w.refresh("b2", func(r *grant.Report) { r.Format = 2 })
	r := w.must(0, "status")
	if strings.Contains(r.out, "not this machine's report") || strings.Contains(r.out, "no report") {
		t.Fatalf("%q", r.out)
	}
	w.wantCheck()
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

// needFormat2 opens an unlisted link portal on b1 and makes a link for it,
// once the gateway and the machine are known to read format 2, so that b1's
// grant lists a credential and needs format 2.
func (w *fmtWorld) needFormat2() {
	w.t.Helper()
	w.gatewayReads2()
	w.machineReports(2)
	w.clk.Advance(time.Second)
	out := w.must(0, "open", "--on", "b1", "--to", "port:8091", "--access", "link").out
	name := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.HasSuffix(l, ".apps."+testZone) && !strings.ContainsAny(l, " \t") {
			name = l
		}
	}
	if name == "" {
		w.t.Fatalf("no name in %q", out)
	}
	w.clk.Advance(time.Second)
	w.must(0, "link", "new", name)
	if g, _ := w.lastGrant("b1"); g.Format != 2 {
		w.t.Fatalf("%+v", g)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): when a grant needs format 2 and the record of the gateway does not show it (its host replaced), `push` asks the gateway which formats it reads before refusing, and to a gateway that reads format 2 one push sends every machine's grant, with no portal closed; the formats are then recorded and not asked again.
func TestPushAfterHostReplaced(t *testing.T) {
	w := newFmtWorld(t)
	w.needFormat2()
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
	w := newFmtWorld(t)
	w.needFormat2()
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
		w := newFmtWorld(t)
		if need {
			w.needFormat2()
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
