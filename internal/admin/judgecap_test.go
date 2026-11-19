package admin

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/notify"
	"github.com/cmdruid/portalgun/internal/registry"
)

// hostileBlue is machine name with a report as hostile as validation lets
// it be: every certificate a report may list, each near its end and failing,
// every count risen, new state, a name served that the registry gives to
// another machine; and every name the registry gives it failing its check.
func hostileBlue(name string) blueFacts {
	rep := &grant.Report{
		Format: 1, PortalKey: "key", Time: jNow - 10, StateCreated: 1,
		Counts: grant.Counts{GrantsRefused: 1, Displacements: 1, Alarms: 1},
	}
	b := blueFacts{
		Name: name, Added: jNow - 10*jDay, Report: rep, ServedElsewhere: true,
		HasMemory: true, Memory: registry.CheckMemory{StateCreated: 2},
		RelayBad: true, RelayOld: true,
	}
	for i := range grant.MaxCertificates {
		rep.Certificates = append(rep.Certificates, grant.Certificate{
			Name: fmt.Sprintf("c%02d.%s.example.test", i, name), NotAfter: jNow + 1, Failures: 1_000_000, LastError: "e",
		})
	}
	for i := range grant.MaxNames {
		b.Names = append(b.Names, nameFacts{Name: fmt.Sprintf("n%02d.%s.example.test", i, name), Failure: "fails", Active: jNow - jDay})
	}
	return b
}

// late is a machine sorting after every hostile one, with one finding of its
// own.
func late(f checkFacts) blueFacts {
	b := f.Reds[0].Blues[0]
	b.Name = "zzz"
	b.RelayAhead = true
	return b
}

const lateFinding = "machine zzz: its newest report is dated ahead of the admin's clock: its clock is ahead, or the admin's is behind"

// Proves SPEC §8 ("A compromised machine"): one machine contributes at most maxMachineFindings findings, then one fixed finding that says how many more were left out, and its findings never displace a later machine's.
func TestJudgeCapsOneMachine(t *testing.T) {
	f := healthy()
	f.Reds[0].Blues = []blueFacts{hostileBlue("aaa"), late(f)}
	got := judgeFindings(f)
	var mine []string
	for _, l := range got {
		if strings.HasPrefix(l, "machine aaa: ") || strings.Contains(l, ".aaa.example.test: ") {
			mine = append(mine, l)
		}
	}
	if len(mine) != maxMachineFindings+1 {
		t.Fatalf("machine aaa has %d findings, want %d:\n%s", len(mine), maxMachineFindings+1, strings.Join(mine, "\n"))
	}
	if !strings.HasPrefix(mine[len(mine)-1], "machine aaa: ") || !strings.HasSuffix(mine[len(mine)-1], " more findings about this machine were left out; portalgun status shows its report") {
		t.Fatalf("last finding of aaa: %q", mine[len(mine)-1])
	}
	if got[len(got)-1] != lateFinding {
		t.Fatalf("the later machine's finding is not last: %q", got[len(got)-1])
	}
	if !slices.Contains(notifyLines(f), lateFinding) {
		t.Fatal("the later machine's finding is not given to the notify program")
	}
}

// Proves SPEC §9: when the findings are more than the notify program is given, each machine keeps a fair share, a later machine's finding among them, and the last line says how many were left out.
func TestNotifyLinesFairAcrossMachines(t *testing.T) {
	f := healthy()
	var blues []blueFacts
	for i := range 80 {
		blues = append(blues, hostileBlue(fmt.Sprintf("a%02d", i)))
	}
	f.Reds[0].Blues = append(blues, late(f))
	all := judgeFindings(f)
	if len(all) <= notify.MaxLines {
		t.Fatalf("only %d findings; the test needs more than %d", len(all), notify.MaxLines)
	}
	got := notifyLines(f)
	if len(got) != notify.MaxLines {
		t.Fatalf("%d lines given, want %d", len(got), notify.MaxLines)
	}
	if !slices.Contains(got, lateFinding) {
		t.Fatal("the later machine's finding is not given to the notify program")
	}
	for i := range 80 {
		if !slices.ContainsFunc(got, func(l string) bool { return strings.HasPrefix(l, fmt.Sprintf("machine a%02d: ", i)) }) {
			t.Fatalf("machine a%02d has no line", i)
		}
	}
	want := fmt.Sprintf("%d more findings were left out; portalgun check prints them all", len(all)-(notify.MaxLines-1))
	if got[len(got)-1] != want {
		t.Fatalf("last line %q, want %q", got[len(got)-1], want)
	}
}

func TestFairCut(t *testing.T) {
	g := func(prefix string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("%s%d", prefix, i)
		}
		return out
	}
	rows := []struct {
		name   string
		groups [][]string
		most   int
		want   []string
	}{
		// Proves SPEC §9: findings within the limit are given whole and in order.
		{"within", [][]string{g("a", 2), g("b", 1)}, 3, []string{"a0", "a1", "b0"}},
		// Proves SPEC §9: over the limit, a large group is cut before a small one is, and the last line says how many were left out.
		{"large cut first", [][]string{g("a", 10), g("b", 1)}, 4, []string{"a0", "a1", "b0", "8 more findings were left out; portalgun check prints them all"}},
		// Proves SPEC §9: over the limit, groups alike share alike, an earlier one taking a line left over.
		{"shared", [][]string{g("a", 5), g("b", 5), g("c", 5)}, 6, []string{"a0", "a1", "b0", "b1", "c0", "10 more findings were left out; portalgun check prints them all"}},
		// Proves SPEC §9: more groups than lines: the earliest each keep one.
		{"more groups than lines", [][]string{g("a", 1), g("b", 1), g("c", 1)}, 2, []string{"a0", "2 more findings were left out; portalgun check prints them all"}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			if got := fairCut(row.groups, row.most); !slices.Equal(got, row.want) {
				t.Fatalf("got  %q\nwant %q", got, row.want)
			}
		})
	}
}
