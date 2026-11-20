package admin

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Proves SPEC §6 ("Proposed for phase P"): a report with no network field means the machine's start-up test found that its unit confines the network, since portal-blue refuses to run where it does not unless set up with --allow-unconfined; status prints exactly that line, with no finding after it for a machine set up to run where its unit confines it (D-14).
func TestStatusReportWithNoNetworkFieldSaysConfinedAtStart(t *testing.T) {
	w := newWorld(t)
	w.res.caa[testZone] = []CAARecord{{Tag: "issue", Value: ";"}}
	w.clk.Advance(time.Minute)
	w.refresh("b1", func(r *grant.Report) { r.Network = "" })
	out := w.run("status").out
	const want = "machine b1: its start-up test found that its unit confines the network\n"
	i := strings.Index(out, want)
	if i < 0 {
		t.Fatalf("%s", out)
	}
	if strings.Contains(out, "does not confine the network") || strings.Contains(out, "disagree") {
		t.Fatalf("%s", out)
	}
	if rest := out[i+len(want):]; strings.HasPrefix(rest, "machine b1: ") {
		t.Fatalf("a finding follows: %q", rest)
	}
}

// Proves SPEC §5 ("Proposed for phase P"): `machine issuer-account` is refused while the machine holds a wildcard portal, in a fixed sentence, and records nothing (P-C2).
func TestIssuerAccountRefusedWithAWildcardPortal(t *testing.T) {
	f := wpFixture(t)
	f.must(0, "open", "b1", wpSocket, "--open", "--wildcard", "sites")
	line := f.accountLine("b1", wildAuthority, wildAcct1)
	r := f.runIn(line+"\n", "machine", "issuer-account", "b1")
	const want = "portalgun: refused: registry: invalid: the machine holds a wildcard portal, whose CAA record names its account: remove it first\n"
	if r.code != exitFail || r.out != "" || r.err != want {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if l := f.must(0, "machine", "list").out; strings.Contains(l, "wildcard "+wildAuthority) {
		t.Fatalf("%q", l)
	}
}

// Proves SPEC §9 ("Proposed for phase P"): `machine issuer-account` at a terminal asks for the account line with its own prompt, with echo on, and records it; a terminal that cannot be read is refused in a fixed sentence that repeats nothing, and nothing is recorded (D-2a).
func TestIssuerAccountFromTheTerminal(t *testing.T) {
	f := wpFixture(t)
	line := f.accountLine("b1", wildAuthority, wildAcct1)
	f.term = &fakeTerminal{err: errors.New("terminal gone")}
	r := f.runIn("", "machine", "issuer-account", "b1")
	if r.code != exitFail || r.out != "" || r.err != pastedAccount.prompt+"\nportalgun: "+pastedAccount.unread+"\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if l := f.must(0, "machine", "list").out; strings.Contains(l, "wildcard "+wildAuthority) {
		t.Fatalf("%q", l)
	}
	f.term = &fakeTerminal{line: line + "\n"}
	r = f.runIn("", "machine", "issuer-account", "b1")
	if r.code != exitOK || !strings.HasPrefix(r.err, pastedAccount.prompt) || strings.Contains(r.all(), line) {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if tt := f.term.(*fakeTerminal); tt.visible != 1 || tt.reads != 0 {
		t.Fatalf("visible %d, hidden %d", tt.visible, tt.reads)
	}
	if l := f.must(0, "machine", "list").out; !strings.Contains(l, "wildcard "+wildAuthority+" "+wildAcct1) {
		t.Fatalf("%q", l)
	}
}
