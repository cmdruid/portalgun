package red

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// acceptStart is the test clock's time when an acceptance test starts.
const acceptStart = 1_750_000_000

const day = 24 * 3600

// clockHost is a host whose service judges files by a test clock, and whose
// files are signed at that clock's time unless a test says otherwise.
func clockHost(t *testing.T) (*host, *testutil.Clock) {
	t.Helper()
	h := newHost(t)
	c := testutil.NewClock(time.Unix(acceptStart, 0))
	h.clock = c
	h.signedAt = acceptStart
	return h, c
}

// fileAt returns a file of the statement with serial and one grant for each
// of machines, all signed at the time at.
func (h *host) fileAt(at, serial int64, hosts map[*testPortal]string, order ...*testPortal) []byte {
	h.t.Helper()
	keep := h.signedAt
	defer func() { h.signedAt = keep }()
	h.signedAt = at
	var grants [][]byte
	for _, p := range order {
		grants = append(grants, h.grantFor(p, serial, hosts[p]))
	}
	return h.file(h.goodStatement(serial), grants...)
}

// mustRefuse pushes file and checks that it is refused for reason and that
// red's state is as it was.
func (h *host) mustRefuse(file []byte, reason string) {
	h.t.Helper()
	pushed, prev := h.stored("pushed"), h.stored("pushed.prev")
	a := h.push(file)
	if a.Result != push.Refused || a.Reason != reason || len(a.LeftOut) != 0 {
		h.t.Fatalf("answer %+v, want refused for %q", a, reason)
	}
	if !bytes.Equal(h.stored("pushed"), pushed) || !bytes.Equal(h.stored("pushed.prev"), prev) {
		h.t.Fatal("a refused file changed the state")
	}
}

func (h *host) mustAccept(file []byte) *push.Answer {
	h.t.Helper()
	a := h.push(file)
	if a.Result != push.Accepted {
		h.t.Fatalf("answer %+v, want accepted", a)
	}
	return a
}

// mustNoTunnel checks that red does not accept p's tunnel now.
func (h *host) mustNoTunnel(p *testPortal) {
	h.t.Helper()
	if _, err := h.dialBlue(p, nil); err == nil {
		h.t.Fatalf("red accepted the tunnel of machine %s", p.name)
	}
}

// Proves SPEC §10: red refuses a file whose statement has expired by its clock, with "expired", and the file in force stays.
func TestServiceRefusesExpired(t *testing.T) {
	h, _ := clockHost(t)
	h.run()
	a := newPortal(t, "alpha")
	hosts := map[*testPortal]string{a: "a.example.test"}
	h.mustAccept(h.fileAt(acceptStart, 1, hosts, a))
	// Signed 30 days and a minute ago: its 30 days ran out a minute ago.
	h.mustRefuse(h.fileAt(acceptStart-30*day-60, 2, hosts, a), push.ReasonExpired)
	h.mustTunnel(a)
}

// Proves SPEC §10: red refuses a file signed more than two minutes ahead of its clock, with "future", and accepts the same file once its clock has reached the signing time.
func TestServiceRefusesFuture(t *testing.T) {
	h, clk := clockHost(t)
	h.run()
	a := newPortal(t, "alpha")
	ahead := h.fileAt(acceptStart+180, 1, map[*testPortal]string{a: "a.example.test"}, a)
	h.mustRefuse(ahead, push.ReasonFuture)
	if h.stored("pushed") != nil {
		t.Fatal("a refused file was stored")
	}
	clk.Advance(180 * time.Second)
	h.mustAccept(ahead)
	h.mustTunnel(a)
}

// Proves SPEC §10: red refuses a file whose statement has a lower serial number than the one it holds, with "older", and its state is untouched.
func TestServiceRefusesOlder(t *testing.T) {
	h, clk := clockHost(t)
	h.run()
	a := newPortal(t, "alpha")
	hosts := map[*testPortal]string{a: "a.example.test"}
	first := h.fileAt(acceptStart, 1, hosts, a)
	h.mustAccept(first)
	clk.Advance(time.Minute)
	h.mustAccept(h.fileAt(acceptStart+60, 2, hosts, a))
	h.mustRefuse(first, push.ReasonOlder)
}

// Proves SPEC §10: the same serial number is accepted again only for the very same statement; another statement with it is refused with "older".
func TestServiceSameFileTwice(t *testing.T) {
	h, clk := clockHost(t)
	h.run()
	a := newPortal(t, "alpha")
	hosts := map[*testPortal]string{a: "a.example.test"}
	file := h.fileAt(acceptStart, 1, hosts, a)
	h.mustAccept(file)
	h.mustAccept(file)
	if !bytes.Equal(h.stored("pushed"), file) || h.stored("pushed.prev") != nil {
		t.Fatal("the same file again rewrote the state")
	}
	clk.Advance(time.Minute)
	h.mustRefuse(h.fileAt(acceptStart+60, 1, hosts, a), push.ReasonOlder)
	h.mustTunnel(a)
}

// Proves SPEC §10: a grant whose signing time is not the statement's is left out with "other-push", so an old grant put beside the newest statement cannot bring back a machine the admin removed; and the old file whole is refused as older.
//
// The story: push 1 holds machines A and B. Push 2 removes B. Someone who holds
// the locked account's SSH key, without the signing key, keeps push 1 and
// wants B back.
func TestServiceOldGrantBesideNewStatement(t *testing.T) {
	h, clk := clockHost(t)
	h.run()
	a, b := newPortal(t, "alpha"), newPortal(t, "beta")
	hosts := map[*testPortal]string{a: "a.example.test", b: "b.example.test"}

	// Push 1: A and B.
	push1 := h.fileAt(acceptStart, 1, hosts, a, b)
	h.mustAccept(push1)
	h.mustTunnel(b)

	// Push 2, an hour later: B is removed.
	clk.Advance(time.Hour)
	at2 := int64(acceptStart + 3600)
	h.signedAt = at2
	stmt2 := h.goodStatement(2)
	grantA2 := h.grantFor(a, 2, hosts[a])
	h.mustAccept(h.file(stmt2, grantA2))
	h.mustNoTunnel(b)

	// The attacker's file: push 2's statement, which red accepts, beside
	// push 1's grants, each still within its 30 days.
	h.signedAt = acceptStart
	grantA1 := h.grantFor(a, 1, hosts[a])
	grantB1 := h.grantFor(b, 1, hosts[b])
	ans := h.mustAccept(h.file(stmt2, grantA2, grantB1))
	if len(ans.LeftOut) != 1 || ans.LeftOut[0] != (push.LeftOut{Index: 1, Reason: push.GrantOtherPush}) {
		t.Fatalf("left out %+v, want B's old grant left out as other-push", ans.LeftOut)
	}
	h.mustNoTunnel(b) // B stays out
	h.mustTunnel(a)

	// Both old grants beside the new statement: both left out, in order.
	ans = h.mustAccept(h.file(stmt2, grantB1, grantA1))
	want := []push.LeftOut{{Index: 0, Reason: push.GrantOtherPush}, {Index: 1, Reason: push.GrantOtherPush}}
	if len(ans.LeftOut) != 2 || ans.LeftOut[0] != want[0] || ans.LeftOut[1] != want[1] {
		t.Fatalf("left out %+v, want %+v", ans.LeftOut, want)
	}
	h.mustNoTunnel(b)

	// The attacker replays push 1 whole: refused as older.
	h.mustRefuse(push1, push.ReasonOlder)
	h.mustNoTunnel(b)

	// A restart loads the stored file without B's old grant either.
	h.stopService()
	h.run()
	h.mustNoTunnel(b)
}

// Proves SPEC §10: after a restart on the same state red still holds the statement of the stored file, and refuses an older file.
func TestServiceOlderAfterRestart(t *testing.T) {
	h, clk := clockHost(t)
	h.run()
	a := newPortal(t, "alpha")
	hosts := map[*testPortal]string{a: "a.example.test"}
	first := h.fileAt(acceptStart, 1, hosts, a)
	h.mustAccept(first)
	clk.Advance(time.Minute)
	h.mustAccept(h.fileAt(acceptStart+60, 2, hosts, a))
	h.stopService()

	h.run()
	h.mustRefuse(first, push.ReasonOlder)
	h.mustTunnel(a)
}

// Proves SPEC §10: a stored file is loaded on start without the rules of time, and a line is logged if its statement has expired.
func TestServiceStoredExpired(t *testing.T) {
	h, clk := clockHost(t)
	h.run()
	a := newPortal(t, "alpha")
	h.mustAccept(h.fileAt(acceptStart, 1, map[*testPortal]string{a: "a.example.test"}, a))
	h.stopService()

	clk.Advance(31 * day * time.Second)
	h.run()
	h.mustTunnel(a) // red serves it; each machine judges its expiry
	testutil.Eventually(t, within, "the expired statement logged", func() bool {
		return bytes.Contains([]byte(h.log.String()), []byte("statement has expired"))
	})
}

// Proves SPEC §10: a red with no stored file holds nothing to compare with, and accepts any file within the rules of time.
//
// This is the case the SPEC names as remaining: a red that has been rebuilt
// takes an earlier file still within its thirty days.
func TestServiceRebuiltAcceptsAny(t *testing.T) {
	h, clk := clockHost(t)
	h.run()
	a, b := newPortal(t, "alpha"), newPortal(t, "beta")
	hosts := map[*testPortal]string{a: "a.example.test", b: "b.example.test"}
	push1 := h.fileAt(acceptStart, 1, hosts, a, b)
	h.mustAccept(push1)
	clk.Advance(time.Hour)
	h.mustAccept(h.fileAt(acceptStart+3600, 2, hosts, a))
	h.stopService()

	// The same red rebuilt: its keys and configuration kept, its pushed
	// files lost.
	for _, name := range []string{"pushed", "pushed.prev"} {
		if err := h.state.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	h.run()
	h.mustAccept(push1)
	h.mustTunnel(b)
}

// mustRefuseNaming pushes file naming expect, and checks that it is refused
// for reason, that the answer names held as what red holds, and that red's
// state is as it was.
func (h *host) mustRefuseNaming(expect string, file []byte, reason, held string) {
	h.t.Helper()
	pushed, prev := h.stored("pushed"), h.stored("pushed.prev")
	a := h.pushNaming(expect, file)
	if a.Result != push.Refused || a.Reason != reason || a.Held != held || len(a.LeftOut) != 0 {
		h.t.Fatalf("answer %+v, want refused for %q holding %q", a, reason, held)
	}
	if !bytes.Equal(h.stored("pushed"), pushed) || !bytes.Equal(h.stored("pushed.prev"), prev) {
		h.t.Fatal("a refused file changed the state")
	}
}

// Proves SPEC §10: a push that names the statement red holds is accepted, and the answer names the new statement as the one red holds.
func TestServiceHeldNamed(t *testing.T) {
	h, clk := clockHost(t)
	h.run()
	a := newPortal(t, "alpha")
	hosts := map[*testPortal]string{a: "a.example.test"}
	first := h.pushNaming(push.ExpectNone, h.fileAt(acceptStart, 1, hosts, a))
	if first.Result != push.Accepted || first.Held == "" {
		t.Fatalf("first push naming none: %+v", first)
	}
	clk.Advance(time.Minute)
	second := h.pushNaming(first.Held, h.fileAt(acceptStart+60, 2, hosts, a))
	if second.Result != push.Accepted || second.Held == "" || second.Held == first.Held {
		t.Fatalf("second push naming the first: %+v", second)
	}
	// The same file again, naming what red now holds, which is its own statement.
	if again := h.pushNaming(second.Held, h.fileAt(acceptStart+60, 2, hosts, a)); again.Result != push.Accepted || again.Held != second.Held {
		t.Fatalf("the same file again: %+v", again)
	}
	h.mustTunnel(a)
}

// Proves SPEC §10: a push that names another statement than the one red holds is refused.
func TestServiceHeldDiffers(t *testing.T) {
	h, clk := clockHost(t)
	h.run()
	a, b := newPortal(t, "alpha"), newPortal(t, "beta")
	// Proves SPEC §10: a push that names a statement while red holds none is refused, and the answer says red holds none.
	h.mustRefuseNaming(grantHashOf("a statement red never held"), h.fileAt(acceptStart, 1, map[*testPortal]string{a: "a.example.test"}, a), push.ReasonHeldDiffers, "")
	if h.stored("pushed") != nil {
		t.Fatal("a refused file was stored")
	}
	first := h.pushNaming(push.ExpectNone, h.fileAt(acceptStart, 1, map[*testPortal]string{a: "a.example.test"}, a))
	clk.Advance(time.Minute)
	second := h.pushNaming(first.Held, h.fileAt(acceptStart+60, 2, map[*testPortal]string{a: "a.example.test", b: "b.example.test"}, a, b))
	if first.Result != push.Accepted || second.Result != push.Accepted {
		t.Fatalf("the first two pushes: %+v %+v", first, second)
	}
	clk.Advance(time.Minute)
	third := h.fileAt(acceptStart+120, 3, map[*testPortal]string{a: "a.example.test"}, a)
	// Proves SPEC §10: a push that names a statement red held before, not the one it holds now, is refused.
	h.mustRefuseNaming(first.Held, third, push.ReasonHeldDiffers, second.Held)
	// Proves SPEC §10: a push that names none while red holds a statement is refused.
	h.mustRefuseNaming(push.ExpectNone, third, push.ReasonHeldDiffers, second.Held)
	// Proves SPEC §10: the statement a push names is compared before any other rule: an expired file naming the wrong one is refused held-differs.
	h.mustRefuseNaming(first.Held, h.fileAt(acceptStart-30*day-60, 4, map[*testPortal]string{a: "a.example.test"}, a), push.ReasonHeldDiffers, second.Held)
	// What red serves is the second file still: beta is there.
	h.mustTunnel(b)
	h.mustTunnel(a)
}

// Proves SPEC §10: a push that names any is not compared with what red holds, and every other rule still applies: an older file is refused as older.
func TestServiceHeldAny(t *testing.T) {
	h, clk := clockHost(t)
	h.run()
	a := newPortal(t, "alpha")
	hosts := map[*testPortal]string{a: "a.example.test"}
	old := h.fileAt(acceptStart, 1, hosts, a)
	first := h.pushNaming(push.ExpectAny, old)
	if first.Result != push.Accepted {
		t.Fatalf("any on an empty red: %+v", first)
	}
	clk.Advance(time.Minute)
	second := h.pushNaming(push.ExpectAny, h.fileAt(acceptStart+60, 2, hosts, a))
	if second.Result != push.Accepted || second.Held == first.Held {
		t.Fatalf("any on a red that holds a statement: %+v", second)
	}
	h.mustRefuseNaming(push.ExpectAny, old, push.ReasonOlder, second.Held)
	h.mustRefuseNaming(push.ExpectAny, h.fileAt(acceptStart-30*day-60, 3, hosts, a), push.ReasonExpired, second.Held)
}

// Proves SPEC §10: what a push replaces is read strictly from the spool: a request whose first line is not in its form is refused, and changes nothing.
func TestServiceRequestNotInForm(t *testing.T) {
	h, _ := clockHost(t)
	h.run()
	a := newPortal(t, "alpha")
	file := h.fileAt(acceptStart, 1, map[*testPortal]string{a: "a.example.test"}, a)
	for _, req := range [][]byte{file, append([]byte("NONE\n"), file...), append([]byte("none \n"), file...)} {
		b, err := push.Submit(context.Background(), h.spool, push.KindPush, req, fastPush)
		if err != nil {
			t.Fatal(err)
		}
		ans, err := push.ParseAnswer(b)
		if err != nil || ans.Result != push.Refused || ans.Reason != push.ReasonSpelling || ans.Held != "" {
			t.Fatalf("answer %v %+v", err, ans)
		}
	}
	if h.stored("pushed") != nil {
		t.Fatal("a request not in its form was stored")
	}
}

// grantHashOf is the hash of a statement payload that red never saw.
func grantHashOf(s string) string { return push.FileHash([]byte(s)) }
