package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
)

// acceptAll answers every push as accepted, stating formats as a red of
// another version would (written over the one list an answer may state).
func acceptAll(formats string) Transport {
	return transportFunc(func(_ context.Context, _ string, file []byte) ([]byte, error) {
		a := push.Answer{Format: push.Format, Formats: push.SupportedFormats(), File: push.FileHash(file), Result: push.Accepted, Held: stmtHashOf(file), LeftOut: []push.LeftOut{}}
		b, err := a.Marshal()
		return []byte(strings.Replace(string(b), `"formats":[3]`, `"formats":`+formats, 1)), err
	})
}

// Proves SPEC §6 ("Proposed for phase N"): an answer from a red of phase M (formats [1,2]) is recorded as a push that did not go through: it is no usable answer, its formats are not stored, and the next push to a red of this version is signed and accepted.
func TestRedFormatsAreAdvice(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	var before []int
	f.withReg(func(reg *registry.Registry) {
		red, _ := reg.GetRed("r1")
		before = red.Formats
	})
	real := f.tr.inner
	f.tr.inner = acceptAll("[1,2]")
	r := f.run("push")
	if r.code != exitPending || !strings.Contains(r.out, "the gateway gave no usable answer") {
		t.Fatalf("exit %d\n%s", r.code, r.all())
	}
	f.withReg(func(reg *registry.Registry) {
		red, _ := reg.GetRed("r1")
		p, _ := reg.GetPush("r1")
		// The formats stored are still those of the last usable answer.
		if !slices.Equal(red.Formats, before) || slices.Contains(red.Formats, 2) || p.Outcome != registry.OutcomeNoAnswer {
			t.Fatalf("formats %v, outcome %s", red.Formats, p.Outcome)
		}
	})
	f.tr.inner = real
	f.must(exitOK, "push")
}

// Proves SPEC §6 ("Proposed for phase N"): a registry that holds formats from red that leave out the one this program writes still signs and pushes: what the registry stores of red's formats is not read.
func TestStoredFormatsDoNotStopSigning(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.withReg(func(reg *registry.Registry) {
		p, err := reg.GetPush("r1")
		if err != nil {
			t.Fatal(err)
		}
		err = reg.RecordPush("r1", f.clk.Now().Unix(), registry.OutcomeAccepted, "", &registry.Accepted{
			Formats: []int{2, 3}, Statement: p.Statement, StatementSigned: p.StatementSigned})
		if err != nil {
			t.Fatal(err)
		}
	})
	before := f.red.pushedBytes()
	f.must(exitOK, "push")
	if string(f.red.pushedBytes()) == string(before) {
		t.Fatal("nothing new was pushed")
	}
	f.withReg(func(reg *registry.Registry) {
		// The gateway's own answer replaces the stored formats.
		if red, _ := reg.GetRed("r1"); !slices.Equal(red.Formats, push.SupportedFormats()) {
			t.Fatalf("formats %v", red.Formats)
		}
	})
}

// Proves SPEC §10: two pushes never share a signing time: with the clock standing still the second waits and is signed one second after the first.
func TestPushesNeverShareASigningTime(t *testing.T) {
	f := newFixture(t)
	var waited time.Duration
	f.wait = func(_ context.Context, d time.Duration) error {
		waited += d
		f.clk.Advance(d)
		return nil
	}
	f.initRed(nil)
	f.addBlue("b1")
	first := f.red.open(f.adminKey)
	waited = 0
	f.must(exitOK, "push")
	second := f.red.open(f.adminKey)
	if second.Statement.Signed != first.Statement.Signed+1 || second.Grants[0].Grant.Signed != second.Statement.Signed {
		t.Fatalf("signed %d, then %d (grant %d)", first.Statement.Signed, second.Statement.Signed, second.Grants[0].Grant.Signed)
	}
	if waited <= 0 || waited > 2*time.Second {
		t.Fatalf("waited %v", waited)
	}
}

// Proves SPEC §4 "serial numbers": a clock more than two seconds behind the newest signing time is refused without waiting it out.
func TestClockBehindIsNotWaitedOut(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	var waited time.Duration
	f.wait = func(_ context.Context, d time.Duration) error { waited += d; return nil }
	f.clk.SetWall(f.clk.Now().Add(-time.Minute))
	r := f.run("push")
	if r.code != exitFail || !strings.Contains(r.err, "--reset-clock") || waited != 0 {
		t.Fatalf("exit %d, waited %v: %s", r.code, waited, r.all())
	}
}

// Proves SPEC §4 "serial numbers": one push gives its statement and every grant one serial number, so a burst of pushes to many machines keeps the serial number at the clock.
func TestSerialsInABurst(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	const portals, pushes = 100, 20
	f.withReg(func(reg *registry.Registry) {
		for i := range portals {
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			fp := make([]byte, 32)
			rand.Read(fp)
			p := pairing.Pair{
				Format: pairing.Format, PortalKey: signed.EncodeText(pub), CertificateKey: signed.EncodeText(fp),
				Authority: testAuthority, Account: f.nextAccount(), Formats: []int{pairing.GrantFormat},
			}
			if err := reg.AddBlueAt(fmt.Sprintf("b%d", i), "r1", p, f.clk.Now().Unix()); err != nil {
				t.Fatal(err)
			}
		}
	})
	f.tr.inner = acceptAll("[3]")
	for range pushes {
		f.must(exitOK, "push")
	}
	f.withReg(func(reg *registry.Registry) {
		sg, _ := reg.GetSigning()
		if now := f.clk.Now().Unix(); sg.LastSerial > now+2 {
			t.Fatalf("serial %d is %d seconds ahead of the clock", sg.LastSerial, sg.LastSerial-now)
		}
		st, _ := reg.IssuedStatements("r1")
		for _, b := range []string{"b0", "b99"} {
			g, _ := reg.IssuedGrants(b)
			if len(g) == 0 || g[0].Held.Serial != st[0].Held.Serial {
				t.Fatalf("%s: grant serial is not the statement's", b)
			}
		}
	})
}
