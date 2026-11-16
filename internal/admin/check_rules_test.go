package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/registry"
)

const aheadFinding = "machine b1: its newest report is dated ahead of the admin's clock: its clock is ahead, or the admin's is behind"

// Proves SPEC §9: a report dated more than two minutes ahead of the admin's clock is a finding but is not kept as the newest, so the next honest report is believed.
func TestCheckReportAheadNotKept(t *testing.T) {
	w := newWorld(t)
	w.wantCheck()
	w.refresh("b1", func(r *grant.Report) { r.Time = w.nowUnix() + 365*86400 })
	w.wantCheck(aheadFinding)
	w.clk.Advance(time.Minute)
	w.refresh("b1", nil)
	w.refresh("b2", nil)
	w.wantCheck()
}

// Proves SPEC §9: a registry that already holds a report dated far ahead treats it as absent, and the next good report takes its place.
func TestCheckHealsReportAhead(t *testing.T) {
	w := newWorld(t)
	w.wantCheck()
	b := w.keys["b1"]
	future := w.nowUnix() + 365*86400
	env := w.seal(w.report(b, func(r *grant.Report) { r.Time = future }), b.signer)
	w.withReg(func(r *registry.Registry) {
		// As it was kept before the rule: seen by a clock that was ahead too.
		if kept, err := r.SaveReport("b1", env, future, future); err != nil || !kept {
			t.Fatal(kept, err)
		}
	})
	w.clk.Advance(time.Minute)
	w.refresh("b1", nil)
	w.refresh("b2", nil)
	w.wantCheck()
}

// Proves SPEC §9: an active name for which its machine's report lists no certificate is a finding, once the name has been active for an hour and the report was made an hour after.
func TestCheckNothingServed(t *testing.T) {
	w := newWorld(t)
	w.clk.Advance(2 * time.Hour)
	w.refresh("b1", func(r *grant.Report) { r.Certificates = []grant.Certificate{} })
	w.refresh("b2", nil)
	w.wantCheck("name app.example.test: its machine reports no certificate for it")
}

// Proves SPEC §9: a resolver that does not vouch for its answer is named as such by check, name verify and red init.
func TestUnvouchedAnswers(t *testing.T) {
	w := newWorld(t)
	w.res.nsErr = ErrNotValidated
	w.res.caaErr["app.example.test"] = ErrNotValidated
	w.wantCheck(
		"zone example.test: "+msgUnvouched,
		"name app.example.test: "+msgUnvouched,
	)

	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.must(0, "name", "add", "app.example.test", "--blue", "b1", "--mode", "open", "--port", "80")
	f.res.publish("app.example.test")
	f.res.caaErr["app.example.test"] = ErrNotValidated
	r := f.run("name", "verify", "app.example.test")
	if r.code != exitFail || !strings.Contains(r.err, "stays pending: "+msgUnvouched) {
		t.Fatalf("name verify: exit %d %q", r.code, r.err)
	}

	g := newFixture(t)
	key := g.adminKeyFromInit()
	h := startRed(t, key, g.clk)
	g.tr.inner = h
	g.res.dsErr = ErrNotValidated
	r = g.run("red", "init", "r1", testDest, "--zone", testZone, "--prepared", h.pub.String())
	if r.code != exitFail || !strings.Contains(r.err, msgUnvouched) {
		t.Fatalf("red init: exit %d %q", r.code, r.err)
	}
}
