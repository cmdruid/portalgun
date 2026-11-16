package admin

import (
	"fmt"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

const fullRule = "this machine already holds the most names a machine may (40)"

// Proves SPEC §8 ("The most names a machine holds"): a request is judged
// not valid, with a fixed reason, once its machine holds grant.MaxNames.
func TestJudgeRequestPortalFull(t *testing.T) {
	q := req(1, "a.example.test", grant.ModeOpen, 8080, "svc", 1001)
	if got := judgeRequest(q, requestFacts{Zone: testZone, Held: grant.MaxNames - 1, Now: judgeNow}); got != "" {
		t.Fatalf("one below the most: %q", got)
	}
	if got := judgeRequest(q, requestFacts{Zone: testZone, Held: grant.MaxNames, Now: judgeNow}); got != fullRule {
		t.Fatalf("at the most: %q", got)
	}
	u := grant.Account{Name: "svc", UID: 1001}
	f := requestFacts{Zone: testZone, Held: grant.MaxNames, Now: judgeNow, Under: &u}
	if got := judgeRequest(req(2, "x.apps.example.test", grant.ModeOpen, 8080, "svc", 1001), f); got != fullRule {
		t.Fatalf("under a wildcard: %q", got)
	}
}

// Proves SPEC §8 ("The most names a machine holds"): `name add` of a static
// name and of a fixed name, and `request approve` of each, are refused with a
// fixed sentence once the machine holds grant.MaxNames, and change nothing.
func TestNameAddAndApproveRefusedAtMaxNames(t *testing.T) {
	w := newWorld(t)
	w.must(0, "name", "add", wildName, "--blue", "b1", "--account", "svc:1001")
	w.publishWildcard("apps", "b1")
	w.must(0, "name", "verify", wildName)
	w.clk.Advance(60e9)
	// app.example.test is the world's first name of b1.
	for i := 1; i < grant.MaxNames; i++ {
		w.must(0, "name", "add", fmt.Sprintf("s%d.example.test", i), "--blue", "b1", "--mode", "open", "--port", fmt.Sprint(3000+i))
	}
	before := w.must(0, "name", "list").out
	want := "portalgun: refused: registry: invalid: " + fullRule + "\n"
	if r := w.run("name", "add", "extra.example.test", "--blue", "b1", "--mode", "open", "--port", "4000"); r.code != 1 || r.out != "" || r.err != want {
		t.Fatalf("static: exit %d, %q, %q", r.code, r.out, r.err)
	}
	if r := w.run("name", "add", "extra.apps.example.test", "--mode", "open", "--port", "4000"); r.code != 1 || r.out != "" || r.err != want {
		t.Fatalf("fixed: exit %d, %q, %q", r.code, r.out, r.err)
	}
	if after := w.must(0, "name", "list").out; after != before {
		t.Fatalf("names changed:\n%s\nto\n%s", before, after)
	}
	w.refresh("b1", func(rp *grant.Report) {
		rp.Requests = []grant.Request{
			req(1, "asked.example.test", grant.ModeOpen, 4001, "svc", 1001),
			req(2, "asked.apps.example.test", grant.ModeOpen, 4002, "svc", 1001),
		}
	})
	if l := w.must(0, "request", "list").out; strings.Count(l, fullRule) != 2 {
		t.Fatalf("request list: %q", l)
	}
	refusal := "portalgun: refused: the request is not valid: " + fullRule + "\n"
	w.refusedUnchanged(refusal, "b1", reqID(1))
	w.refusedUnchanged(refusal, "b1", reqID(2))
}
