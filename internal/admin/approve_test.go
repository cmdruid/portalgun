package admin

import (
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/registry"
)

// actionCount is how many actions the registry has recorded.
func (w *world) actionCount() int {
	w.t.Helper()
	n := 0
	w.withReg(func(r *registry.Registry) {
		acts, err := r.Actions(1000)
		if err != nil {
			w.t.Fatal(err)
		}
		n = len(acts)
	})
	return n
}

// Proves SPEC §9 ("Proposed for phase L"): the references <machine>/<id> split at the slash, and an identifier of fewer than 8 hex digits, not hex, or longer than 32 is refused with a fixed text (L-11).
func TestSplitRequestRef(t *testing.T) {
	for _, row := range []struct {
		ref, blue, id, why string
	}{
		{"b1/" + reqID(1), "b1", reqID(1), ""},
		{"b1/10000000", "b1", "10000000", ""},
		{"b1/1000000", "", "", msgShortID},
		{"b1/", "", "", msgBadRef},
		{"/10000000", "", "", msgBadRef},
		{"b1", "", "", msgBadRef},
		{"b1/1000000g", "", "", msgBadID},
		{"b1/1000000A", "", "", msgBadID},
		{"b1/" + strings.Repeat("a", 33), "", "", msgBadID},
		{"b1/10000000/", "", "", msgBadID},
	} {
		blue, id, why := splitRequestRef(row.ref)
		if blue != row.blue || id != row.id || why != row.why {
			t.Errorf("%q: %q %q %q", row.ref, blue, id, why)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): an identifier prefix matches exactly one request of the machine: none and more than one are fixed refusals (L-11).
func TestMatchRequest(t *testing.T) {
	ids := []string{"abcd0000" + strings.Repeat("0", 24), "abcd1111" + strings.Repeat("0", 24), "ffff0000" + strings.Repeat("0", 24)}
	for _, row := range []struct {
		id   string
		at   int
		why  string
		note string
	}{
		{"ffff0000", 2, "", "one"},
		{ids[0], 0, "", "full"},
		{"abcd0000", 0, "", "the first of two with a start in common"},
		{"abcd", -1, msgManyRequest, "more than one"},
		{"12345678", -1, msgNoRequest, "none"},
	} {
		at, why := matchRequest(row.id, ids, nil)
		if at != row.at || why != row.why {
			t.Errorf("%s: %d %q", row.note, at, why)
		}
	}
	// Proves SPEC §6 ("Proposed for phase M"): a prefix must start one identifier among the report's and those the admin remembers for the machine: one that starts a remembered identifier besides the report's is more than one, one that starts only a remembered identifier is none, and the report's own identifiers remembered again count once.
	gone := "abcd0000" + strings.Repeat("e", 24)
	for _, row := range []struct {
		id         string
		remembered []string
		at         int
		why        string
	}{
		{"abcd0000", []string{gone}, -1, msgManyRequest},
		{"abcd0000", []string{ids[0], ids[1]}, 0, ""},
		{"abcd0000e", []string{gone}, -1, msgNoRequest},
		{ids[0], []string{gone}, 0, ""},
		{"ffff0000", []string{gone, ids[2]}, 2, ""},
	} {
		at, why := matchRequest(row.id, ids, row.remembered)
		if at != row.at || why != row.why {
			t.Errorf("%s with %v: %d %q", row.id, row.remembered, at, why)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): requests prints as many digits of an identifier as start no other identifier of the report or remembered for the machine, and never fewer than 8.
func TestUniquePrefix(t *testing.T) {
	a := "abcd1234" + strings.Repeat("0", 24)
	b := "abcd1234" + strings.Repeat("e", 24)
	c := "abcd12340" + strings.Repeat("f", 23)
	for _, row := range []struct {
		id     string
		others []string
		want   string
	}{
		{a, nil, "abcd1234"},
		{a, []string{a}, "abcd1234"},
		{a, []string{"abcd1235" + strings.Repeat("0", 24)}, "abcd1234"},
		{a, []string{b}, "abcd12340"},
		{b, []string{a, c}, "abcd1234e"},
		{a, []string{b, c}, "abcd123400"},
		{c, []string{a}, "abcd12340f"},
	} {
		if got := uniquePrefix(row.id, row.others); got != row.want {
			t.Errorf("%s among %v: %q, want %q", row.id, row.others, got, row.want)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): a prefix of an identifier selects the one request of that machine that starts so, and never another machine's request; none and more than one are fixed refusals that change nothing, for approve and dismiss alike (L-11).
func TestRequestPrefixIsOfThatMachine(t *testing.T) {
	w := newWorld(t)
	a := req(1, "one.example.test", grant.ModeOpen, 8080, "svc", 1001)
	a.ID = "abcdef011" + strings.Repeat("0", 23)
	b := req(2, "two.example.test", grant.ModeOpen, 8081, "svc", 1001)
	b.ID = "abcdef012" + strings.Repeat("0", 23)
	c := req(3, "three.example.test", grant.ModeOpen, 8082, "svc", 1001)
	c.ID = "77770000" + strings.Repeat("0", 24)
	other := req(4, "four.example.test", grant.ModeOpen, 8083, "svc", 1001)
	other.ID = "55550000" + strings.Repeat("0", 24)
	w.refresh("b1", func(rp *grant.Report) { rp.Requests = []grant.Request{c, a, b} })
	w.refresh("b2", func(rp *grant.Report) { rp.Requests = []grant.Request{other} })
	w.must(0, "requests")
	before, actions := w.must(0, "list").out, w.actionCount()
	for _, verb := range [][]string{{"approve", "--yes"}, {"dismiss"}} {
		many := w.run(append(verb, "b1/abcdef01")...)
		if many.code != exitFail || many.out != "" || many.err != "portalgun: "+msgManyRequest+"\n" {
			t.Errorf("%v many: %d %q %q", verb, many.code, many.out, many.err)
		}
		// Another machine's request is not a candidate, whatever its prefix.
		none := w.run(append(verb, "b1/55550000")...)
		if none.code != exitFail || none.out != "" || none.err != "portalgun: "+msgNoRequest+"\n" {
			t.Errorf("%v none: %d %q %q", verb, none.code, none.out, none.err)
		}
		none = w.run(append(verb, "b1/00000000")...)
		if none.code != exitFail || none.err != "portalgun: "+msgNoRequest+"\n" {
			t.Errorf("%v none: %d %q", verb, none.code, none.err)
		}
	}
	if w.must(0, "list").out != before || w.actionCount() != actions {
		t.Fatal("a refusal changed something")
	}
	// A prefix that starts one of that machine's requests is that request.
	r := w.must(0, "approve", "b1/77770000", "--yes")
	if r.code != 0 {
		t.Fatal("no approval")
	}
	if !strings.Contains(r.out, "request: "+c.ID+", made ") || !strings.Contains(r.out, "portal: three.example.test\n") {
		t.Fatalf("%q", r.out)
	}
	if d := w.must(0, "dismiss", "b1/abcdef011"); d.out != "request "+a.ID+" dismissed\n" {
		t.Fatalf("%q", d.out)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): after every check that can refuse the request has passed, approve prints the machine, the identifier and when it was made, the account, what it leads to, the portal and the access, each on its own line, and asks `Sign and publish? [y/N] `; only y or yes, in any case and with the space around it ignored, goes on (L-12).
func TestApproveAsks(t *testing.T) {
	for _, row := range []struct {
		stdin string
		yes   bool
	}{
		{"y\n", true},
		{" YES\n", true},
		{"Yes\r\n", true},
		{"\ty \n", true},
		{"y", true},
		{"yes please\n", false},
		{"n\n", false},
		{"\n", false},
		{"yy\n", false},
		{"", false},
	} {
		w, _ := requestWorld(t)
		w.must(0, "requests")
		before, actions, pushed := w.must(0, "list").out, w.actionCount(), string(w.red.pushedBytes())
		r := w.runIn(row.stdin, "approve", "b1/"+reqID(1))
		lines := strings.Split(strings.TrimSuffix(r.out, "\n"), "\n")
		shown := []string{
			"machine: b1",
			"request: " + reqID(1) + ", made ",
			"account: svc (1001)",
			"leads to: port 8080",
			"portal: open1.example.test",
			"access: public",
		}
		for i, want := range shown {
			if len(lines) <= i || !strings.HasPrefix(lines[i], want) {
				t.Fatalf("%q: line %d of %q is not %q", row.stdin, i, r.out, want)
			}
		}
		if len(lines) < 7 || !strings.HasPrefix(lines[6], "Sign and publish? [y/N] ") {
			t.Fatalf("%q: no question in %q", row.stdin, r.out)
		}
		if row.yes {
			if r.code != exitOK || !strings.Contains(r.out, "Add these two records:") || strings.Contains(r.err, "not approved") {
				t.Errorf("%q: %d %q %q", row.stdin, r.code, r.out, r.err)
			}
			continue
		}
		if r.code != exitFail || r.err != "not approved\n" || strings.Contains(r.out, "Add these two records:") {
			t.Errorf("%q: %d %q %q", row.stdin, r.code, r.out, r.err)
		}
		if w.must(0, "list").out != before || w.actionCount() != actions || string(w.red.pushedBytes()) != pushed {
			t.Errorf("%q: something changed", row.stdin)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): `--yes` skips the question but not the lines (L-12).
func TestApproveYesPrintsTheLines(t *testing.T) {
	w, _ := requestWorld(t)
	w.must(0, "requests")
	r := w.must(0, "approve", "b1/"+reqID(1), "--yes")
	if strings.Contains(r.out, "Sign and publish?") {
		t.Fatalf("asked: %q", r.out)
	}
	for _, want := range []string{"machine: b1\n", "request: " + reqID(1) + ", made ", "account: svc (1001)\n", "leads to: port 8080\n", "portal: open1.example.test\n", "access: public\n"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("missing %q in %q", want, r.out)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the question comes only after every check that can refuse the request: a request that is not valid, not listed, or lapsed is refused with the same fixed text and exit status as before, and nothing is printed of it (L-12).
func TestApproveQuestionComesLast(t *testing.T) {
	w, _ := requestWorld(t)
	// Not listed.
	r := w.runIn("y\n", "approve", "b1/"+reqID(1))
	if r.code != exitFail || r.out != "" || !strings.Contains(r.err, "run `portalgun requests` first") {
		t.Fatalf("not listed: %d %q %q", r.code, r.out, r.err)
	}
	w.must(0, "requests")
	// Not valid: the name is in another label's place.
	r = w.runIn("y\n", "approve", "b1/"+reqID(3))
	if r.code != exitFail || r.out != "" || !strings.Contains(r.err, "the request is not valid") {
		t.Fatalf("not valid: %d %q %q", r.code, r.out, r.err)
	}
	// Lapsed.
	w.clk.Advance(8 * day)
	w.again(func(rp *grant.Report) {
		rp.Requests = []grant.Request{req(1, "open1.example.test", grant.ModeOpen, 8080, "svc", 1001)}
	})
	r = w.runIn("y\n", "approve", "b1/"+reqID(1))
	if r.code != exitFail || r.out != "" || strings.Contains(r.out+r.err, "Sign and publish?") {
		t.Fatalf("lapsed: %d %q %q", r.code, r.out, r.err)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the end of input answers no: approve exits 1 with nothing signed, nothing pushed and no action recorded (L-12).
func TestApproveEndOfInput(t *testing.T) {
	w, _ := requestWorld(t)
	w.must(0, "requests")
	before, actions, pushed := w.must(0, "list").out, w.actionCount(), string(w.red.pushedBytes())
	r := w.runIn("", "approve", "b1/"+reqID(1))
	if r.code != exitFail || r.err != "not approved\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if w.must(0, "list").out != before || w.actionCount() != actions || string(w.red.pushedBytes()) != pushed {
		t.Fatal("something changed")
	}
	// The same request is still approvable afterwards.
	w.must(0, "approve", "b1/"+reqID(1), "--yes")
}
