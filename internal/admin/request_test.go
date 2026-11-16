package admin

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
)

func reqID(n int) string {
	const hex = "0123456789abcdef"
	return string(hex[n]) + strings.Repeat("0", 31)
}

func req(n int, name string, mode grant.Mode, port int, acct string, uid uint32) grant.Request {
	return grant.Request{
		ID: reqID(n), Name: name, Port: port, Mode: mode,
		Account: grant.Account{Name: acct, UID: uid}, Made: 1_799_999_000 + int64(n),
	}
}

// Proves SPEC §6: a request is judged by the rules open applies, with one fixed reason for each, and a name that exists is not valid.
func TestJudgeRequest(t *testing.T) {
	good := req(1, "a.example.test", grant.ModeOpen, 8080, "svc", 1001)
	with := func(f func(q *grant.Request)) grant.Request {
		q := good
		f(&q)
		return q
	}
	rows := []struct {
		name   string
		q      grant.Request
		exists bool
		reason string
	}{
		// Proves SPEC §6: a good request in mode open can be approved.
		{"open", good, false, ""},
		// Proves SPEC §6: a good request in mode link can be approved.
		{"link", with(func(q *grant.Request) { q.Mode = grant.ModeLink }), false, ""},
		// Proves SPEC §6: a name in another zone is not valid.
		{"other zone", with(func(q *grant.Request) { q.Name = "a.example.org" }), false,
			"a name is exactly one label directly under its gateway's zone"},
		// Proves SPEC §6: two labels under the zone are not valid.
		{"two labels", with(func(q *grant.Request) { q.Name = "a.b.example.test" }), false,
			"a name is exactly one label directly under its gateway's zone"},
		// Proves SPEC §6: a reserved label is not valid.
		{"reserved", with(func(q *grant.Request) { q.Name = "tunnel.example.test" }), false,
			"a reserved label cannot be a name"},
		// Proves SPEC §6: a mode other than open or link is not valid.
		{"mode", with(func(q *grant.Request) { q.Mode = "x" }), false, "a name's mode is open, link, key or link,key"},
		// Proves SPEC §6: a port outside 1 to 65535 is not valid.
		{"port", with(func(q *grant.Request) { q.Port = 70000 }), false, "a port is 1 to 65535"},
		// Proves SPEC §6: a name that exists, pending or active, is not valid.
		{"exists", good, true, "the name exists"},
		// Proves SPEC §6: root's number, nobody's number and the names root and nobody are not valid accounts.
		{"root number", with(func(q *grant.Request) { q.Account.UID = 0 }), false, acctReason},
		{"nobody number", with(func(q *grant.Request) { q.Account.UID = 65534 }), false, acctReason},
		{"root account", with(func(q *grant.Request) { q.Account.Name = "root" }), false, acctReason},
		{"nobody account", with(func(q *grant.Request) { q.Account.Name = "nobody" }), false, acctReason},
		// Proves SPEC §6: a request made a second less than seven days ago has not lapsed.
		{"not lapsed", with(func(q *grant.Request) { q.Made = judgeNow - 7*86400 + 1 }), false, ""},
		// Proves SPEC §6: a request made seven days ago has lapsed.
		{"lapsed", with(func(q *grant.Request) { q.Made = judgeNow - 7*86400 }), false, "the request has lapsed"},
		// Proves SPEC §6: a lapsed request is said to have lapsed before any other reason.
		{"lapsed and exists", with(func(q *grant.Request) { q.Made = judgeNow - 30*86400 }), true, "the request has lapsed"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			if got := judgeRequest(row.q, requestFacts{Zone: testZone, Exists: row.exists, Now: judgeNow}); got != row.reason {
				t.Fatalf("got %q, want %q", got, row.reason)
			}
		})
	}
}

func TestJudgeRequestHeldBack(t *testing.T) {
	good := req(1, "a.example.test", grant.ModeOpen, 8080, "svc", 1001)
	bad := good
	bad.Port = 0
	for _, row := range []struct {
		q    grant.Request
		f    requestFacts
		want string
	}{
		// Proves SPEC §5 and §6: a name held back from the asking machine is not valid, in the registry's own words.
		{good, requestFacts{Zone: testZone, HeldBack: true, Now: judgeNow}, "name is held back"},
		// Proves SPEC §6: a request that breaks a rule of a name is said to break it before being held back.
		{bad, requestFacts{Zone: testZone, HeldBack: true, Now: judgeNow}, "a port is 1 to 65535"},
		// Proves SPEC §6: a name that is not held back is not refused for it.
		{good, requestFacts{Zone: testZone, Now: judgeNow}, ""},
	} {
		if got := judgeRequest(row.q, row.f); got != row.want {
			t.Errorf("%+v: got %q, want %q", row.f, got, row.want)
		}
	}
}

// Proves SPEC §5 and §6: requests marks a request for a name held back from the asking machine, and approve refuses it with the same reason and changes nothing, while the machine that held the name may still be given it.
func TestRequestHeldBackName(t *testing.T) {
	w := newWorld(t)
	w.must(0, "close", "app.example.test")
	other := req(1, "app.example.test", grant.ModeOpen, 8080, "svc", 1001) // asked by b2
	own := req(2, "app.example.test", grant.ModeOpen, 8080, "svc", 1001)   // asked by b1, which held it
	w.clk.Advance(time.Minute)
	w.refresh("b2", func(rp *grant.Report) { rp.Requests = []grant.Request{other} })
	w.refresh("b1", func(rp *grant.Report) { rp.Requests = []grant.Request{own} })
	got := lines(w.must(0, "requests").out)
	slices.Sort(got)
	want := []string{requestLine("b1", own, ""), requestLine("b2", other, "name is held back")}
	if !slices.Equal(got, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	w.refusedUnchanged("portalgun: refused: the request is not valid: name is held back\n", "b2", reqID(1))
	if r := w.must(0, "approve", "b1/"+reqID(2), "--yes"); !strings.Contains(r.out, "Add these two records:") {
		t.Fatalf("%q", r.out)
	}
}

// judgeNow is the admin's clock in the judgement's table: a little after the
// requests of req were made.
const judgeNow = int64(1_800_000_000)

const acctReason = "a name's account is a valid account name, not root or nobody, with a uid that is not 0 or 65534"

// Proves SPEC §6: a report that holds root's number or nobody's number as an account is not valid at all, so no request with one reaches the judgement from a verified report.
func TestReportRefusesRootAndNobodyNumbers(t *testing.T) {
	w := newWorld(t)
	for _, uid := range []uint32{0, 65534} {
		rep := w.report(w.keys["b1"], func(r *grant.Report) {
			r.Requests = []grant.Request{req(1, "a.example.test", grant.ModeOpen, 8080, "svc", uid)}
		})
		if _, err := rep.Marshal(); err == nil {
			t.Errorf("uid %d marshalled", uid)
		}
	}
}

// Proves SPEC §8: every field of a request line that came from a report goes through the display rule.
func TestRequestLineDisplayRule(t *testing.T) {
	q := req(1, "a\x1b[31m.example.test", grant.ModeOpen, 8080, "sv\x00c", 1001)
	line := requestLine("b1", q, "")
	for i := 0; i < len(line); i++ {
		if line[i] != '\t' && (line[i] < 0x20 || line[i] > 0x7e) {
			t.Fatalf("%q", line)
		}
	}
	// Proves SPEC §6 ("Proposed for phase M"): a portal's name, which validation keeps to 253 characters, is shown whole; any other value longer than 200 characters is cut and marked.
	long := q
	long.Name = strings.Repeat(strings.Repeat("n", 62)+".", 3) + strings.Repeat("e", 59) + ".test"
	long.Mode = grant.Mode(strings.Repeat("m", 300))
	f := strings.Split(requestLine("b1", long, ""), "\t")
	if len(long.Name) != 253 || f[1] != long.Name {
		t.Fatalf("name field %d: %q", len(f[1]), f[1])
	}
	if f[3] != strings.Repeat("m", 200)+"[cut]" {
		t.Fatalf("access field %q", f[3])
	}
}

// requestWorld is a world whose machine b1 reports requests.
func requestWorld(t *testing.T) (*world, []grant.Request) {
	t.Helper()
	w := newWorld(t)
	reqs := []grant.Request{
		req(1, "open1.example.test", grant.ModeOpen, 8080, "svc", 1001),
		req(2, "link1.example.test", grant.ModeLink, 8081, "web", 1002),
		req(3, "other.example.org", grant.ModeOpen, 8082, "svc", 1001),
		req(4, "a.b.example.test", grant.ModeOpen, 8083, "svc", 1001),
		req(5, "tunnel.example.test", grant.ModeOpen, 8084, "svc", 1001),
		req(6, "app.example.test", grant.ModeOpen, 8085, "web", 1002),
		req(7, "root1.example.test", grant.ModeOpen, 8086, "root", 1003),
	}
	w.refresh("b1", func(r *grant.Report) { r.Requests = slices.Clone(reqs) })
	return w, reqs
}

func (w *world) again(mut func(r *grant.Report)) {
	w.t.Helper()
	w.clk.Advance(time.Minute)
	w.refresh("b2", nil)
	w.refresh("b1", mut)
}

// Proves SPEC §9: requests shows each pending request in the stated form, marks the ones that could not be approved with a fixed reason, and hides a dismissed one, also after a new report that still holds it.
func TestRequestList(t *testing.T) {
	w, reqs := requestWorld(t)
	made := func(i int) string { return "made " + rfc3339(reqs[i].Made) }
	scope := "a name is exactly one label directly under its gateway's zone"
	want := []string{
		"b1/" + reqID(1)[:8] + "\topen1.example.test\tport 8080\tpublic\t-\tsvc:1001\t" + made(0),
		"b1/" + reqID(2)[:8] + "\tlink1.example.test\tport 8081\tlink\t-\tweb:1002\t" + made(1),
		"b1/" + reqID(3)[:8] + "\tother.example.org\tport 8082\tpublic\t-\tsvc:1001\t" + made(2) + "\tnot valid: " + scope,
		"b1/" + reqID(4)[:8] + "\ta.b.example.test\tport 8083\tpublic\t-\tsvc:1001\t" + made(3) + "\tnot valid: " + scope,
		"b1/" + reqID(5)[:8] + "\ttunnel.example.test\tport 8084\tpublic\t-\tsvc:1001\t" + made(4) + "\tnot valid: a reserved label cannot be a name",
		"b1/" + reqID(6)[:8] + "\tapp.example.test\tport 8085\tpublic\t-\tweb:1002\t" + made(5) + "\tnot valid: the name exists",
		"b1/" + reqID(7)[:8] + "\troot1.example.test\tport 8086\tpublic\t-\troot:1003\t" + made(6) + "\tnot valid: " + acctReason,
	}
	r := w.must(0, "requests")
	if got := lines(r.out); !slices.Equal(got, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if r.err != "" {
		t.Fatalf("stderr %q", r.err)
	}
	if r2 := w.must(0, "requests", "r1"); r2.out != r.out {
		t.Fatalf("list r1: %q", r2.out)
	}
	// Dismissing hides it, and a new report that still holds it does not bring it back.
	if d := w.must(0, "dismiss", "b1/"+reqID(1)); d.out != "request "+reqID(1)+" dismissed\n" {
		t.Fatalf("%q", d.out)
	}
	w.again(func(r *grant.Report) { r.Requests = slices.Clone(reqs) })
	got := lines(w.must(0, "requests").out)
	if !slices.Equal(got, want[1:]) {
		t.Fatalf("after dismissing:\n%s", strings.Join(got, "\n"))
	}
	// Dismissing twice is not an error.
	w.must(0, "dismiss", "b1/"+reqID(1))
	// Proves SPEC §9: a machine whose newest report holds no requests shows nothing and exits 0.
	w.again(nil)
	if r := w.must(0, "requests"); r.out != "" || r.err != "" {
		t.Fatalf("%q %q", r.out, r.err)
	}
}

// Proves SPEC §9: requests shows the stored newest report when the public host cannot be reached, says so on the standard error and exits 1, as status does.
func TestRequestListHostUnreachable(t *testing.T) {
	w, reqs := requestWorld(t)
	w.must(0, "requests")
	w.statusErr = errors.New("unreachable")
	r := w.must(1, "requests")
	if len(lines(r.out)) != len(reqs) || !strings.Contains(r.err, "gateway r1: could not be read back") {
		t.Fatalf("%q %q", r.out, r.err)
	}
	w.statusErr, w.raw = nil, []byte("garbage")
	r = w.must(1, "requests")
	if len(lines(r.out)) != len(reqs) || !strings.Contains(r.err, "gateway r1: gave no usable status") {
		t.Fatalf("%q %q", r.out, r.err)
	}
}

// Proves SPEC §9: approve, of a request requests showed, says first in one line what it approves and then does what open does with the request's values, with the same output, the same registry row and, once verified and pushed, a grant entry that carries the account by name and number and, for a link name, as generation the time of the approval.
func TestRequestApprove(t *testing.T) {
	for _, row := range []struct {
		mode grant.Mode
		id   int
		name string
		acct string
	}{
		{grant.ModeOpen, 1, "open1.example.test", "svc:1001"},
		{grant.ModeLink, 2, "link1.example.test", "web:1002"},
	} {
		t.Run(string(row.mode), func(t *testing.T) {
			w, reqs := requestWorld(t)
			q := reqs[row.id-1]
			gen := uint64(0)
			if row.mode == grant.ModeLink {
				gen = uint64(w.nowUnix())
			}
			w.must(0, "requests")
			got := w.must(0, "approve", "b1/"+reqID(row.id), "--yes")
			// The same values by open, in a second fixture whose machine b1 is paired alike.
			w2 := newWorld(t)
			want := w2.must(0, "open", "--on", "b1", "--to", "port:"+itoa(int64(q.Port)), "--access", accessWord(q.Mode), "--name", strings.TrimSuffix(row.name, ".example.test"), "--account", row.acct)
			approving := strings.Join(approvalLines("b1", q, 0), "\n") + "\n"
			if got.out != approving+want.out || got.err != "" {
				t.Fatalf("approve printed %q (stderr %q), open %q", got.out, got.err, want.out)
			}
			rowOf := func(w *world) string {
				for _, l := range lines(w.must(0, "list").out) {
					if strings.HasPrefix(l, row.name+"\t") {
						return l
					}
				}
				return ""
			}
			if rowOf(w) == "" || rowOf(w) != rowOf(w2) {
				t.Fatalf("rows %q and %q", rowOf(w), rowOf(w2))
			}
			// The action says it was an approval of the request.
			w.withReg(func(r *registry.Registry) {
				acts, err := r.Actions(1)
				if err != nil || len(acts) != 1 || !strings.Contains(acts[0].Text, "open "+row.name+" on b1") ||
					!strings.Contains(acts[0].Text, "approval of request "+reqID(row.id)) {
					t.Fatalf("%+v %v", acts, err)
				}
			})
			// Verified and pushed, the grant carries the account and the generation.
			w.res.publish(row.name)
			w.withReg(func(r *registry.Registry) {
				b, _ := r.GetBlue("b1")
				w.res.caa[row.name] = []CAARecord{{Tag: "issue", Value: testAuthority + "; accounturi=" + b.Pair.Account + "; validationmethods=tls-alpn-01"}}
			})
			w.must(0, "verify", row.name)
			var found bool
			for _, g := range w.red.open(w.adminKey).Grants {
				for _, e := range g.Grant.Entries {
					if e.Name != row.name {
						continue
					}
					found = true
					if e.Mode != row.mode || e.Port != q.Port || e.Generation != gen || e.Account == nil ||
						e.Account.Name != q.Account.Name || e.Account.UID != q.Account.UID {
						t.Fatalf("entry %+v", e)
					}
				}
			}
			if !found {
				t.Fatal("no entry in the pushed grant")
			}
			// Approving the same request again is refused: the name exists.
			r := w.must(1, "approve", "b1/"+reqID(row.id), "--yes")
			if r.out != "" || r.err != "portalgun: refused: the request is not valid: the name exists\n" {
				t.Fatalf("%q %q", r.out, r.err)
			}
		})
	}
}

// Proves SPEC §9: approve refuses, with a fixed sentence and exit 1, a request that is not valid, one the newest report does not hold and a machine that is not registered, and changes nothing.
func TestRequestApproveRefusals(t *testing.T) {
	w, _ := requestWorld(t)
	w.must(0, "requests")
	before := w.must(0, "list").out
	for _, row := range []struct {
		args []string
		want string
	}{
		{[]string{"b1/" + reqID(3)}, "refused: the request is not valid: a name is exactly one label directly under its gateway's zone"},
		{[]string{"b1/" + reqID(4)}, "refused: the request is not valid: a name is exactly one label directly under its gateway's zone"},
		{[]string{"b1/" + reqID(5)}, "refused: the request is not valid: a reserved label cannot be a name"},
		{[]string{"b1/" + reqID(6)}, "refused: the request is not valid: the name exists"},
		{[]string{"b1/" + reqID(7)}, "refused: the request is not valid: " + acctReason},
		{[]string{"b1/" + reqID(15)}, "refused: the machine's newest report holds no such request"},
		{[]string{"nosuch/" + reqID(1)}, "refused: that machine is not registered"},
	} {
		r := w.must(1, append([]string{"approve", "--yes"}, row.args...)...)
		if r.out != "" || r.err != "portalgun: "+row.want+"\n" {
			t.Errorf("%v: %q %q", row.args, r.out, r.err)
		}
	}
	// A request the newest report no longer holds is refused.
	w.again(func(r *grant.Report) { r.Requests = []grant.Request{} })
	if r := w.must(1, "approve", "b1/"+reqID(1), "--yes"); !strings.Contains(r.err, "holds no such request") {
		t.Fatalf("%q", r.err)
	}
	if after := w.must(0, "list").out; after != before {
		t.Fatalf("names changed:\n%s\nto\n%s", before, after)
	}
}

// Proves SPEC §9: a machine with no report, or one whose report does not verify, shows nothing and approves nothing, and a dismissal of one of its requests is refused as well.
func TestRequestUnverifiedReports(t *testing.T) {
	other := func(t *testing.T) signed.Signer {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		s, err := signed.Ed25519Signer(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	hold := func(r *grant.Report) {
		r.Requests = []grant.Request{req(1, "open1.example.test", grant.ModeOpen, 8080, "svc", 1001)}
	}
	rows := []struct {
		name string
		make func(t *testing.T, w *world) []byte
	}{
		{"no report", func(t *testing.T, w *world) []byte { return nil }},
		{"payload altered", func(t *testing.T, w *world) []byte { return tamper(t, w.entries["b1"].report) }},
		{"other key", func(t *testing.T, w *world) []byte { return w.seal(w.report(w.keys["b1"], hold), other(t)) }},
		{"other machine's report", func(t *testing.T, w *world) []byte {
			return w.seal(w.report(w.keys["b2"], hold), w.keys["b2"].signer)
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			w := newWorld(t)
			w.refresh("b1", hold)
			w.entries["b1"].report = row.make(t, w)
			if r := w.must(0, "requests"); r.out != "" {
				t.Fatalf("list showed %q", r.out)
			}
			for _, verb := range []string{"approve", "dismiss"} {
				args := []string{verb, "b1/" + reqID(1)}
				if verb == "approve" {
					args = append(args, "--yes")
				}
				r := w.must(1, args...)
				if r.out != "" || r.err != "portalgun: refused: the machine has no valid report\n" {
					t.Fatalf("%s: %q %q", verb, r.out, r.err)
				}
			}
			if l := w.must(0, "list").out; strings.Contains(l, "open1") {
				t.Fatalf("a name was made: %q", l)
			}
		})
	}
}

// Proves SPEC §9: a dismissed request that requests showed can still be approved by its identifier, and dismissing one the newest report does not hold is refused.
func TestRequestDismissThenApprove(t *testing.T) {
	w, _ := requestWorld(t)
	w.must(0, "requests")
	w.must(0, "dismiss", "b1/"+reqID(1))
	if l := w.must(0, "requests").out; strings.Contains(l, "b1/"+reqID(1)[:8]) {
		t.Fatalf("still shown: %q", l)
	}
	if r := w.must(0, "approve", "b1/"+reqID(1), "--yes"); !strings.Contains(r.out, "Add these two records:") {
		t.Fatalf("%q", r.out)
	}
	if r := w.must(1, "dismiss", "b1/"+reqID(14)); r.err != "portalgun: refused: the machine's newest report holds no such request\n" {
		t.Fatalf("%q", r.err)
	}
	if r := w.must(1, "dismiss", "nosuch/"+reqID(1)); r.err != "portalgun: refused: that machine is not registered\n" {
		t.Fatalf("%q", r.err)
	}
	// Proves SPEC §9: removing a machine removes its dismissals.
	w.must(0, "machine", "rm", "b1")
	w.withReg(func(r *registry.Registry) {
		if _, err := r.DismissedRequests("b1"); err == nil {
			t.Fatal("b1 still known")
		}
	})
}

// Proves SPEC §9: the request commands are refused as usage errors when they lack an argument, or take an identifier that is not at least 8 lower-case hex digits, at most 32.
// Proves SPEC §9 ("Proposed for phase L"): a request is <machine>/<id>; shorter than 8, not hex and too long are refused with fixed texts, and the old words `request ...` are unknown (L-11).
func TestRequestUsage(t *testing.T) {
	w := newWorld(t)
	for _, args := range [][]string{
		{"request"},
		{"request", "frob"},
		{"requests", "a", "b"},
		{"request", "approve"},
		{"request", "approve", "b1"},
		{"approve", "b1/" + reqID(1), "x", "--yes"},
		{"approve", "b1/" + strings.ToUpper(strings.Repeat("a", 32)), "--yes"},
		{"approve", "b1/" + strings.Repeat("a", 7), "--yes"},
		{"approve", "b1", "--yes"},
		{"approve", "b1/", "--yes"},
		{"approve", "/" + reqID(1), "--yes"},
		{"approve", "b1/" + strings.Repeat("a", 33), "--yes"},
		{"dismiss", "b1/" + strings.Repeat("a", 7)},
		{"request", "list"},
		{"dismiss", "b1/" + "zz" + strings.Repeat("a", 30)},
		{"request", "dismiss", "b1", reqID(1)},
		{"request", "approve", "b1", reqID(1)},
	} {
		if r := w.run(args...); r.code != 2 || r.out != "" {
			t.Errorf("%v: exit %d, %q", args, r.code, r.out)
		}
	}
	if r := w.run("requests", "nosuch"); r.code != 1 {
		t.Errorf("list nosuch: %d", r.code)
	}
}

const (
	wantNotReadNow = "portalgun: refused: the public host could not be read back just now; a request is approved only from a report read at that moment\n"
	wantNotNewest  = "portalgun: refused: the machine's report read just now is not its newest; a request is approved only from its newest report\n"
	wantReportOld  = "portalgun: refused: the machine's report is more than an hour old\n"
	wantLapsed     = "portalgun: refused: the request has lapsed; the account must ask again\n"
)

// refusedUnchanged runs `approve` and wants exit 1, nothing on
// standard output, exactly want on standard error and no portal added.
func (w *world) refusedUnchanged(want string, blue, id string) {
	w.t.Helper()
	before := w.must(0, "list").out
	r := w.run("approve", blue+"/"+id, "--yes")
	if r.code != 1 || r.out != "" || r.err != want {
		w.t.Fatalf("approve: exit %d, %q, %q; want %q", r.code, r.out, r.err, want)
	}
	if after := w.must(0, "list").out; after != before {
		w.t.Fatalf("names changed:\n%s\nto\n%s", before, after)
	}
}

// Proves SPEC §6: approve refuses, and changes nothing, when the public host cannot be read back at that moment, however old the stored report, rather than approve from the report it holds.
func TestRequestApproveHostUnreadable(t *testing.T) {
	w, _ := requestWorld(t)
	w.must(0, "requests")
	w.clk.Advance(40 * day)
	w.statusErr = errors.New("unreachable")
	w.refusedUnchanged(wantNotReadNow, "b1", reqID(1))
	w.statusErr, w.raw = nil, []byte("garbage")
	w.refusedUnchanged(wantNotReadNow, "b1", reqID(1))
	// Proves SPEC §6: a machine red has no report for, or one whose relayed report does not verify, approves nothing either.
	w.raw = nil
	w.entries["b1"].report = nil
	w.refusedUnchanged(wantNotReadNow, "b1", reqID(1))
	w.entries["b1"].report = tamper(t, w.seal(w.report(w.keys["b1"], nil), w.keys["b1"].signer))
	w.refusedUnchanged(wantNotReadNow, "b1", reqID(1))
}

// Proves SPEC §6: when the public host relays the machine's report from before the account withdrew its request, approve refuses and changes nothing: forty days on the report is too old, and as soon as the admin has seen the newer report the old one is not the newest.
func TestRequestApproveWithdrawnReport(t *testing.T) {
	// The reviewer's case: the admin never saw the withdrawal.
	w, _ := requestWorld(t)
	old := w.entries["b1"].report
	w.must(0, "requests")
	w.clk.Advance(time.Hour)
	w.refresh("b1", func(rp *grant.Report) { rp.Requests = []grant.Request{} })
	w.entries["b1"].report = old
	w.clk.Advance(40 * day)
	w.refusedUnchanged(wantReportOld, "b1", reqID(2))

	// The admin saw the withdrawal; red then relays the report from before it.
	w, _ = requestWorld(t)
	old = w.entries["b1"].report
	w.must(0, "requests")
	w.clk.Advance(time.Minute)
	w.refresh("b1", func(rp *grant.Report) { rp.Requests = []grant.Request{} })
	w.must(0, "requests")
	w.entries["b1"].report = old
	w.refusedUnchanged(wantNotNewest, "b1", reqID(2))
	// Proves SPEC §6: a relayed report dated ahead of the admin's clock is not the newest either.
	w.refresh("b1", nil)
	w.entries["b1"].report = w.seal(w.report(w.keys["b1"], func(rp *grant.Report) {
		rp.Time = w.nowUnix() + 3600
		rp.Requests = []grant.Request{req(2, "link1.example.test", grant.ModeLink, 8081, "web", 1002)}
	}), w.keys["b1"].signer)
	w.refusedUnchanged(wantNotNewest, "b1", reqID(2))
}

// Proves SPEC §6: approve acts on a report no more than an hour behind the admin's clock: fifty-nine minutes approves, sixty-one does not.
func TestRequestApproveReportAge(t *testing.T) {
	for _, row := range []struct {
		age  time.Duration
		want string
	}{
		{59 * time.Minute, ""},
		{61 * time.Minute, wantReportOld},
	} {
		t.Run(row.age.String(), func(t *testing.T) {
			w, _ := requestWorld(t)
			w.must(0, "requests")
			w.clk.Advance(row.age)
			if row.want != "" {
				w.refusedUnchanged(row.want, "b1", reqID(1))
				return
			}
			if r := w.must(0, "approve", "b1/"+reqID(1), "--yes"); !strings.Contains(r.out, "Add these two records:") {
				t.Fatalf("%q", r.out)
			}
		})
	}
}

// Proves SPEC §6: a request lapses seven days after it was made: approve takes one made six days and twenty-three hours ago, and refuses one made seven days ago, which requests marks as lapsed.
func TestRequestApproveLapse(t *testing.T) {
	for _, row := range []struct {
		age  time.Duration
		want string
	}{
		{6*day + 23*time.Hour, ""},
		{7 * day, wantLapsed},
	} {
		t.Run(row.age.String(), func(t *testing.T) {
			w := newWorld(t)
			q := req(1, "open1.example.test", grant.ModeOpen, 8080, "svc", 1001)
			q.Made = w.nowUnix() - int64(row.age/time.Second)
			w.refresh("b1", func(rp *grant.Report) { rp.Requests = []grant.Request{q} })
			l := w.must(0, "requests").out
			if lapsed := strings.HasSuffix(l, "\tnot valid: the request has lapsed\n"); lapsed != (row.want != "") {
				t.Fatalf("list: %q", l)
			}
			if row.want != "" {
				w.refusedUnchanged(row.want, "b1", reqID(1))
				return
			}
			if r := w.must(0, "approve", "b1/"+reqID(1), "--yes"); !strings.Contains(r.out, "Add these two records:") {
				t.Fatalf("%q", r.out)
			}
		})
	}
}

// Proves SPEC §6: dismiss works from the stored report when the public host cannot be read back, and says so on standard error with exit 1, as requests does.
func TestRequestDismissHostUnreadable(t *testing.T) {
	w, _ := requestWorld(t)
	w.must(0, "requests")
	w.statusErr = errors.New("unreachable")
	r := w.run("dismiss", "b1/"+reqID(1))
	if r.code != 1 || r.out != "request "+reqID(1)+" dismissed\n" || r.err != "gateway r1: could not be read back\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	w.statusErr = nil
	if l := w.must(0, "requests").out; strings.Contains(l, "b1/"+reqID(1)[:8]) {
		t.Fatalf("still shown: %q", l)
	}
}

func TestApproveRefusal(t *testing.T) {
	const now = int64(1_800_000_000)
	rep := &grant.Report{Time: now - 60}
	entry := &push.PortalStatus{Report: []byte(`{}`)}
	fresh := portalRead{entry: entry, relayCurrent: true, report: rep}
	with := func(f func(p *portalRead)) portalRead {
		p := fresh
		f(&p)
		return p
	}
	notRead := strings.TrimPrefix(strings.TrimSuffix(wantNotReadNow, "\n"), "portalgun: ")
	notNewest := strings.TrimPrefix(strings.TrimSuffix(wantNotNewest, "\n"), "portalgun: ")
	old := strings.TrimPrefix(strings.TrimSuffix(wantReportOld, "\n"), "portalgun: ")
	for _, row := range []struct {
		name  string
		state readState
		p     portalRead
		want  string
	}{
		// Proves SPEC §6: a report relayed and kept just now, a minute old, may be approved from.
		{"fresh", readOK, fresh, ""},
		// Proves SPEC §6: a report exactly an hour old may still be approved from.
		{"an hour", readOK, with(func(p *portalRead) { p.report = &grant.Report{Time: now - 3600} }), ""},
		// Proves SPEC §6: a public host that could not be read back approves nothing.
		{"failed", readFailed, fresh, notRead},
		// Proves SPEC §6: a public host that gave no usable status approves nothing.
		{"unusable", readUnusable, fresh, notRead},
		// Proves SPEC §6: a machine red has no entry for approves nothing.
		{"no entry", readOK, with(func(p *portalRead) { p.entry = nil }), notRead},
		// Proves SPEC §6: a machine whose entry relays no report approves nothing.
		{"no relayed report", readOK, with(func(p *portalRead) { p.entry = &push.PortalStatus{} }), notRead},
		// Proves SPEC §6: a relayed report that does not verify approves nothing.
		{"bad", readOK, with(func(p *portalRead) { p.relayBad, p.relayCurrent = true, false }), notRead},
		// Proves SPEC §6: a relayed report older than one already seen is not the newest.
		{"older", readOK, with(func(p *portalRead) { p.relayOld, p.relayCurrent = true, false }), notNewest},
		// Proves SPEC §6: a relayed report dated ahead is not the newest.
		{"ahead", readOK, with(func(p *portalRead) { p.relayAhead, p.relayCurrent = true, false }), notNewest},
		// Proves SPEC §6: a relayed report that is not the one kept is not the newest.
		{"not kept", readOK, with(func(p *portalRead) { p.relayCurrent = false }), notNewest},
		// Proves SPEC §6: a report more than an hour behind the admin's clock is too old.
		{"old", readOK, with(func(p *portalRead) { p.report = &grant.Report{Time: now - 3601} }), old},
	} {
		if got := approveRefusal(row.state, row.p, now); got != row.want {
			t.Errorf("%s: got %q, want %q", row.name, got, row.want)
		}
	}
}

const (
	reasonReusedText = "the identifier was used before for another request"
	wantReused       = "portalgun: refused: the request is not valid: " + reasonReusedText + "\n"
	wantListFirst    = "portalgun: refused: run `portalgun requests` first; a request is approved as it was listed\n"
)

// Proves SPEC §6: when the machine's next report carries an identifier requests showed with other content (another port and account), requests marks it, and approve and dismiss refuse it and change nothing.
func TestRequestIDReusedAfterList(t *testing.T) {
	w, reqs := requestWorld(t)
	w.must(0, "requests")
	changed := reqs[0]
	changed.Port, changed.Account.UID, changed.Mode = 5432, 1002, grant.ModeOpen
	w.again(func(rp *grant.Report) { rp.Requests = []grant.Request{changed} })
	w.refusedUnchanged(wantReused, "b1", reqID(1))
	r := w.run("dismiss", "b1/"+reqID(1))
	if r.code != 1 || r.out != "" || r.err != wantReused {
		t.Fatalf("dismiss: %d %q %q", r.code, r.out, r.err)
	}
	want := requestLine("b1", changed, reasonReusedText)
	if got := lines(w.must(0, "requests").out); !slices.Equal(got, []string{want}) {
		t.Fatalf("list: %q", got)
	}
	// Still refused once listed: the first content seen is the one kept.
	w.refusedUnchanged(wantReused, "b1", reqID(1))
}

// Proves SPEC §6: an identifier the admin dismissed, carried again for another name, is shown marked by requests (not hidden by the dismissal of the earlier content), and approve and dismiss refuse it.
func TestRequestIDReusedAfterDismiss(t *testing.T) {
	w, reqs := requestWorld(t)
	w.must(0, "dismiss", "b1/"+reqID(1))
	changed := reqs[0]
	changed.Name = "admin.example.test"
	w.again(func(rp *grant.Report) { rp.Requests = []grant.Request{changed} })
	want := requestLine("b1", changed, reasonReusedText)
	if got := lines(w.must(0, "requests").out); !slices.Equal(got, []string{want}) {
		t.Fatalf("list: %q", got)
	}
	w.refusedUnchanged(wantReused, "b1", reqID(1))
	if r := w.run("dismiss", "b1/"+reqID(1)); r.code != 1 || r.err != wantReused {
		t.Fatalf("dismiss: %d %q %q", r.code, r.out, r.err)
	}
}

// Proves SPEC §6: approve refuses a request requests has not shown, so that what is approved is what the operator was shown, and approves it once listed.
func TestRequestApproveNeedsList(t *testing.T) {
	w, _ := requestWorld(t)
	w.refusedUnchanged(wantListFirst, "b1", reqID(1))
	// A dismissal is not a listing.
	w.must(0, "dismiss", "b1/"+reqID(2))
	w.refusedUnchanged(wantListFirst, "b1", reqID(2))
	w.must(0, "requests")
	if r := w.must(0, "approve", "b1/"+reqID(1), "--yes"); !strings.HasPrefix(r.out, "machine: b1\nrequest: "+reqID(1)+", made ") {
		t.Fatalf("%q", r.out)
	}
}

// Proves SPEC §6: a dismissed requestsed again with the same content stays hidden.
func TestRequestDismissedStaysHidden(t *testing.T) {
	w, reqs := requestWorld(t)
	w.must(0, "requests")
	w.must(0, "dismiss", "b1/"+reqID(1))
	w.again(func(rp *grant.Report) { rp.Requests = slices.Clone(reqs) })
	l := w.must(0, "requests").out
	if strings.Contains(l, "b1/"+reqID(1)[:8]) || len(lines(l)) != len(reqs)-1 {
		t.Fatalf("%q", l)
	}
}

// Proves SPEC §8: the lines approve prints show every field of the request through the display rule.
// Proves SPEC §9 ("Proposed for phase L"): approve prints the machine, the identifier in full and when the request was made, the account as <name> (<number>), what it leads to, the portal's name and the access, each on its own line, each value from the report cleaned.
func TestApprovalLinesDisplayRule(t *testing.T) {
	q := req(1, "a\x1b[31m.example.test", grant.Mode("li\x07nk"), 8080, "sv\x00c", 1001)
	got := approvalLines("b1", q, 0)
	if len(got) != 6 {
		t.Fatalf("%q", got)
	}
	for _, line := range got {
		for i := 0; i < len(line); i++ {
			if line[i] < 0x20 || line[i] > 0x7e {
				t.Fatalf("%q", line)
			}
		}
	}
	want := []string{"machine: b1", "request: " + q.ID + ", made " + rfc3339(q.Made), "account: svc (1001)", "leads to: port 8080", "portal: a.example.test", "access: link"}
	for i, w := range want {
		if i == 4 || i == 5 {
			continue
		}
		if got[i] != w {
			t.Errorf("line %d: %q, want %q", i, got[i], w)
		}
	}
	if !strings.HasPrefix(got[4], "portal: a") || !strings.HasPrefix(got[5], "access: li") {
		t.Fatalf("%q", got)
	}
}
