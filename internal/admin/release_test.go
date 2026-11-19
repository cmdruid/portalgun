package admin

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/registry"
)

func TestCAAForbidsAll(t *testing.T) {
	rec := func(tag, value string) CAARecord { return CAARecord{Tag: tag, Value: value} }
	recs := func(r ...CAARecord) []CAARecord { return r }
	const (
		nm   = "app.apps.example.test"
		mid  = "apps.example.test"
		apex = testZone
	)
	// climb is the three sets from the name to the apex.
	climb := func(atName, atMid, atApex []CAARecord) []caaSet {
		return []caaSet{{nm, atName}, {mid, atMid}, {apex, atApex}}
	}
	forbid := recs(rec("issue", ";"))
	permit := recs(rec("issue", testAuthority))
	iodef := rec("iodef", "mailto:x@example.test")
	for _, c := range []struct {
		name string
		sets []caaSet
		want bool
	}{
		// Proves SPEC §5 ("Proposed for phase P"): the relevant set is the first not empty from the name up: an iodef record alone at the name stops the climb and has no issue record, so any authority may issue.
		{"iodef only, apex forbids", climb(recs(iodef), nil, forbid), false},
		{"iodef only, apex permits", climb(recs(iodef), nil, permit), false},
		{"iodef only, apex empty", climb(recs(iodef), nil, nil), false},
		// Proves SPEC §5 ("Proposed for phase P"): an issuewild record alone does not forbid issuance of the name itself: the relevant set needs an issue record.
		{"issuewild ; only", climb(recs(rec("issuewild", ";")), nil, forbid), false},
		// Proves SPEC §5 ("Proposed for phase P"): issue ";" at the name forbids every authority, whatever lies above it.
		{"issue ; at the name", climb(forbid, nil, permit), true},
		{"issue empty at the name", climb(recs(rec("issue", "")), permit, permit), true},
		{"issue ; and issuewild ;", climb(recs(rec("issue", ";"), rec("issuewild", ";")), nil, nil), true},
		{"issue ; beside iodef", climb(recs(rec("issue", ";"), iodef), nil, nil), true},
		// Proves SPEC §5 ("Proposed for phase P"): with nothing at the name, the zone's issue ";" forbids every authority.
		{"nothing at the name, apex issue ;", climb(nil, nil, forbid), true},
		// Proves SPEC §5 ("Proposed for phase P"): with nothing at the name or above it up to and including the apex, nothing forbids issuance: refused.
		{"nothing anywhere", climb(nil, nil, nil), false},
		{"no sets", nil, false},
		// Proves SPEC §5 ("Proposed for phase P"): an apex that names an authority, with nothing below it, is refused.
		{"apex names an authority", climb(nil, nil, permit), false},
		// Proves SPEC §5 ("Proposed for phase P"): a set at a label between the name and the apex is the relevant one when the name has none.
		{"intermediate forbids, apex permits", climb(nil, forbid, permit), true},
		{"intermediate permits, apex forbids", climb(nil, permit, forbid), false},
		{"intermediate iodef only, apex forbids", climb(nil, recs(iodef), forbid), false},
		// Proves SPEC §5 ("Proposed for phase P"): tags are read in any letter case.
		{"ISSUE ;", climb(recs(rec("ISSUE", ";")), nil, nil), true},
		{"Issue naming an authority", climb(recs(rec("Issue", testAuthority)), nil, forbid), false},
		{"IssueWild naming an authority", climb(recs(rec("issue", ";"), rec("IssueWild", testAuthority)), nil, forbid), false},
		// Proves SPEC §5 ("Proposed for phase P"): two issue records, one naming an authority, are refused.
		{"two issue, one naming the old account", climb(recs(rec("issue", ";"), rec("issue", testAuthority+"; accounturi="+testAccount+"; validationmethods=tls-alpn-01")), nil, forbid), false},
		// Proves SPEC §5 ("Proposed for phase P"): a record naming the new holder's account allows too; it is published after release.
		{"issue naming the new account", climb(recs(rec("issue", testAuthority+"; accounturi=https://ca.example.test/acct/99")), nil, forbid), false},
		// Proves SPEC §5 ("Proposed for phase P"): an issuewild record naming an authority beside issue ";" is refused.
		{"issuewild naming an authority", climb(recs(rec("issue", ";"), rec("issuewild", testAuthority)), nil, forbid), false},
		// Proves SPEC §5 ("Proposed for phase P"): a record whose value cannot be read counts as naming an authority.
		{"unparseable", climb(recs(rec("issue", "; accounturi")), nil, forbid), false},
		{"critical flag, naming an authority", climb(recs(CAARecord{Flag: 128, Tag: "issue", Value: testAuthority}), nil, forbid), false},
		// Proves SPEC §5 ("Proposed for phase P"): a critical tag this program does not know is not counted on: alone it is refused; beside issue ";" it passes.
		{"critical unknown tag alone", climb(recs(CAARecord{Flag: 128, Tag: "tbs", Value: "x"}), nil, forbid), false},
		{"critical unknown tag beside issue ;", climb(recs(CAARecord{Flag: 128, Tag: "tbs", Value: "x"}, rec("issue", ";")), nil, nil), true},
	} {
		if got := caaForbidsAll(c.sets); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCAAClimb(t *testing.T) {
	parse := func(s string) names.Name {
		n, err := names.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	zone := parse(testZone)
	for _, c := range []struct {
		owner string
		want  []string
	}{
		// Proves SPEC §5 ("Proposed for phase P"): the climb runs from the owner name label by label up to and including the zone's apex.
		{"a.b.example.test", []string{"a.b.example.test", "b.example.test", "example.test"}},
		{"app.example.test", []string{"app.example.test", "example.test"}},
		{"example.test", []string{"example.test"}},
		// Proves SPEC §5 ("Proposed for phase P"): a name in no gateway's zone has no climb: refused.
		{"app.other.test", nil},
	} {
		got, ok := caaClimb(parse(c.owner), zone)
		var s []string
		for _, n := range got {
			s = append(s, n.String())
		}
		if ok != (c.want != nil) || !slices.Equal(s, c.want) {
			t.Errorf("%s: %q %v", c.owner, s, ok)
		}
	}
	if _, ok := caaClimb(parse("app.example.test"), names.Name{}); ok {
		t.Error("no zone: a climb")
	}
}

// heldWorld is a world whose name app.example.test, held by b1, is closed,
// and whose record at the name is removed; its zone's apex forbids every
// authority, as in every world.
func heldWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.clk.Advance(time.Minute)
	w.must(0, "close", "app.example.test")
	delete(w.res.caa, "app.example.test")
	return w
}

// Proves SPEC §5 ("Proposed for phase P"): release reads the relevant CAA record set, the first not empty from the name up to its zone's apex: a set at the name with no issue record lets any authority issue, and so does an empty climb; nothing is changed.
func TestReleaseRelevantSet(t *testing.T) {
	for _, c := range []struct {
		name       string
		atName     []CAARecord
		apex       []CAARecord
		wantFreed  bool
		wantRefuse string
	}{
		{"iodef only at the name, apex forbids", []CAARecord{{Tag: "iodef", Value: "mailto:x@example.test"}}, []CAARecord{{Tag: "issue", Value: ";"}}, false, msgCAAAllows},
		{"issuewild ; only at the name", []CAARecord{{Tag: "issuewild", Value: ";"}}, []CAARecord{{Tag: "issue", Value: ";"}}, false, msgCAAAllows},
		{"nothing at the name or the apex", nil, nil, false, msgCAAAllows},
		{"nothing at the name, apex names an authority", nil, []CAARecord{{Tag: "issue", Value: testAuthority}}, false, msgCAAAllows},
		{"nothing at the name, apex forbids", nil, []CAARecord{{Tag: "issue", Value: ";"}}, true, ""},
		{"issue ; at the name, apex names an authority", []CAARecord{{Tag: "issue", Value: ";"}}, []CAARecord{{Tag: "issue", Value: testAuthority}}, true, ""},
	} {
		w := newWorld(t)
		w.clk.Advance(time.Minute)
		w.must(0, "close", "app.example.test")
		delete(w.res.caa, "app.example.test")
		if c.atName != nil {
			w.res.caa["app.example.test"] = c.atName
		}
		w.res.caa[testZone] = c.apex
		if c.apex == nil {
			delete(w.res.caa, testZone)
		}
		r := w.run("release", "app.example.test", "--accept-old-certificates")
		if c.wantFreed {
			if r.code != 0 || r.out != "name app.example.test is released now\n" {
				t.Errorf("%s: exit %d, %q %q", c.name, r.code, r.out, r.err)
			}
			continue
		}
		if r.code != 1 || r.out != "" || r.err != "portalgun: "+c.wantRefuse+"\n" {
			t.Errorf("%s: exit %d, %q %q", c.name, r.code, r.out, r.err)
		}
		if l := w.must(0, "list", "--held").out; !strings.HasSuffix(l, " held\n") {
			t.Errorf("%s: %q", c.name, l)
		}
	}
}

// Proves SPEC §5 ("Proposed for phase P"): release is refused, nothing changed, when this host's clock is before the name's last holding.
func TestReleaseClockBehind(t *testing.T) {
	w := heldWorld(t)
	w.clk.SetWall(w.clk.Now().Add(-time.Hour))
	for _, args := range [][]string{{"release", "app.example.test"}, {"release", "app.example.test", "--accept-old-certificates"}} {
		if r := w.run(args...); r.code != 1 || r.out != "" || r.err != "portalgun: "+msgClockBehind+"\n" {
			t.Fatalf("%q: exit %d, %q %q", args, r.code, r.out, r.err)
		}
	}
	if l := w.must(0, "list", "--held").out; !strings.HasSuffix(l, " held\n") {
		t.Fatalf("%q", l)
	}
}

// Proves SPEC §5 ("Proposed for phase P"): a held-back name in no gateway's zone is refused: there is no apex to climb to.
func TestReleaseNoZone(t *testing.T) {
	w := heldWorld(t)
	w.must(0, "machine", "rm", "b1")
	w.must(0, "machine", "rm", "b2")
	w.must(0, "gateway", "rm", "r1")
	if r := w.run("release", "app.example.test"); r.code != 1 || r.out != "" || r.err != "portalgun: "+msgNoZone+"\n" {
		t.Fatalf("exit %d, %q %q", r.code, r.out, r.err)
	}
}

// Proves SPEC §9 ("Proposed for phase P"): release takes exactly one name; anything else is a usage error.
func TestReleaseUsage(t *testing.T) {
	f := newFixture(t)
	for _, args := range [][]string{
		{"release"},
		{"release", "a.example.test", "b.example.test"},
		{"release", "--accept-old-certificates"},
		{"release", "a.example.test", "--other"},
		{"list", "x"},
		{"list", "--other"},
	} {
		r := f.run(args...)
		if r.code != 2 || r.out != "" || !strings.HasPrefix(r.err, "usage: portalgun <command>\n") {
			t.Errorf("%q: exit %d, %q %q", args, r.code, r.out, r.err)
		}
	}
	if r := f.run("help", "release"); r.code != 0 || r.out != "usage: portalgun <command>\n  release <name> [--accept-old-certificates]\n" {
		t.Errorf("%q", r.out)
	}
}

func TestReleaseRefusals(t *testing.T) {
	w := heldWorld(t)
	refused := func(want string, args ...string) {
		t.Helper()
		r := w.run(args...)
		if r.code != 1 || r.out != "" || r.err != "portalgun: "+want+"\n" {
			t.Fatalf("%q: exit %d, %q %q", args, r.code, r.out, r.err)
		}
	}
	// Proves SPEC §5 ("Proposed for phase P"): a name that was never held back is refused, and the refusal does not repeat it.
	refused(msgNotHeldBack, "release", "never.example.test")
	refused(msgNotHeldBack, "release", badArg)
	// Proves SPEC §5 ("Proposed for phase P"): a name that is registered is refused; close it first.
	w.must(0, "open", "b1", "8080", "--open", "--name", "app")
	refused(msgRegistered, "release", "app.example.test")
	w.must(0, "close", "app.example.test")
	// Proves SPEC §5 ("Proposed for phase P"): a CAA record at the name that still lets an authority issue refuses release, with or without the flag.
	w.res.caa["app.example.test"] = []CAARecord{{Tag: "issue", Value: testAuthority + "; accounturi=" + w.accountOf("b2")}}
	refused(msgCAAAllows, "release", "app.example.test")
	refused(msgCAAAllows, "release", "app.example.test", "--accept-old-certificates")
	// Proves SPEC §5 ("Proposed for phase P"): records the resolver did not vouch for, an alias or a failed lookup refuse release; nothing changes.
	for _, err := range []error{ErrNotValidated, ErrAlias, ErrLookup} {
		w.res.caaErr["app.example.test"] = err
		refused(msgCAAUnreadable, "release", "app.example.test")
		refused(msgCAAUnreadable, "release", "app.example.test", "--accept-old-certificates")
	}
	delete(w.res.caaErr, "app.example.test")
	if l := w.must(0, "list", "--held").out; !strings.HasSuffix(l, " held\n") {
		t.Fatalf("%q", l)
	}
}

// Proves SPEC §5 ("Proposed for phase P"): release frees the name once another authority's longest certificate has run out, by the admin's clock; open on another machine is refused until then and accepted after, with the record naming the new account; nothing is pushed.
func TestReleaseWaits(t *testing.T) {
	w := heldWorld(t)
	w.res.caa["app.example.test"] = []CAARecord{{Tag: "issue", Value: ";"}}
	now := w.clk.Now().Unix()
	// b1's authority is another than Let's Encrypt; the holding and the
	// lookup's reuse lie between 2026-03-15 and 2027-03-15: 200 days.
	free := now + registry.CAAReuse + 200*86400 + 2*86400
	r := w.must(0, "release", "app.example.test")
	if r.out != "name app.example.test is released; another machine may have it from "+rfc3339(free)+"\n" || r.err != "" {
		t.Fatalf("%q %q", r.out, r.err)
	}
	// Proves SPEC §5 ("Proposed for phase P"): list --held prints the machine of the last holding, when it was closed and when the name is free.
	closed := rfc3339(now)
	if l := w.must(0, "list", "--held").out; l != "app.example.test b1 closed "+closed+" free from "+rfc3339(free)+"\n" {
		t.Fatalf("%q", l)
	}
	if l := w.must(0, "list").out; strings.Contains(l, "app.example.test") {
		t.Fatalf("list shows a held-back name: %q", l)
	}
	// Proves SPEC §5 ("Proposed for phase P"): release again without the flag, before the name is free, is refused with its free time.
	if r := w.run("release", "app.example.test"); r.code != 1 || r.err != "portalgun: "+msgReleasedAt+rfc3339(free)+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	w.clk.Advance(time.Duration(free-1-w.clk.Now().Unix()) * time.Second)
	if r := w.run("open", "b2", "8080", "--open", "--name", "app"); r.code != 1 ||
		r.err != "portalgun: refused: this name was held by another machine and is held back\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	w.clk.Advance(time.Second)
	r = w.must(0, "open", "b2", "8080", "--open", "--name", "app")
	if !strings.Contains(r.out, `app.example.test. CAA 0 issue "`+testAuthority+"; accounturi="+w.accountOf("b2")+`; validationmethods=tls-alpn-01"`) {
		t.Fatalf("%q", r.out)
	}
	// Proves SPEC §5 ("Proposed for phase P"): a name released and free is not held back.
	w.must(0, "close", "app.example.test")
	if r := w.run("release", "app.example.test"); r.code != 1 || r.err != "portalgun: "+msgNotHeldBack+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if l := w.must(0, "list", "--held").out; l != "app.example.test b1 closed "+closed+" free from "+rfc3339(free)+"\n" {
		t.Fatalf("%q", l)
	}
}

// Proves SPEC §5 ("Proposed for phase P"): with --accept-old-certificates the name is free at once, and standard error says until when the old machine's certificates may serve it; a name released already is freed at once too.
func TestReleaseAcceptOldCertificates(t *testing.T) {
	warning := func(until int64) string {
		return "the old machine may still hold a certificate for this name, valid until at most " + rfc3339(until) +
			"; whoever holds that machine's keys, with the gateway or the network path, can serve this name in place of its new machine until then\n"
	}
	w := heldWorld(t)
	now := w.clk.Now().Unix()
	until := now + registry.CAAReuse + 200*86400 + 2*86400
	r := w.must(0, "release", "app.example.test", "--accept-old-certificates")
	if r.out != "name app.example.test is released now\n" || r.err != warning(until) {
		t.Fatalf("%q %q", r.out, r.err)
	}
	w.must(0, "open", "b2", "8080", "--open", "--name", "app")

	w = heldWorld(t)
	w.must(0, "release", "app.example.test")
	w.clk.Advance(time.Hour)
	now = w.clk.Now().Unix()
	until = now + registry.CAAReuse + 200*86400 + 2*86400
	r = w.must(0, "release", "--accept-old-certificates", "app.example.test")
	if r.out != "name app.example.test is released now\n" || r.err != warning(until) {
		t.Fatalf("%q %q", r.out, r.err)
	}
	if l := w.must(0, "list", "--held").out; !strings.HasSuffix(l, " free from "+rfc3339(now)+"\n") {
		t.Fatalf("%q", l)
	}
	w.must(0, "open", "b2", "8080", "--open", "--name", "app")
}

// Proves SPEC §5 ("Proposed for phase P"): a name last held under a staging account is released now.
func TestReleaseStaging(t *testing.T) {
	w := heldWorld(t)
	f := w.fixture
	text := stagingPair(f)
	f.must(0, "machine", "add", "b3", "--gateway", "r1", "--pair", text)
	f.must(0, "open", "b3", "8080", "--open", "--name", "st")
	f.res.publish("st.example.test")
	f.res.caa["st.example.test"] = []CAARecord{{Tag: "issue", Value: "letsencrypt.org; accounturi=" + stagingAccount + "; validationmethods=tls-alpn-01"}}
	f.must(0, "verify", "st.example.test")
	f.must(0, "close", "st.example.test")
	delete(f.res.caa, "st.example.test")
	r := f.must(0, "release", "st.example.test")
	if r.out != "name st.example.test is released now\n" || r.err != "" {
		t.Fatalf("%q %q", r.out, r.err)
	}
	f.must(0, "open", "b2", "8081", "--open", "--name", "st")
}

const stagingAccount = "https://acme-staging-v02.api.letsencrypt.org/acme/acct/123"

// stagingPair is the pairing string of a machine whose account is with
// Let's Encrypt's staging directory.
func stagingPair(f *fixture) string {
	f.t.Helper()
	text, _ := f.pairString()
	p, err := pairing.ParsePair(text)
	if err != nil {
		f.t.Fatal(err)
	}
	p.Authority = "letsencrypt.org"
	p.Account = stagingAccount
	out, err := p.Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

// Proves SPEC §5 ("Proposed for phase P"): a wildcard is released by the CAA records at its label's name, and list --held prints it; the label is then free as a wildcard and as a static name.
func TestReleaseWildcard(t *testing.T) {
	w := newWorld(t)
	w.must(0, "machine", "wildcard", "b1", "--label", "apps")
	w.publishWildcard("apps", "b1")
	w.must(0, "verify", wildName)
	w.clk.Advance(time.Minute)
	w.must(0, "close", wildName)
	r := w.run("release", wildName)
	if r.code != 1 || r.err != "portalgun: "+msgCAAAllows+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	w.res.caa["apps.example.test"] = []CAARecord{{Tag: "issue", Value: ";"}, {Tag: "issuewild", Value: ";"}}
	r = w.must(0, "release", wildName, "--accept-old-certificates")
	if r.out != "name "+wildName+" is released now\n" {
		t.Fatalf("%q", r.out)
	}
	now := rfc3339(w.clk.Now().Unix())
	if got := lines(w.must(0, "list", "--held").out); !slices.Equal(got, []string{wildName + " b1 closed " + now + " free from " + now}) {
		t.Fatalf("%q", got)
	}
	w.must(0, "machine", "wildcard", "b2", "--label", "apps")
}

// Proves SPEC §5 ("Proposed for phase P"): list --held prints "-" for a machine that is gone, and "held" for a name not released.
func TestListHeldMachineGone(t *testing.T) {
	w := heldWorld(t)
	closed := rfc3339(w.clk.Now().Unix())
	if r := w.must(0, "list", "--held"); r.out != "app.example.test b1 closed "+closed+" held\n" {
		t.Fatalf("%q", r.out)
	}
	w.must(0, "machine", "rm", "b1")
	if r := w.must(0, "list", "--held"); r.out != "app.example.test - closed "+closed+" held\n" {
		t.Fatalf("%q", r.out)
	}
}
