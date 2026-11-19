package admin

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/registry"
)

func TestCAAAllowsNobody(t *testing.T) {
	rec := func(tag, value string) CAARecord { return CAARecord{Tag: tag, Value: value} }
	for _, c := range []struct {
		name string
		recs []CAARecord
		want bool
	}{
		// Proves SPEC §5 ("Proposed for phase P"): a name with no CAA record of its own allows nobody beyond the zone's record.
		{"no records", nil, true},
		// Proves SPEC §5 ("Proposed for phase P"): a record with an empty issuer allows nobody.
		{"issue ;", []CAARecord{rec("issue", ";")}, true},
		{"issue empty", []CAARecord{rec("issue", "")}, true},
		{"issuewild ;", []CAARecord{rec("issuewild", ";")}, true},
		// Proves SPEC §5 ("Proposed for phase P"): a record of a tag other than issue and issuewild is not read.
		{"iodef only", []CAARecord{rec("iodef", "mailto:x@example.test")}, true},
		// Proves SPEC §5 ("Proposed for phase P"): a record naming an authority and an account allows; release is refused.
		{"issue naming the old account", []CAARecord{rec("issue", ";"), rec("issue", testAuthority+"; accounturi="+testAccount+"; validationmethods=tls-alpn-01")}, false},
		// Proves SPEC §5 ("Proposed for phase P"): a record naming the new holder's account allows too; it is published after release.
		{"issue naming the new account", []CAARecord{rec("issue", testAuthority+"; accounturi=https://ca.example.test/acct/99")}, false},
		// Proves SPEC §5 ("Proposed for phase P"): an issuewild record naming an authority allows.
		{"issuewild naming an authority", []CAARecord{rec("issue", ";"), rec("issuewild", testAuthority)}, false},
		// Proves SPEC §5 ("Proposed for phase P"): the tag is read in any letter case.
		{"ISSUE", []CAARecord{rec("ISSUE", testAuthority)}, false},
		{"IssueWild", []CAARecord{rec("IssueWild", testAuthority)}, false},
		// Proves SPEC §5 ("Proposed for phase P"): a record whose value cannot be read counts as allowing.
		{"unparseable", []CAARecord{rec("issue", "; accounturi")}, false},
		{"critical flag, naming an authority", []CAARecord{{Flag: 128, Tag: "issue", Value: testAuthority}}, false},
	} {
		if got := caaAllowsNobody(c.recs); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// heldWorld is a world whose name app.example.test, held by b1, is closed,
// and whose record at the name is removed.
func heldWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.clk.Advance(time.Minute)
	w.must(0, "close", "app.example.test")
	delete(w.res.caa, "app.example.test")
	return w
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
	free := now + registry.CAAReuse + 200*86400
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
	until := now + registry.CAAReuse + 200*86400
	r := w.must(0, "release", "app.example.test", "--accept-old-certificates")
	if r.out != "name app.example.test is released now\n" || r.err != warning(until) {
		t.Fatalf("%q %q", r.out, r.err)
	}
	w.must(0, "open", "b2", "8080", "--open", "--name", "app")

	w = heldWorld(t)
	w.must(0, "release", "app.example.test")
	w.clk.Advance(time.Hour)
	now = w.clk.Now().Unix()
	until = now + registry.CAAReuse + 200*86400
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
