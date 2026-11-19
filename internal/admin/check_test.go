package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// far is the programmable far end: pushes go to the real red in this
// process unless pushFn takes them, and status documents are the test's own.
type far struct {
	real     *redHost
	pushFn   func(file []byte) ([]byte, error)
	statusFn func() ([]byte, error)
}

func (x *far) Push(ctx context.Context, d, expect string, file []byte) ([]byte, error) {
	if x.pushFn != nil {
		return x.pushFn(file)
	}
	return x.real.Push(ctx, d, expect, file)
}

func (x *far) Status(context.Context, string) ([]byte, error) { return x.statusFn() }

type blueKey struct {
	name   string
	pub    signed.PublicKey
	signer signed.Signer
}

// entry is what the test makes red say about one machine.
type entry struct {
	key       *blueKey
	report    []byte
	connected bool
	last      int64
	displaced int
}

// world is a registry with one red, two machines and a name, whose far end
// gives status documents the test builds from reports it signs as the machines.
type world struct {
	*fixture
	far       *far
	keys      map[string]*blueKey
	entries   map[string]*entry
	extra     []push.PortalStatus
	statusErr error
	raw       []byte
}

const (
	testStateCreated = int64(1_799_000_000)
	day              = 24 * time.Hour
)

func (w *world) nowUnix() int64 { return w.clk.Now().Unix() }

func (w *world) addBlueKey(name string) *blueKey {
	w.t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		w.t.Fatal(err)
	}
	s, err := signed.Ed25519Signer(priv)
	if err != nil {
		w.t.Fatal(err)
	}
	fp := make([]byte, 32)
	rand.Read(fp)
	p := pairing.Pair{
		Format: pairing.Format, PortalKey: s.Public().String(), CertificateKey: signed.EncodeText(fp),
		Authority: testAuthority, Account: w.nextAccount(),
	}
	text, err := p.Encode()
	if err != nil {
		w.t.Fatal(err)
	}
	w.must(0, "machine", "add", name, "--gateway", "r1", "--pair", text)
	k := &blueKey{name: name, pub: s.Public(), signer: s}
	w.keys[name] = k
	return k
}

func newWorld(t *testing.T) *world {
	t.Helper()
	f := newFixture(t)
	f.res.caa[testZone] = []CAARecord{{Tag: "issue", Value: ";"}}
	f.initRed(nil)
	w := &world{fixture: f, keys: map[string]*blueKey{}, entries: map[string]*entry{}}
	w.far = &far{real: f.red, statusFn: func() ([]byte, error) {
		if w.statusErr != nil {
			return nil, w.statusErr
		}
		if w.raw != nil {
			return w.raw, nil
		}
		return w.render(), nil
	}}
	f.tr.inner = w.far
	w.addBlueKey("b1")
	w.addBlueKey("b2")
	f.activeName("app.example.test", "b1")
	w.refresh("b1", nil)
	w.refresh("b2", nil)
	return w
}

// held returns the newest grant the registry issued for a blue.
func (w *world) held(blue string) grant.Held {
	w.t.Helper()
	var h grant.Held
	w.withReg(func(r *registry.Registry) {
		g, err := r.IssuedGrants(blue)
		if err != nil || len(g) == 0 {
			w.t.Fatalf("issued grants: %v", err)
		}
		h = g[0].Held
	})
	return h
}

func (w *world) heldStatement() grant.Held {
	w.t.Helper()
	var h grant.Held
	w.withReg(func(r *registry.Registry) {
		g, err := r.IssuedStatements("r1")
		if err != nil || len(g) == 0 {
			w.t.Fatalf("issued statements: %v", err)
		}
		h = g[0].Held
	})
	return h
}

// seal makes a signed report envelope of rep by key.
func (w *world) seal(rep grant.Report, by signed.Signer) []byte {
	w.t.Helper()
	payload, err := rep.Marshal()
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := signed.Seal(signed.Report, payload, by)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

// report is a healthy report of the machine at the clock's time, holding the
// newest grant and statement, changed by mut.
func (w *world) report(b *blueKey, mut func(r *grant.Report)) grant.Report {
	g, s := w.held(b.name), w.heldStatement()
	rep := grant.Report{
		Format: grant.Format, PortalKey: b.pub.String(), Time: w.nowUnix(), StateCreated: testStateCreated,
		Grant: &g, Statement: &s,
		Certificates: []grant.Certificate{},
		Links:        []grant.LinkUse{}, Served: []grant.Served{},
	}
	if b.name == "b1" {
		rep.Certificates = []grant.Certificate{{Name: "app.example.test", NotAfter: w.nowUnix() + 30*86400}}
	}
	if mut != nil {
		mut(&rep)
	}
	return rep
}

// refresh makes red relay a fresh report of the machine, connected now.
func (w *world) refresh(name string, mut func(r *grant.Report)) {
	w.t.Helper()
	b := w.keys[name]
	w.entries[name] = &entry{
		key: b, report: w.seal(w.report(b, mut), b.signer), connected: true, last: w.nowUnix(),
	}
}

// render is the status document red gives.
func (w *world) render() []byte {
	w.t.Helper()
	st := push.Status{Format: push.StatusFormat, Time: w.nowUnix(), Portals: []push.PortalStatus{}}
	for _, e := range w.entries {
		ps := push.PortalStatus{PortalKey: e.key.pub.String(), Connected: e.connected, LastConnected: e.last, Displaced: e.displaced}
		if e.report != nil {
			ps.Report = json.RawMessage(e.report)
		}
		st.Portals = append(st.Portals, ps)
	}
	st.Portals = append(st.Portals, w.extra...)
	slices.SortFunc(st.Portals, func(a, b push.PortalStatus) int { return strings.Compare(a.PortalKey, b.PortalKey) })
	doc, err := st.Marshal()
	if err != nil {
		w.t.Fatalf("status document: %v", err)
	}
	return doc
}

// lines are the non-empty lines of s.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// wantCheck runs `check` and wants exit 1 with exactly these findings, or
// exit 0 and "nothing needs attention" with none.
func (w *world) wantCheck(want ...string) {
	w.t.Helper()
	r := w.run("check")
	if len(want) == 0 {
		if r.code != 0 || r.out != "nothing needs attention\n" {
			w.t.Fatalf("check: exit %d, want 0 with nothing\nstdout: %s\nstderr: %s", r.code, r.out, r.err)
		}
		return
	}
	if r.code != 1 || !slices.Equal(lines(r.out), want) {
		w.t.Fatalf("check: exit %d\n got: %q\nwant: %q\nstderr: %s", r.code, lines(r.out), want, r.err)
	}
}

func tamper(t *testing.T, env []byte) []byte {
	t.Helper()
	s := string(env)
	i := strings.Index(s, `"payload":"`) + len(`"payload":"`) + 40
	c := byte('A')
	if s[i] == 'A' {
		c = 'B'
	}
	return []byte(s[:i] + string(c) + s[i+1:])
}

// Proves SPEC §9: a healthy system exits 0 with "nothing needs attention", and an entry in red's status for a key the registry does not know is ignored.
func TestCheckHealthy(t *testing.T) {
	w := newWorld(t)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := signed.Ed25519Signer(stranger)
	w.extra = []push.PortalStatus{{PortalKey: s.Public().String(), Connected: true, LastConnected: w.nowUnix(), Displaced: 9}}
	w.wantCheck()
	w.wantCheck()
}

// Proves SPEC §4: a grant red withholds is found when the machine's report, more than an hour after a newer grant was signed, still holds the older one.
func TestCheckWithheldGrant(t *testing.T) {
	for _, row := range []struct {
		wait time.Duration
		want []string
	}{
		// Proves SPEC §6 ("Proposed for phase N", N-42): an hour and a minute after the push the machine has not taken its newest grant, and check exits non-zero.
		{61 * time.Minute, []string{"machine b1: has not taken its newest grant"}},
		// Proves SPEC §6 ("Proposed for phase N", N-42): at 59 minutes the machine is not held to it.
		{59 * time.Minute, nil},
	} {
		t.Run(row.wait.String(), func(t *testing.T) {
			w := newWorld(t)
			old := w.held("b1")
			w.clk.Advance(time.Minute)
			w.must(0, "push")
			w.clk.Advance(row.wait)
			w.refresh("b1", func(r *grant.Report) { r.Grant = &old })
			w.refresh("b2", nil)
			w.wantCheck(row.want...)
		})
	}
}

// Proves SPEC §4: a report that was altered, signed by another key, or of another machine presented under this machine's key is not blue's word, and the finding is made.
func TestCheckAlteredReports(t *testing.T) {
	const want = "machine b1: the gateway relayed something that is not this machine's report"
	other := func(t *testing.T) signed.Signer {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		s, err := signed.Ed25519Signer(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	rows := []struct {
		name string
		make func(t *testing.T, w *world) []byte
	}{
		// Proves SPEC §4: one byte of the payload changed.
		{"payload altered", func(t *testing.T, w *world) []byte { return tamper(t, w.entries["b1"].report) }},
		// Proves SPEC §4: a report signed by another key.
		{"other key", func(t *testing.T, w *world) []byte {
			return w.seal(w.report(w.keys["b1"], nil), other(t))
		}},
		// Proves SPEC §4: another registered machine's report presented under this machine's key.
		{"other machine's report", func(t *testing.T, w *world) []byte { return w.entries["b2"].report }},
		// Proves SPEC §4: a report signed by this machine's key that names another machine's key.
		{"names another key", func(t *testing.T, w *world) []byte {
			rep := w.report(w.keys["b1"], func(r *grant.Report) { r.PortalKey = w.keys["b2"].pub.String() })
			return w.seal(rep, w.keys["b1"].signer)
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			w := newWorld(t)
			w.wantCheck()
			w.clk.Advance(time.Minute)
			w.refresh("b2", nil)
			w.refresh("b1", nil)
			w.entries["b1"].report = row.make(t, w)
			w.wantCheck(want)
		})
	}
}

// Proves SPEC §9: an older report after a newer one was seen is a finding, and the very same report again is not.
func TestCheckReplay(t *testing.T) {
	w := newWorld(t)
	oldReport := w.entries["b1"].report
	w.wantCheck()
	w.clk.Advance(time.Minute)
	w.refresh("b1", nil)
	w.refresh("b2", nil)
	w.wantCheck()
	w.wantCheck() // the same reports again are normal
	w.entries["b1"].report = oldReport
	w.wantCheck("machine b1: the gateway relayed a report older than one already seen")
	w.refresh("b1", nil)
	w.wantCheck()
}

// Proves SPEC §9: a machine whose newest report is more than a day old, or that has no report a day after pairing, fails check.
func TestCheckStalePortal(t *testing.T) {
	t.Run("stale", func(t *testing.T) {
		w := newWorld(t)
		w.wantCheck()
		w.clk.Advance(25 * time.Hour)
		w.refresh("b2", nil)
		w.entries["b1"].last = w.nowUnix()
		w.wantCheck("machine b1: its newest report is more than a day old")
	})
	t.Run("no report after a day", func(t *testing.T) {
		w := newWorld(t)
		w.entries["b1"].report = nil
		w.wantCheck()
		w.clk.Advance(25 * time.Hour)
		w.refresh("b2", nil)
		w.entries["b1"].report = nil
		w.entries["b1"].last = w.nowUnix()
		w.entries["b1"].connected = true
		w.wantCheck("machine b1: has no report and was paired more than a day ago")
	})
}

// Proves SPEC §4: a grant the registry never issued fails check whatever its serial number.
func TestCheckGrantNeverIssued(t *testing.T) {
	w := newWorld(t)
	h := w.held("b1")
	w.refresh("b1", func(r *grant.Report) { r.Grant = &grant.Held{Serial: h.Serial, Hash: grant.Hash([]byte("not issued"))} })
	w.wantCheck("machine b1: holds a grant the registry never issued")
}

// Proves SPEC §9: a statement the registry never issued fails check.
func TestCheckStatementNeverIssued(t *testing.T) {
	w := newWorld(t)
	s := w.heldStatement()
	w.refresh("b2", func(r *grant.Report) {
		r.Statement = &grant.Held{Serial: s.Serial + 1, Hash: grant.Hash([]byte("not issued"))}
	})
	w.wantCheck("machine b2: holds a tunnel statement the registry never issued")
}

// Proves SPEC §9: DNS that is not what was recorded or printed fails check, and so does a lookup that failed.
func TestCheckDNS(t *testing.T) {
	rows := []struct {
		name string
		mut  func(w *world)
		want string
	}{
		// Proves SPEC §9: a changed CAA record at an active name.
		{"name CAA", func(w *world) {
			w.res.caa["app.example.test"] = []CAARecord{{Tag: "issue", Value: "evil.example.test"}}
		}, "portal app.example.test: " + msgWrongCAA},
		// Proves SPEC §9: a zone's CAA record that allows an authority.
		{"zone CAA", func(w *world) {
			w.res.caa[testZone] = []CAARecord{{Tag: "issue", Value: testAuthority}}
		}, "zone example.test: the CAA records are not the single record that forbids all issuance"},
		// Proves SPEC §9: changed name servers.
		{"name servers", func(w *world) { w.res.ns = []string{"ns1.example.test", "ns9.example.test"} },
			"zone example.test: the name servers are not the ones recorded"},
		// Proves SPEC §9: a missing DS record.
		{"DS missing", func(w *world) { w.res.ds = nil },
			"zone example.test: the DS records are not the ones recorded"},
		// Proves SPEC §9: a failed lookup.
		{"lookup failed", func(w *world) { w.res.dsErr = ErrLookup },
			"zone example.test: the DS records could not be looked up"},
		// Proves SPEC §9: a failed lookup at an active name.
		{"name lookup failed", func(w *world) { w.res.caaErr["app.example.test"] = ErrLookup },
			"portal app.example.test: " + msgLookup},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			w := newWorld(t)
			w.wantCheck()
			row.mut(w)
			w.wantCheck(row.want)
		})
	}
}

// Proves SPEC §9: each of the remaining rules fails check from reports and red's words, with the right finding.
func TestCheckReportRules(t *testing.T) {
	rows := []struct {
		name string
		do   func(w *world)
		want []string
	}{
		// Proves SPEC §9: a rise in a count is reported once and not again on the next run.
		{"counts risen", func(w *world) {
			w.refresh("b1", func(r *grant.Report) { r.Counts.Alarms = 1 })
			w.wantCheck("machine b1: counts have risen since the last check: alarms")
			w.wantCheck()
			w.clk.Advance(time.Minute)
			w.refresh("b1", func(r *grant.Report) { r.Counts.Alarms = 1; r.Counts.GrantsRefused = 2 })
			w.refresh("b2", nil)
			w.wantCheck("machine b1: counts have risen since the last check: refusals")
			w.wantCheck()
		}, nil},
		// Proves SPEC §9: a state created at another time than check saw is a finding.
		{"new state", func(w *world) {
			w.wantCheck()
			w.clk.Advance(time.Minute)
			w.refresh("b1", func(r *grant.Report) { r.StateCreated = testStateCreated + 5000 })
			w.refresh("b2", nil)
		}, []string{"machine b1: has new state"}},
		// Proves SPEC §9: a report dated more than two minutes ahead is a finding.
		{"clock ahead", func(w *world) {
			w.refresh("b1", func(r *grant.Report) { r.Time += 121 })
		}, []string{"machine b1: its newest report is dated ahead of the admin's clock: its clock is ahead, or the admin's is behind"}},
		// Proves SPEC §9: a grant past half its life is a finding.
		{"half life", func(w *world) {
			w.clk.Advance(16 * day)
			w.refresh("b1", nil)
			w.refresh("b2", nil)
		}, []string{"machine b1: no grant has been signed for it for more than 26 hours; is portalgun-push.timer running?",
			"machine b1: its grant is past half its life",
			"machine b2: no grant has been signed for it for more than 26 hours; is portalgun-push.timer running?",
			"machine b2: its grant is past half its life"}},
		// Proves SPEC §9: a certificate with less than two days left is a finding.
		{"certificate near expiry", func(w *world) {
			w.refresh("b1", func(r *grant.Report) { r.Certificates[0].NotAfter = r.Time + 100_000 })
		}, []string{"machine b1: the certificate for app.example.test has less than two days left"}},
		// Proves SPEC §9: three failed attempts in a row are a finding.
		{"three failures", func(w *world) {
			w.refresh("b1", func(r *grant.Report) {
				r.Certificates[0].Failures, r.Certificates[0].LastError = 3, "the authority said no"
			})
		}, []string{"machine b1: the certificate for app.example.test has failed three attempts or more in a row, reported [the authority said no]"}},
		// Proves SPEC §5, §9: a wildcard's certificate is judged as a name's is, and the finding names it as the wildcard "*.<label>.<zone>", so that it is not taken for a static name's of the same label.
		{"wildcard certificate", func(w *world) {
			w.refresh("b1", func(r *grant.Report) {
				r.Certificates = append(r.Certificates,
					grant.Certificate{Name: "app.example.test", Wildcard: true, NotAfter: r.Time + 100_000, Failures: 3, LastError: "the challenge failed"})
			})
		}, []string{
			"machine b1: the certificate for *.app.example.test has less than two days left",
			"machine b1: the certificate for *.app.example.test has failed three attempts or more in a row, reported [the challenge failed]",
		}},
		// Proves SPEC §9: red's word that a machine has been disconnected for four days is a finding.
		{"disconnected", func(w *world) {
			w.entries["b2"].connected = false
			w.entries["b2"].last = w.nowUnix() - 4*86400
		}, []string{"machine b2: the gateway says it has been disconnected for more than three days"}},
		// Proves SPEC §9: a rise in red's count of a machine's displacements is a finding, once.
		{"red displaced", func(w *world) {
			w.entries["b2"].displaced = 2
			w.wantCheck("machine b2: the gateway says second tunnels have displaced it more often since the last check")
			w.wantCheck()
			w.entries["b2"].displaced = 0 // red restarted: no finding
		}, nil},
		// Proves SPEC §9: a registered machine with no entry in red's status, after an accepted push that listed its grant, is a finding.
		{"no entry", func(w *world) { delete(w.entries, "b2") },
			[]string{"machine b2: the gateway's status has no entry for this machine, though its grant was accepted"}},
		// Proves SPEC §9: a red that cannot be asked for status is a finding, and the stored reports are still judged.
		{"red unreachable", func(w *world) {
			w.wantCheck()
			w.statusErr = errors.New("unreachable")
			w.clk.Advance(25 * time.Hour)
		}, []string{
			"gateway r1: could not be read back",
			"machine b1: its newest report is more than a day old",
			"machine b2: its newest report is more than a day old",
		}},
		// Proves SPEC §9: a status document that is garbage is a finding.
		{"garbage", func(w *world) { w.raw = []byte("garbage") }, []string{"gateway r1: gave no usable status"}},
		// Proves SPEC §9: a document in a format this program does not read is a finding.
		{"unknown format", func(w *world) {
			w.raw = []byte(`{"format":2,"time":1,"portals":[]}`)
		}, []string{"gateway r1: gave no usable status"}},
		// Proves SPEC §9: a push that is pending is a finding.
		{"push pending", func(w *world) {
			w.far.pushFn = func([]byte) ([]byte, error) { return nil, errors.New("unreachable") }
			text, _ := w.pairString()
			w.must(3, "machine", "add", "b3", "--gateway", "r1", "--pair", text)
		}, []string{"gateway r1: a change is pending push", "gateway r1: the last push did not go through"}},
		// Proves SPEC §9: a grant red left out of the last accepted push is a finding with red's reason.
		{"left out", func(w *world) {
			w.far.pushFn = func(file []byte) ([]byte, error) {
				a := push.Answer{
					Format: push.Format, File: push.FileHash(file), Result: push.Accepted, Held: stmtHashOf(file),
					LeftOut: []push.LeftOut{{Index: 0, Reason: push.GrantSignature}},
				}
				return a.Marshal()
			}
			w.must(0, "push")
		}, []string{"machine b1: the gateway left its grant out of the last accepted push, reported [signature]"}},
		// Proves SPEC §9: a push red refused is a finding with red's reason.
		{"push refused", func(w *world) {
			w.far.pushFn = func(file []byte) ([]byte, error) {
				a := push.NewRefused(file, push.ReasonBusy, "")
				return a.Marshal()
			}
			text, _ := w.pairString()
			w.must(3, "machine", "add", "b3", "--gateway", "r1", "--pair", text)
		}, []string{"gateway r1: a change is pending push", "gateway r1: the last push was refused, reported [busy]"}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			w := newWorld(t)
			row.do(w)
			w.wantCheck(row.want...)
		})
	}
}

// script writes an executable that runs body, in a directory only the test's account can write.
func script(t *testing.T, body string) string {
	t.Helper()
	dir := filepath.Join(testutil.PrivateDir(t), "bin")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "notify")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// Proves SPEC §9: with findings the notify program gets exactly the finding lines on standard input.
func TestCheckNotify(t *testing.T) {
	w := newWorld(t)
	out := filepath.Join(t.TempDir(), "got")
	prog := script(t, "/bin/cat > "+out)
	w.res.ds = nil
	w.res.caa[testZone] = nil
	r := w.run("check", "--notify", prog)
	if r.code != 1 || r.err != "" {
		t.Fatalf("exit %d: %s%s", r.code, r.out, r.err)
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != r.out || len(lines(r.out)) != 2 {
		t.Fatalf("the program got %q, stdout %q, %v", got, r.out, err)
	}
}

// Proves SPEC §9: with no findings the notify program is not run.
func TestCheckNotifyNotRun(t *testing.T) {
	w := newWorld(t)
	marker := filepath.Join(t.TempDir(), "ran")
	r := w.run("check", "--notify", script(t, ": > "+marker))
	if r.code != 0 || r.out != "nothing needs attention\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the program ran")
	}
}

// Proves SPEC §9: a notify program that fails its check ends check with status 2 and nothing else done.
func TestCheckNotifyRefused(t *testing.T) {
	w := newWorld(t)
	w.res.ds = nil
	for _, prog := range []string{"/nonexistent/prog", "relative", filepath.Join(t.TempDir(), "absent")} {
		r := w.run("check", "--notify", prog)
		if r.code != 2 || r.out != "" || strings.Contains(r.err, prog) {
			t.Fatalf("%q: %d %q %q", prog, r.code, r.out, r.err)
		}
	}
	w.withReg(func(r *registry.Registry) {
		if _, ok, _ := r.Report("b1"); ok {
			t.Error("something was read back")
		}
	})
}

// Proves SPEC §9: a notify program that fails adds one fixed line on standard error and check still exits 1.
func TestCheckNotifyFails(t *testing.T) {
	w := newWorld(t)
	w.res.ds = nil
	r := w.run("check", "--notify", script(t, "exit 1"))
	if r.code != 1 || len(lines(r.out)) != 1 || len(lines(r.err)) != 1 {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
}

// Proves SPEC §9: status prints red's words marked as red's, and the report's, with outside text bracketed after reported.
func TestStatus(t *testing.T) {
	w := newWorld(t)
	longErr := strings.Repeat("e", 200)
	w.refresh("b1", func(r *grant.Report) {
		r.Certificates[0].Failures, r.Certificates[0].LastError = 1, longErr
		r.LastRefusal = &grant.Refusal{What: "grant", Serial: 3, Reason: "bad signature", Time: r.Time - 5}
		r.Counts.GrantsRefused = 1
	})
	w.entries["b1"].displaced = 2
	r := w.run("status")
	if r.code != 0 {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	now := rfc3339(w.nowUnix())
	g := w.held("b1")
	for _, want := range []string{
		"gateway r1: read back",
		"machine b1: the gateway says connected, last connected " + now + ", displaced 2 times (the gateway's word)",
		"machine b1: newest report made " + now,
		"machine b1: holds grant serial " + itoa(g.Serial) + ", the newest issued",
		"machine b1: holds tunnel statement serial " + itoa(w.heldStatement().Serial) + ", the newest issued",
		"machine b1: refusals 1, displacements 0, alarms 0",
		"of a grant, serial 3, reported [bad signature]",
		"certificate app.example.test: expires ",
		"failures 1, last error reported [" + longErr + "]",
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("missing %q in\n%s", want, r.out)
		}
	}
	// A single red by name; an unknown one is refused.
	if r := w.run("status", "r1"); r.code != 0 {
		t.Errorf("status r1: %d", r.code)
	}
	if r := w.run("status", "nosuch"); r.code != 1 {
		t.Errorf("status nosuch: %d", r.code)
	}
}

// Proves SPEC §8: the admin sees which names a machine serves.
func TestStatusServed(t *testing.T) {
	w := newWorld(t)
	w.must(0, "open", "b1", "7001", "--restricted", "--name", "r")
	w.refresh("b1", func(r *grant.Report) {
		r.Served = []grant.Served{
			{Name: "a.example.test", Port: 8080},
			{Name: "app.example.test", Port: 8080},
			{Name: "r.example.test", Port: 7001},
		}
	})
	r := w.run("status")
	if r.code != 0 {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	// Proves SPEC §6 ("Proposed for phase O"): status shows open or restricted for each portal served ("-" for a name the registry does not hold).
	// Proves SPEC §6: an open portal on a port carries no warning in status.
	want := "machine b1: serves a.example.test: -, port 8080, reachable by any local account\n" +
		"machine b1: serves app.example.test: open, port 8080\n" +
		"machine b1: serves r.example.test: restricted, port 7001, reachable by any local account\n"
	if !strings.Contains(r.out, want) {
		t.Errorf("missing %q in\n%s", want, r.out)
	}
}

// Proves SPEC §8 ("A compromised machine"): a name a machine reports it serves that the registry gives to another machine is marked so in status, and check finds it.
func TestStatusServedNotMine(t *testing.T) {
	w := newWorld(t)
	w.activeName("o.example.test", "b2")
	w.refresh("b1", func(r *grant.Report) {
		r.Served = []grant.Served{
			{Name: "app.example.test", Port: 8080},
			{Name: "o.example.test", Port: 9000},
		}
	})
	r := w.run("status")
	if r.code != 0 {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	want := "machine b1: serves app.example.test: open, port 8080\n" +
		"machine b1: serves o.example.test: not this machine's, port 9000, reachable by any local account\n"
	if !strings.Contains(r.out, want) {
		t.Errorf("missing %q in\n%s", want, r.out)
	}
	r = w.run("check")
	finding := "machine b1: it reports that it serves a name the registry gives to another machine; portalgun status marks it not this machine's\n"
	if r.code != 1 || !strings.Contains(r.out, finding) {
		t.Errorf("check %d, missing %q in\n%s", r.code, finding, r.out)
	}
}

// Proves SPEC §8: the admin sees which names a machine serves; a machine with no report shows none.
func TestStatusServedNoReport(t *testing.T) {
	w := newWorld(t)
	w.raw = []byte("garbage")
	r := w.run("status")
	if strings.Contains(r.out, ": serves ") {
		t.Fatalf("%s", r.out)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// Proves SPEC §9: status exits 1 when a red cannot be read back, and says so, and shows that an old grant a report holds is not the newest.
func TestStatusUnreadable(t *testing.T) {
	w := newWorld(t)
	old := w.held("b1")
	w.clk.Advance(time.Minute)
	w.must(0, "push")
	w.refresh("b1", func(r *grant.Report) { r.Grant = &old })
	if r := w.run("status"); r.code != 0 || !strings.Contains(r.out, "issued, but not the newest") {
		t.Fatalf("%d %s", r.code, r.out)
	}
	w.statusErr = errors.New("unreachable")
	r := w.run("status")
	if r.code != 1 || !strings.Contains(r.out, "gateway r1: could not be read back") || !strings.Contains(r.out, "newest report made") {
		t.Fatalf("%d %s", r.code, r.out)
	}
	w.statusErr, w.raw = nil, []byte("garbage")
	if r := w.run("status"); r.code != 1 || !strings.Contains(r.out, "gateway r1: gave no usable status") {
		t.Fatalf("%d %s", r.code, r.out)
	}
}

// Proves SPEC §9: `gateway add --prepared` refuses a zone with no DS record, or whose records cannot be looked up, and records nothing.
func TestRedInitPreparedRefusals(t *testing.T) {
	for _, row := range []struct {
		name string
		mut  func(r *fakeResolver)
		want string
	}{
		// Proves SPEC §9: no DS record means the zone is not signed.
		{"no DS", func(r *fakeResolver) { r.ds = nil }, "not signed"},
		// Proves SPEC §9: a failed DS lookup.
		{"DS lookup", func(r *fakeResolver) { r.dsErr = ErrLookup }, "could not be looked up"},
		// Proves SPEC §9: a failed name server lookup.
		{"NS lookup", func(r *fakeResolver) { r.nsErr = ErrLookup }, "could not be looked up"},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newFixture(t)
			key := f.adminKeyFromInit()
			h := startRed(t, key, f.clk)
			f.tr.inner = h
			row.mut(f.res)
			r := f.run("gateway", "add", "r1", testDest, "--zone", testZone, "--prepared", h.pub.String())
			if r.code != 1 || !strings.Contains(r.err, row.want) || strings.Contains(r.all(), testDest) {
				t.Fatalf("%d %q", r.code, r.all())
			}
			if l := f.must(0, "gateway", "list"); l.out != "" {
				t.Fatalf("a red was recorded: %q", l.out)
			}
		})
	}
}

// Proves SPEC §9: `gateway add --prepared` records the zone's name servers and DS records and prints them.
func TestRedInitPreparedRecords(t *testing.T) {
	f := newFixture(t)
	f.res.ns = []string{"ns2.example.test", "ns1.example.test"}
	f.initRed(nil)
	f.withReg(func(r *registry.Registry) {
		red, err := r.GetRed("r1")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(red.NameServers, []string{"ns1.example.test", "ns2.example.test"}) || !slices.Equal(red.DS, f.res.ds) || red.Added != f.clk.Now().Unix() {
			t.Fatalf("%+v", red)
		}
	})
}

// Proves SPEC §9: what was signed is recorded before the push, so a grant that red never acknowledged is still known as issued.
func TestIssuedBeforePush(t *testing.T) {
	f := newFixture(t)
	key := f.adminKeyFromInit()
	h := startRed(t, key, f.clk)
	down := func(context.Context, string, []byte) ([]byte, error) { return nil, errors.New("unreachable") }
	f.tr.inner = transportFunc(down)
	if r := f.run("gateway", "add", "r1", testDest, "--zone", testZone, "--prepared", h.pub.String()); r.code != 3 {
		t.Fatalf("%d %s", r.code, r.all())
	}
	text, _ := f.pairString()
	if r := f.run("machine", "add", "b1", "--gateway", "r1", "--pair", text); r.code != 3 {
		t.Fatalf("%d %s", r.code, r.all())
	}
	f.withReg(func(r *registry.Registry) {
		st, err := r.IssuedStatements("r1")
		if err != nil || len(st) != 2 {
			t.Fatalf("statements %v %v", st, err)
		}
		gr, err := r.IssuedGrants("b1")
		if err != nil || len(gr) != 1 {
			t.Fatalf("grants %v %v", gr, err)
		}
	})
}
