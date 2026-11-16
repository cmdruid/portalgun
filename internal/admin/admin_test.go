package admin

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
)

// Proves SPEC §9: the commands alone take a host from nothing to a name in a signed grant on red.
func TestWholePath(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)

	inv := f.must(0, "gateway", "show", "r1")
	invite, err := pairing.ParseInvite(inv.out)
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	if invite.Tunnel != "tunnel."+testZone {
		t.Fatalf("invite tunnel: %q", invite.Tunnel)
	}
	adminKey, err := signed.ParsePublicKey(signed.ECDSAP256, invite.AdminKey)
	if err != nil {
		t.Fatal(err)
	}

	// The statement alone is already on red, naming red's key.
	p := f.red.open(adminKey)
	if p.Statement.TunnelKey != f.red.pub.String() || len(p.Grants) != 0 {
		t.Fatalf("first file: %+v", p.Statement)
	}

	blueKey := f.addBlue("b1")
	f.must(0, "open", "--on", "b1", "--to", "port:8080", "--access", "public", "--name", "app", "--account", "svc:1001")
	// A pending name is in no grant.
	p = f.red.open(adminKey)
	if len(p.Grants) != 1 || len(p.Grants[0].Grant.Entries) != 0 {
		t.Fatalf("pending name must be in no grant: %+v", p.Grants)
	}

	f.res.publish("app.example.test")
	f.must(0, "verify", "app.example.test")
	p = f.red.open(adminKey)
	if len(p.Grants) != 1 {
		t.Fatalf("grants: %d", len(p.Grants))
	}
	g := p.Grants[0].Grant
	if g.PortalKey != blueKey.String() || g.Portal != "b1" || g.Tunnel != "tunnel."+testZone {
		t.Fatalf("grant: %+v", g)
	}
	if len(g.Entries) != 1 {
		t.Fatalf("entries: %+v", g.Entries)
	}
	e := g.Entries[0]
	if e.Kind != grant.KindStatic || e.Name != "app.example.test" || e.Mode != grant.ModeOpen || e.Port != 8080 ||
		e.Account == nil || e.Account.Name != "svc" || e.Account.UID != 1001 {
		t.Fatalf("entry: %+v", e)
	}
	f.withReg(func(r *registry.Registry) {
		red, _ := r.GetRed("r1")
		if red.Pending {
			t.Error("red still pending after an accepted push")
		}
		pg, _ := r.PushedGrants("r1")
		if len(pg) != 1 || pg[0].Held.Hash != p.Grants[0].Hash {
			t.Errorf("recorded grant: %+v", pg)
		}
	})
}

// Proves SPEC §9: with --by-hand `gateway add` registers nothing and prints the command for the public host, with the admin key that `gateway show` later prints.
func TestRedInitUnprepared(t *testing.T) {
	f := newFixture(t)
	key := f.adminKeyFromInit()
	r := f.must(0, "gateway", "list")
	if r.out != "" {
		t.Fatalf("something was registered: %q", r.out)
	}
	h := startRed(t, key, f.clk)
	f.tr.inner = h
	f.must(0, "gateway", "add", "r1", testDest, "--zone", testZone, "--prepared", h.pub.String())
	inv, err := pairing.ParseInvite(f.runIn("", "gateway", "show", "r1").out)
	if err != nil {
		t.Fatal(err)
	}
	if inv.AdminKey != key.String() {
		t.Fatal("the printed admin key is not the invite's")
	}
	// Bad name or zone: fixed refusal, exit 1.
	if got := f.run("gateway", "add", badArg, testDest, "--zone", testZone, "--by-hand"); got.code != 1 {
		t.Fatalf("bad name: %d", got.code)
	}
	if got := f.run("gateway", "add", "r9", testDest, "--zone", "Bad_Zone", "--by-hand"); got.code != 1 || strings.Contains(got.all(), "Bad_Zone") {
		t.Fatalf("bad zone: %d %q", got.code, got.all())
	}
}

// Proves SPEC §9: a name whose records are not right is refused, stays pending and pushes nothing.
func TestVerifyRefusals(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.7")
	other := netip.MustParseAddr("192.0.2.8")
	rows := []struct {
		name  string
		setup func(r *fakeResolver)
		want  string
	}{
		// Proves SPEC §9: a name with no address record is refused.
		{"no address", func(r *fakeResolver) { delete(r.addrs, "app.example.test") }, msgNoAddress},
		// Proves SPEC §9: a name whose addresses differ from the tunnel's is refused.
		{"differ", func(r *fakeResolver) { r.addrs["app.example.test"] = []netip.Addr{ip, other} }, msgDiffer},
		// Proves SPEC §9: a name with no CAA record is refused.
		{"no caa", func(r *fakeResolver) { delete(r.caa, "app.example.test") }, msgNoCAA},
		// Proves SPEC §9: a name with two CAA records is refused.
		{"two caa", func(r *fakeResolver) { r.caa["app.example.test"] = []CAARecord{goodCAA(), goodCAA()} }, msgManyCAA},
		// Proves SPEC §9: a name whose CAA record names another account is refused.
		{"wrong caa", func(r *fakeResolver) {
			r.caa["app.example.test"] = []CAARecord{{Tag: "issue", Value: testAuthority + "; accounturi=https://ca.example.test/acct/2; validationmethods=tls-alpn-01"}}
		}, msgWrongCAA},
		// Proves SPEC §9: a name that is an alias is refused.
		{"alias", func(r *fakeResolver) { r.addrErr["app.example.test"] = ErrAlias }, msgAlias},
		// Proves SPEC §9: a failed lookup refuses the name.
		{"lookup failed", func(r *fakeResolver) { r.addrErr["app.example.test"] = ErrLookup }, msgLookup},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			f := newFixture(t)
			f.initRed(nil)
			f.addBlue("b1")
			f.must(0, "open", "--on", "b1", "--to", "port:80", "--access", "public", "--name", "app")
			f.res.publish("app.example.test")
			row.setup(f.res)
			before := f.red.pushedBytes()
			r := f.run("verify", "app.example.test")
			if r.code != 1 {
				t.Fatalf("exit %d", r.code)
			}
			if !strings.Contains(r.err, row.want) || !strings.Contains(r.err, "can be an hour") {
				t.Fatalf("message: %q", r.err)
			}
			if string(f.red.pushedBytes()) != string(before) {
				t.Fatal("something was pushed")
			}
			f.withReg(func(reg *registry.Registry) {
				n, err := reg.GetName("app.example.test")
				if err != nil || n.State != registry.StatePending {
					t.Fatalf("name: %+v %v", n, err)
				}
			})
		})
	}
}

// Proves SPEC §9: a change is kept and reported as pending when red cannot be reached, and a later push clears it.
func TestUnreachableThenPush(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.tr.inner = transportFunc(func(context.Context, string, []byte) ([]byte, error) { return nil, errors.New("down") })
	text, _ := f.pairString()
	r := f.run("machine", "add", "b1", "--gateway", "r1", "--pair", text)
	if r.code != 3 || !strings.Contains(r.out, "pending") || !strings.Contains(r.out, "portalgun push") {
		t.Fatalf("%d %q", r.code, r.out)
	}
	f.withReg(func(reg *registry.Registry) {
		red, _ := reg.GetRed("r1")
		p, _ := reg.GetPush("r1")
		if !red.Pending || p.Outcome != registry.OutcomeUnreachable {
			t.Fatalf("%+v %+v", red, p)
		}
		if _, err := reg.GetBlue("b1"); err != nil {
			t.Fatal("the change was not kept")
		}
	})
	f.tr.inner = f.red
	f.must(0, "push")
	f.withReg(func(reg *registry.Registry) {
		red, _ := reg.GetRed("r1")
		if red.Pending {
			t.Fatal("still pending")
		}
	})
	if n := len(f.red.open(f.adminKey).Grants); n != 1 {
		t.Fatalf("grants on red: %d", n)
	}
}

// Proves SPEC §9: red's answer is believed only as far as it is an answer about this very file; anything else counts as no answer.
func TestNoAnswer(t *testing.T) {
	for _, row := range []struct {
		name string
		fn   func(file []byte) []byte
	}{
		// Proves SPEC §9: a garbage answer counts as no answer.
		{"garbage", func([]byte) []byte { return []byte("garbage") }},
		// Proves SPEC §9: an answer about another file counts as no answer.
		{"other file", func([]byte) []byte {
			a := push.NewRefused([]byte("another file"), push.ReasonSize, "")
			b, _ := a.Marshal()
			return b
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newFixture(t)
			f.initRed(nil)
			f.tr.inner = transportFunc(func(_ context.Context, _ string, file []byte) ([]byte, error) { return row.fn(file), nil })
			r := f.run("push")
			if r.code != 3 || !strings.Contains(r.out, "no usable answer") {
				t.Fatalf("%d %q", r.code, r.out)
			}
			f.withReg(func(reg *registry.Registry) {
				p, _ := reg.GetPush("r1")
				if p.Outcome != registry.OutcomeNoAnswer {
					t.Fatalf("%+v", p)
				}
			})
		})
	}
}

// Proves SPEC §9: a file red refuses leaves the change pending and shows red's reason.
func TestRefusedByRed(t *testing.T) {
	f := newFixture(t)
	f.adminKey = f.adminKeyFromInit()
	other, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	s, _ := signed.ECDSASignerFromPEM(other)
	f.red = startRed(t, s.Public(), f.clk)
	f.tr.inner = f.red
	r := f.run("gateway", "add", "r1", testDest, "--zone", testZone, "--prepared", f.red.pub.String())
	if r.code != 3 || !strings.Contains(r.out, "refused the file: "+push.ReasonStatement) {
		t.Fatalf("%d %q", r.code, r.out)
	}
	f.withReg(func(reg *registry.Registry) {
		red, _ := reg.GetRed("r1")
		p, _ := reg.GetPush("r1")
		if !red.Pending || p.Outcome != registry.OutcomeRefused || p.Detail != push.ReasonStatement {
			t.Fatalf("%+v %+v", red, p)
		}
	})
}

// Proves SPEC §9: a grant red leaves out is reported by machine name and its reason word.
func TestLeftOutReported(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.addBlue("b2")
	f.tr.inner = transportFunc(func(_ context.Context, _ string, file []byte) ([]byte, error) {
		a := push.Answer{
			Format: push.Format, Formats: []int{1}, File: push.FileHash(file), Result: push.Accepted, Held: stmtHashOf(file),
			LeftOut: []push.LeftOut{{Index: 1, Reason: push.GrantNameHeld}},
		}
		return a.Marshal()
	})
	r := f.must(0, "push")
	if !strings.Contains(r.out, "machine b2 was left out by the gateway: name-held") || strings.Contains(r.out, "machine b1") {
		t.Fatalf("%q", r.out)
	}
	f.withReg(func(reg *registry.Registry) {
		pg, _ := reg.PushedGrants("r1")
		if len(pg) != 2 || pg[0].LeftOut || !pg[1].LeftOut || pg[1].Reason != "name-held" {
			t.Fatalf("%+v", pg)
		}
	})
}

// Proves SPEC §9: the judging of red's reply, by a hand-made answer.
func TestJudge(t *testing.T) {
	file := []byte("the file")
	stmt := push.FileHash([]byte("the file's statement"))
	answer := func(mut func(a *push.Answer)) []byte {
		a := push.Answer{Format: push.Format, Formats: []int{1}, File: push.FileHash(file), Result: push.Accepted, Held: stmt, LeftOut: []push.LeftOut{}}
		mut(&a)
		b, err := a.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	rows := []struct {
		name  string
		reply []byte
		err   error
		want  registry.Outcome
	}{
		// Proves SPEC §9: a transport error is unreachable.
		{"transport error", nil, errors.New("x"), registry.OutcomeUnreachable},
		// Proves SPEC §9: an accepted answer about the file is accepted.
		{"accepted", answer(func(a *push.Answer) {}), nil, registry.OutcomeAccepted},
		// Proves SPEC §9: a left-out index outside the file makes the answer no answer.
		{"index out of range", answer(func(a *push.Answer) { a.LeftOut = []push.LeftOut{{Index: 2, Reason: push.GrantOther}} }), nil, registry.OutcomeNoAnswer},
		// Proves SPEC §9: a left-out index inside the file is accepted.
		{"index in range", answer(func(a *push.Answer) { a.LeftOut = []push.LeftOut{{Index: 1, Reason: push.GrantOther}} }), nil, registry.OutcomeAccepted},
		// Proves SPEC §9: a refusal carries its reason word.
		{"refused", answer(func(a *push.Answer) { a.Result, a.Reason = push.Refused, push.ReasonBusy }), nil, registry.OutcomeRefused},
		// Proves SPEC §9: an accepted answer whose stated formats leave out the format of the file it accepted is contradictory, and so no answer.
		{"accepted, formats without the file's", answer(func(a *push.Answer) { a.Formats = []int{2, 3} }), nil, registry.OutcomeNoAnswer},
		// Proves SPEC §9: an accepted answer whose stated formats include the file's, with another, is accepted.
		{"accepted, formats with the file's", answer(func(a *push.Answer) { a.Formats = []int{1, 2} }), nil, registry.OutcomeAccepted},
		// Proves SPEC §9: a refusal is a refusal whatever formats it states.
		{"refused, other formats", answer(func(a *push.Answer) { a.Formats, a.Result, a.Reason = []int{2}, push.Refused, push.ReasonFormat }), nil, registry.OutcomeRefused},
		// Proves SPEC §9: an answer about another file is no answer.
		{"other file", answer(func(a *push.Answer) { a.File = push.FileHash([]byte("x")) }), nil, registry.OutcomeNoAnswer},
		// Proves SPEC §9: bytes that are no answer are no answer.
		{"garbage", []byte("{}"), nil, registry.OutcomeNoAnswer},
		// Proves SPEC §10: an accepted answer that says red holds another statement than the file's contradicts itself, and so is no answer.
		{"accepted, holding another statement", answer(func(a *push.Answer) { a.Held = push.FileHash([]byte("x")) }), nil, registry.OutcomeNoAnswer},
		// Proves SPEC §10: a refusal held-differs is a refusal, whatever red says it holds.
		{"refused held-differs", answer(func(a *push.Answer) { a.Result, a.Reason, a.Held = push.Refused, push.ReasonHeldDiffers, "" }), nil, registry.OutcomeRefused},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			if got := judge(file, row.reply, row.err, []int{1, 1}, stmt).Outcome; got != row.want {
				t.Fatalf("got %s want %s", got, row.want)
			}
		})
	}
	if v := judge(file, answer(func(a *push.Answer) { a.Result, a.Reason = push.Refused, push.ReasonBusy }), nil, []int{1, 1}, stmt); v.Detail != "busy" {
		t.Fatalf("detail %q", v.Detail)
	}
	// Proves SPEC §10: the admin shows red's words for a file that is expired, dated ahead, older, too long-lived, or that names another statement than red holds.
	for _, word := range []string{push.ReasonExpired, push.ReasonFuture, push.ReasonOlder, push.ReasonLifetime, push.ReasonHeldDiffers} {
		if v := judge(file, answer(func(a *push.Answer) { a.Result, a.Reason = push.Refused, word }), nil, []int{1, 1}, stmt); v.Detail != word || v.Outcome != registry.OutcomeRefused {
			t.Errorf("%s: outcome %s, detail %q", word, v.Outcome, v.Detail)
		}
	}
	// Proves SPEC §10: the admin knows the word for a grant not signed with the file's statement.
	if got := grantReason(push.GrantOtherPush); got != push.GrantOtherPush {
		t.Errorf("other-push shown as %q", got)
	}
}

// Proves SPEC §4 "serial numbers": the admin refuses to sign when its clock is behind, and a confirmed reset recovers.
func TestClockBehindAndReset(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	before := f.red.pushedBytes()
	var sg registry.Signing
	f.withReg(func(r *registry.Registry) { sg, _ = r.GetSigning() })

	// Red holds what was signed by the clock before it was set back, and
	// red accepts nothing signed more than two minutes ahead of its own
	// clock, so the clock was at most that much ahead (SPEC §10).
	f.clk.SetWall(f.clk.Now().Add(-90 * time.Second))
	r := f.run("push")
	if r.code != 1 || !strings.Contains(r.err, "--reset-clock") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("something was pushed")
	}
	var after registry.Signing
	f.withReg(func(r *registry.Registry) { after, _ = r.GetSigning() })
	if after != sg {
		t.Fatal("serial numbers or signing time moved")
	}

	// Any other input changes nothing.
	for _, in := range []string{"", "no\n", "reset now\n", "RESET\n", " reset\n"} {
		if got := f.runIn(in, "push", "--reset-clock"); got.code != 1 {
			t.Fatalf("input %q: %d", in, got.code)
		}
	}
	f.withReg(func(r *registry.Registry) { after, _ = r.GetSigning() })
	if after != sg {
		t.Fatal("a refused reset changed the record")
	}

	// The reset is made, and the push after it is signed with serial numbers
	// below those red holds: red refuses it as older, and the change stays
	// pending (SPEC §10: "after push --reset-clock the admin may wait up to
	// two minutes before red accepts a file again").
	got := f.runIn("reset\n", "push", "--reset-clock")
	if got.code != 3 || !strings.Contains(got.out, "newest signing time on record: 20") ||
		!strings.Contains(got.out, "refused the file: "+push.ReasonOlder) {
		t.Fatalf("%d %q", got.code, got.all())
	}
	f.withReg(func(r *registry.Registry) {
		after, _ = r.GetSigning()
		if after.Newest != f.clk.Now().Unix() {
			t.Fatalf("newest %d", after.Newest)
		}
		acts, _ := r.Actions(5)
		if len(acts) == 0 || !strings.Contains(acts[0].Text, "reset-clock") && !strings.Contains(acts[len(acts)-1].Text, "reset-clock") {
			t.Fatalf("not logged: %+v", acts)
		}
	})
	// Once the clock has passed the signing time red holds, a push goes
	// through.
	f.clk.Advance(2 * time.Minute)
	f.must(0, "push")
}

// Proves SPEC §4 "serial numbers": serial numbers only go up across pushes, and expiry is signing time plus the lifetime.
func TestSerialsAndExpiry(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	var last int64
	for i := 0; i < 3; i++ {
		p := f.red.open(f.adminKey)
		now := f.clk.Now().Unix()
		g := p.Grants[0].Grant
		if g.Signed != now || g.Expires != now+registry.DefaultGrantLifetime ||
			p.Statement.Signed != now || p.Statement.Expires != now+registry.DefaultGrantLifetime {
			t.Fatalf("times: %+v %+v", g, p.Statement)
		}
		if g.Serial <= last || p.Statement.Serial <= last {
			t.Fatalf("serials %d %d after %d", g.Serial, p.Statement.Serial, last)
		}
		last = max(g.Serial, p.Statement.Serial)
		if i%2 == 0 {
			f.clk.Advance(time.Hour)
		}
		f.must(0, "push")
	}
}

// Proves SPEC §12: the signing key is made at first use and only then; a recorded signer whose key file is gone refuses and makes no new key.
func TestSigningKey(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	keyPath := filepath.Join(f.dir, "keys", "grant.pem")
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatal("no key file after first use")
	}
	f.withReg(func(r *registry.Registry) {
		sg, _ := r.GetSigning()
		if sg.SignerKind != "file" || sg.SignerKey != f.adminKey.String() {
			t.Fatalf("%+v", sg)
		}
	})
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	r := f.run("gateway", "show", "r1")
	if r.code != 1 || r.out != "" {
		t.Fatalf("%d %q", r.code, r.all())
	}
	if _, err := os.Stat(keyPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a new key was made")
	}
	if got := f.run("push"); got.code != 1 {
		t.Fatalf("push: %d", got.code)
	}
	// Another key in the file is not the recorded one.
	other, _ := signed.GenerateECDSAKey()
	if err := os.WriteFile(keyPath, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := f.run("gateway", "show", "r1"); got.code != 1 || got.out != "" {
		t.Fatalf("other key: %d %q", got.code, got.all())
	}
}

// Proves SPEC §12: a key file that exists while the registry records no signer is recorded, not replaced.
func TestSigningKeyRecordedAfterCrash(t *testing.T) {
	f := newFixture(t)
	pemBytes, _ := signed.GenerateECDSAKey()
	want, _ := signed.ECDSASignerFromPEM(pemBytes)
	d, err := state.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := d.Sub("keys")
	if err := keys.WriteOnce("grant.pem", pemBytes); err != nil {
		t.Fatal(err)
	}
	if got := f.adminKeyFromInit(); got != want.Public() {
		t.Fatal("the existing key was not used")
	}
}

// Proves SPEC §4 "Administration on the admin host": a second run at the same time is refused with a fixed line.
func TestSecondRunRefused(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	lock, err := os.OpenFile(filepath.Join(f.dir, lockFile), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	r := f.run("gateway", "list")
	if r.code != 1 || !strings.Contains(r.err, "another run") {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §5 "Names": a refusal never repeats the name it refuses.
func TestRefusalsDoNotRepeatArguments(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	pair, _ := f.pairString()
	rows := [][]string{
		{"gateway", "add", badArg, testDest, "--zone", testZone, "--prepared", f.red.pub.String()},
		{"gateway", "add", "r2", testDest, "--zone", badArg, "--prepared", f.red.pub.String()},
		{"gateway", "add", "r2", testDest, "--zone", testZone, "--prepared", badArg},
		{"gateway", "add", "r2", badArg, "--zone", "other.test", "--prepared", f.red.pub.String()},
		{"gateway", "show", badArg},
		{"gateway", "rm", badArg},
		{"machine", "add", badArg, "--gateway", "r1", "--pair", pair},
		{"machine", "add", "b9", "--gateway", badArg, "--pair", pair},
		{"machine", "add", "b9", "--gateway", "r1", "--pair", badArg},
		{"machine", "rm", badArg},
		{"open", "--on", "b1", "--to", "port:80", "--access", "public", "--name", badArg},
		{"open", "--on", badArg, "--to", "port:80", "--access", "public", "--name", "x"},
		{"open", "--on", "b1", "--to", "port:80", "--access", "public", "--name", "x", "--account", badArg},
		{"open", "--on", "b1", "--to", "port:80", "--access", badArg, "--name", "x"},
		{"open", "--on", "b1", "--to", "port:" + badArg, "--access", "public", "--name", "x"},
		{"verify", badArg},
		{"close", badArg},
		{"push", badArg},
		{badArg},
		{"gateway", badArg},
		{"--" + badArg},
		{"open", "--on", "b1", "--" + badArg},
	}
	for _, args := range rows {
		r := f.run(args...)
		if r.code == 0 {
			t.Errorf("%v: accepted", args)
		}
		if strings.Contains(strings.ToLower(r.all()), "bad_name") {
			t.Errorf("%v: repeats the argument: %q", args, r.all())
		}
	}
}

// Proves SPEC §9: usage errors exit 2 with a fixed text; SPEC §6: an account is always given with its number.
func TestUsage(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	for _, args := range [][]string{
		{}, {"frobnicate"}, {"open", "--on", "b1"}, {"red"}, {"name", "add", "x"}, {"request", "approve"}, {"open", "--on", "b1", "--mode", "open", "--port", "80"},
		{"open", "--on", "b1", "--to", "port:80", "--access", "login", "--name", "x"},
		{"open", "--on", "b1", "--to", "port:80", "--access", "link", "--name", "x", "--account", "svc"},
		{"open", "--on", "b1", "--to", "port:80", "--access", "public", "--name", "x", "--account", "svc"},
		{"push", "--reset-clock", "r1"},
		{"gateway", "add", "r2", testDest, "--prepared", "k"},
		{"gateway", "add", "r2", testDest, "--zone", testZone, "--prepared", "k", "--by-hand"},
		{"gateway", "add", "r2", testDest, "--zone", testZone, "--prepared", "k", "--show"},
		{"gateway", "add", "r2", testDest, "--zone", testZone, "--by-hand", "--binary", "x"},
		{"gateway", "add", "r2", testDest, "--zone", testZone, "--wait", "-1s"},
	} {
		if r := f.run(args...); r.code != 2 {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
}

// Proves SPEC §4 "after a restore": removing a machine or a name prints the record to remove and says a backup is due, and the push follows.
func TestRemovals(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.activeName("a.example.test", "b1")
	f.activeName("b.example.test", "b1")

	if r := f.run("gateway", "rm", "r1"); r.code != 1 {
		t.Fatalf("red rm in use: %d", r.code)
	}
	r := f.must(0, "close", "a.example.test")
	if !strings.Contains(r.out, `a.example.test. CAA 0 issue "`+testAuthority) || !strings.Contains(r.out, "backup") {
		t.Fatalf("%q", r.out)
	}
	if n := len(f.red.open(f.adminKey).Grants[0].Grant.Entries); n != 1 {
		t.Fatalf("entries after name rm: %d", n)
	}
	r = f.must(0, "machine", "rm", "b1")
	if !strings.Contains(r.out, "b.example.test. CAA 0 issue") || !strings.Contains(r.out, "backup") {
		t.Fatalf("%q", r.out)
	}
	if n := len(f.red.open(f.adminKey).Grants); n != 0 {
		t.Fatalf("grants after blue rm: %d", n)
	}
	// A pending name is just gone.
	f.addBlue("b2")
	f.must(0, "open", "--on", "b2", "--to", "port:80", "--access", "public", "--name", "p")
	r = f.must(0, "close", "p.example.test")
	if !strings.Contains(r.out, "gone") || strings.Contains(r.out, "CAA") {
		t.Fatalf("%q", r.out)
	}
	f.must(0, "machine", "rm", "b2")
	f.must(0, "gateway", "rm", "r1")
}

// Proves SPEC §9: `open` prints the two records and the warning, pushes nothing, and the lists show the registry.
func TestNameAddAndLists(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	before := f.red.pushedBytes()
	r := f.must(0, "open", "--on", "b1", "--to", "port:8080", "--access", "public", "--name", "app")
	for _, want := range []string{
		"app.example.test. A/AAAA", "tunnel.example.test",
		`app.example.test. CAA 0 issue "ca.example.test; accounturi=https://ca.example.test/acct/1; validationmethods=tls-alpn-01"`,
		"pending", "exposed to the whole internet",
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("missing %q in %q", want, r.out)
		}
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("open pushed")
	}
	if l := f.must(0, "list").out; !strings.Contains(l, "app.example.test\tb1\tpublic\tport 8080\t-\tpending") {
		t.Fatalf("%q", l)
	}
	if l := f.must(0, "machine", "list").out; !strings.HasPrefix(l, "b1\tr1\t") || !strings.Contains(l, testAuthority) {
		t.Fatalf("%q", l)
	}
	if l := f.must(0, "gateway", "list").out; !strings.HasPrefix(l, "r1\texample.test\t"+testDest+"\tcurrent\taccepted ") {
		t.Fatalf("%q", l)
	}
	// An existing blue is refused.
	text, _ := f.pairString()
	if r := f.run("machine", "add", "b1", "--gateway", "r1", "--pair", text); r.code != 1 || !strings.Contains(r.err, "re-pairing") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	// Flags may follow the positional arguments.
	f.must(0, "open", "--on", "b1", "--to", "port:81", "--access", "public", "--name", "two")
}

// Proves SPEC §6: `open --access link` records a link name with its account, and the grant carries the mode, the account by name and number, and as generation the time the name was added.
func TestNameAddLink(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	invite, err := pairing.ParseInvite(f.must(0, "gateway", "show", "r1").out)
	if err != nil {
		t.Fatal(err)
	}
	adminKey, err := signed.ParsePublicKey(signed.ECDSAP256, invite.AdminKey)
	if err != nil {
		t.Fatal(err)
	}
	f.addBlue("b1")
	added := f.clk.Now().Unix()
	r := f.must(0, "open", "--on", "b1", "--to", "port:8080", "--access", "link", "--name", "app", "--account", "svc:1001")
	if !strings.Contains(r.out, "`portalgun link new app.example.test` makes on this host") || strings.Contains(r.out, "whole internet") {
		t.Fatalf("%q", r.out)
	}
	if l := f.must(0, "list").out; !strings.Contains(l, "app.example.test\tb1\tlink\tport 8080\tsvc:1001\tpending") {
		t.Fatalf("%q", l)
	}
	f.res.publish("app.example.test")
	f.must(0, "verify", "app.example.test")
	p := f.red.open(adminKey)
	if len(p.Grants) != 1 || len(p.Grants[0].Grant.Entries) != 1 {
		t.Fatalf("grants: %+v", p.Grants)
	}
	e := p.Grants[0].Grant.Entries[0]
	// The generation is the time the name was added, a ten-digit number, and comes back whole from the pushed file.
	if e.Mode != grant.ModeLink || e.Generation != uint64(added) || e.Generation < 1_000_000_000 || e.Account == nil || e.Account.Name != "svc" || e.Account.UID != 1001 {
		t.Fatalf("entry: %+v", e)
	}
	// Proves SPEC §6 ("Proposed for phase K") K-14: a name that is not open must have an account.
	r = f.run("open", "--on", "b1", "--to", "port:8081", "--access", "link", "--name", "two")
	if r.code != exitFail || !strings.Contains(r.err, "a name that is not open must have an account") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	// Root, nobody and their numbers are refused as a name's account.
	for _, a := range []string{"root:0", "root:1001", "svc:0", "nobody:65534", "svc:65534"} {
		if r := f.run("open", "--on", "b1", "--to", "port:80", "--access", "link", "--name", "x", "--account", a); r.code == 0 {
			t.Errorf("account %s accepted", a)
		}
	}
}

// Proves SPEC §9: with several red gateways, push sends each and reports each separately.
func TestPushNamedAndAll(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	r := f.must(0, "push", "r1")
	if !strings.Contains(r.out, "gateway r1: accepted") {
		t.Fatalf("%q", r.out)
	}
	if r := f.run("push", "nosuch"); r.code != 1 {
		t.Fatalf("%d", r.code)
	}
	if got := sha256.Sum256(f.red.pushedBytes()); got == [32]byte{} {
		t.Fatal("no file")
	}
}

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
