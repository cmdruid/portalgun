package admin

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
)

// adminSigner is the admin's signing key, as the admin directory holds it.
func (f *fixture) adminSigner() signed.Signer {
	f.t.Helper()
	d, err := state.Open(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	keys, err := d.Sub("keys")
	if err != nil {
		f.t.Fatal(err)
	}
	b, err := keys.Read(grantKeyFile, 64<<10)
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := signed.ECDSASignerFromPEM(b)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// Proves SPEC §6 ("Proposed for phase N", V-11): a gateway upgraded over
// the file a phase-M admin pushed (format 1, its statement of format 1)
// holds no statement, so the admin's next plain push is refused
// (held-differs, with the take-over named) and changes nothing; the
// confirmed `push --take-over` is accepted, and the pushes after it are
// plain again.
func TestFirstPushAfterGatewayUpgradeIsTakeOver(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.must(exitOK, "push")

	// The upgrade: the service stops, the program is replaced, and the
	// service starts on a state that holds what phase M pushed.
	f.red.stop()
	now := f.clk.Now().Unix()
	st := fmt.Appendf(nil, `{"format":1,"tunnel":%q,"tunnel_key":%q,"serial":%d,"signed":%d,"expires":%d}`,
		"tunnel."+testZone, f.red.pub.String(), now-60, now-60, now+86400)
	env, err := signed.Seal(signed.Statement, st, f.adminSigner())
	if err != nil {
		t.Fatal(err)
	}
	old := []byte(`{"format":1,"statement":` + string(env) + `,"grants":[]}`)
	for _, name := range []string{"pushed", "pushed.prev"} {
		if err := f.red.state.Write(name, old); err != nil {
			t.Fatal(err)
		}
	}
	f.red.start()

	f.clk.Advance(time.Minute)
	if r := f.run("push"); r.code != exitPending || !explained(r.out) {
		t.Fatalf("plain push after the upgrade: exit %d\n%s%s", r.code, r.out, r.err)
	}
	if b := f.red.pushedBytes(); string(b) != string(old) {
		t.Fatal("the refused push changed what the gateway holds")
	}
	if r := f.runIn("take over\n", "push", "--take-over", "r1"); r.code != exitOK || !strings.Contains(r.out, "gateway r1: accepted") {
		t.Fatalf("take over: exit %d\n%s%s", r.code, r.out, r.err)
	}
	if got := f.portalsInRed(); len(got) != 1 || got[0] != "b1" {
		t.Fatalf("red holds %v after the take-over", got)
	}
	f.clk.Advance(time.Minute)
	f.must(exitOK, "push")
}

// Proves SPEC §6 ("Proposed for phase N", V-17): `key generate` and `link
// generate` do not depend on any report: a machine of which the registry
// holds no report gets its key and its link at once.
func TestCredentialsNeedNoReport(t *testing.T) {
	w := newWorld(t)
	w.addBlueKey("b3")
	w.activeProtected("k.example.test", "b3", "--route", "GET:/", "8081")
	w.activeProtected("l.example.test", "b3", "8082")
	w.withReg(func(reg *registry.Registry) {
		if _, ok, err := reg.ReportAt("b3", w.nowUnix()); err != nil || ok {
			t.Fatalf("a report is stored (%v)", err)
		}
	})
	w.must(exitOK, "key", "generate", "k.example.test")
	w.must(exitOK, "link", "generate", "l.example.test")
	if cs := w.creds("b3"); len(cs) != 2 {
		t.Fatalf("credentials %+v", cs)
	}
}
