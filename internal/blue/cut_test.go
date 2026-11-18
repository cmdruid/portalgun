package blue

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// The state a phase-M blue leaves (SPEC §6, "Proposed for phase N", N-29),
// written by hand in the shapes the programs at that version wrote: a
// grant of format 2 (an oldest_format, an unlisted portal on a socket's
// name with its key generation, the wildcard's issuer), a statement of
// format 1, a memory whose grant holds an oldest_format, links of version
// 1, and the files this version no longer keeps.

// phaseMGrant is the payload of a format-2 grant as phase M wrote it, for
// the machine key portal on testTunnel, serial serial, signed at signedAt,
// with the wildcard hive under issuer (phase M wrote a socket by its name,
// and an unlisted portal with its owner).
func phaseMGrant(portal signed.PublicKey, serial, signedAt int64, issuer string) []byte {
	return fmt.Appendf(nil, `{"format":2,"oldest_format":1,"portal":"blue1","portal_key":%q,"tunnel":%q,`+
		`"serial":%d,"signed":%d,"expires":%d,"wildcard":"hive","wildcard_issuer":%q,"entries":[`+
		`{"kind":"fixed","name":%q,"mode":"key","account":{"name":"svc","uid":1001},"socket":"svc","key_generation":1,`+
		`"route":{"path":"/","methods":["POST"],"max_body":0},"door":true}]}`,
		portal.String(), testTunnel, serial, signedAt, signedAt+lifetime, issuer, doorFixed)
}

// phaseMStatement is the payload of a format-1 statement for red's key.
func phaseMStatement(red signed.PublicKey, serial, signedAt int64) []byte {
	return fmt.Appendf(nil, `{"format":1,"tunnel":%q,"tunnel_key":%q,"serial":%d,"signed":%d,"expires":%d}`,
		testTunnel, red.String(), serial, signedAt, signedAt+lifetime)
}

// writePhaseM writes into dir the state phase M leaves after accepting the
// grant g and the statement st at serial, signed by admin, signedAt.
func writePhaseM(t *testing.T, dir *state.Dir, admin signed.Signer, g, st []byte, serial, signedAt int64) {
	t.Helper()
	ge, err := signed.Seal(signed.Grant, g, admin)
	if err != nil {
		t.Fatal(err)
	}
	se, err := signed.Seal(signed.Statement, st, admin)
	if err != nil {
		t.Fatal(err)
	}
	mem := fmt.Appendf(nil, `{"grant":{"serial":%d,"hash":%q,"oldest_format":1},"statement":{"serial":%d,"hash":%q},`+
		`"floor":%d,"refused":0,"state_created":%d,"grant_signed":%d}`,
		serial, grant.Hash(g), serial, grant.Hash(st), signedAt, signedAt-86400, signedAt)
	for name, b := range map[string][]byte{
		grantFile:      ge,
		statementFile:  se,
		memoryFile:     mem,
		linksFile:      []byte(`{"version":1,"links":[],"sessions":[]}`),
		accessKeysFile: []byte(`{"version":1,"keys":[]}`),
		mappingsFile:   []byte(`{"format":1,"mappings":[]}`),
		requestsFile:   []byte(`{"format":1,"requests":[]}`),
	} {
		if err := dir.Write(name, b); err != nil {
			t.Fatal(err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N", N-29, N-30): blue started on a
// phase-M state directory ignores the stored grant and statement of the old
// formats with one line each, removes the old links and the files it no
// longer keeps, raises no alarm and counts no refusal, keeps the memory's
// serial numbers (its oldest_format read and dropped), refuses links listed
// before the next grant (links_from), and serves nothing until a grant of
// format 4 arrives. A replayed grant of format 2 with a higher serial is
// refused for its form and changes nothing; a grant of format 4 is taken and
// raises the serial floor, below which a later grant is refused.
func TestStartAfterTheCut(t *testing.T) {
	s := newSameRed(t)
	now := time.Now().Unix()
	const was = 100
	writePhaseM(t, s.dir, s.admin, phaseMGrant(s.keys.Portal, was, now-60, secondAddr),
		phaseMStatement(s.red.Public(), was, now-60), was, now-60)
	s.stmt = statementWith(t, s.admin, testTunnel, s.red.Public(), func(st *grant.Statement) { st.Serial = was + 1 })

	f := s.start(testutil.NewClock(time.Now()), nil)
	for _, line := range []string{"stored grant ignored", "stored statement ignored", "links of an older version removed"} {
		if f.log.count(line) != 1 {
			t.Fatalf("%q logged %d times: %q", line, f.log.count(line), f.log.all())
		}
	}
	if f.log.count("a file of an older version removed") != 3 || logged(f.log, "alarm raised") {
		t.Fatalf("%q", f.log.all())
	}
	st := f.blue.Status()
	if st.Grant.Serial != was || st.Refused != 0 || st.Alarms != 0 {
		t.Fatalf("status after the cut %+v", st)
	}
	if o := f.blue.Overview(); o.Grant != nil {
		t.Fatalf("a grant is in force after the cut: %+v", o.Grant)
	}
	m, err := readMemory(s.dir)
	if err != nil || m.Grant.Serial != was || m.LinksFrom != was+1 {
		t.Fatalf("memory %+v %v", m, err)
	}
	if b, err := s.dir.Read(memoryFile, maxMemory); err != nil || strings.Contains(string(b), "oldest_format") {
		t.Fatalf("the memory written again holds oldest_format (%v): %s", err, b)
	}
	// The statement of format 4 that red holds is taken.
	testutil.Eventually(t, within, "the new statement", func() bool { return f.blue.Status().Statement.Serial == was+1 })

	// A grant of format 2 replayed with a higher serial is refused.
	env, err := signed.Seal(signed.Grant, phaseMGrant(s.keys.Portal, was+5, time.Now().Unix(), secondAddr), s.admin)
	if err != nil {
		t.Fatal(err)
	}
	f.sendEnvelope(env)
	testutil.Eventually(t, within, "the old grant refused", func() bool { return f.blue.Status().Refused == 1 })
	if st := f.blue.Status(); st.Grant.Serial != was || st.LastRefusal == nil || st.LastRefusal.Reason != "does not parse" {
		t.Fatalf("status after the replay %+v", st)
	}
	if o := f.blue.Overview(); o.Grant != nil {
		t.Fatal("the replayed grant is in force")
	}

	// A grant of format 4 is taken and raises the floor.
	f.sendEnvelope(s.grantAt(was+2, time.Now()))
	f.waitServing("app.example.test")
	if st := f.blue.Status(); st.Grant.Serial != was+2 {
		t.Fatalf("status %+v", st)
	}
	if m, err := readMemory(s.dir); err != nil || m.Grant.Serial != was+2 {
		t.Fatalf("memory %+v %v", m, err)
	}
	f.sendEnvelope(s.grantAt(was+1, time.Now()))
	testutil.Eventually(t, within, "the lower grant refused", func() bool { return f.blue.Status().Refused == 2 })
	if st := f.blue.Status(); st.Grant.Serial != was+2 || st.LastRefusal.Reason != grant.ErrSerialLower.Error() {
		t.Fatalf("status after a lower serial %+v", st)
	}
	f.stop()

	// At the next start nothing of the cut is logged again, and the grant
	// of format 4 is taken up from the state.
	g := s.start(testutil.NewClock(time.Now()), nil)
	g.waitServing("app.example.test")
	for _, line := range []string{"stored grant ignored", "stored statement ignored", "links of an older version removed", "a file of an older version removed"} {
		if g.log.count(line) != 0 {
			t.Fatalf("%q logged again: %q", line, g.log.all())
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N", N-29, V-10): a blue holding the
// wildcard's certificate obtained under a format-2 grant that named the
// second account keeps it across the cut: started again with that grant
// stored, it ignores the grant, and when a format-4 grant with the same
// wildcard and issuer arrives it serves the certificate it holds and
// places no order with either authority.
func TestWildcardKeptAcrossTheCut(t *testing.T) {
	r := newIssuerRig(t, true)
	wild := wildSub(t, hiveBase)
	certB, err := r.ca.issueFor(hiveWild, r.p.keys.cert, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Obtained under phase M: in the library's storage under the second
	// account's authority.
	storeCert(t, r.m.wildCfg, hiveWild, certB)

	now := time.Now().Unix()
	const was = 40
	dir := r.p.cfg.State
	writePhaseM(t, dir, r.admin, phaseMGrant(r.p.pub.Portal, was, now-60, secondAddr),
		phaseMStatement(newRedID(t).Public(), was, now-60), was, now-60)

	// The new version starts on that state.
	cfg := r.p.cfg
	log := &recorder{}
	cfg.Log = slog.New(log)
	bl, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := bl.impl
	if log.count("stored grant ignored") != 1 || p.inForce() != nil {
		t.Fatalf("the phase-M grant was taken up: %q", log.all())
	}
	src, err := newMagic(p)
	if err != nil {
		t.Fatal(err)
	}
	m := src.(*magic)
	w := &fakeWork{ctxs: map[string][]context.Context{}, open: map[context.Context]bool{}}
	m.jobs.work = w.work
	t.Cleanup(m.stop)
	p.mu.Lock()
	p.certs = m
	p.mu.Unlock()

	aReq, _ := r.a.counts()
	bReq, _ := r.b.counts()
	door := fixedEntry(doorFixed, 3000)
	door.Unlisted, door.Access = true, grant.AccessRestricted
	env := grantFor(t, r.admin, p.pub.Portal, was+1, []grant.Entry{door}, func(g *grant.Grant) { g.WildcardIssuer = secondAddr })
	if !p.applyGrant(env, m) {
		t.Fatal("the format-4 grant was refused")
	}
	if m.configFor(wild) != m.wildCfg {
		t.Fatal("the wildcard is not under the second account")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); m.manage(ctx, wild) }()
	testutil.Eventually(t, 10*time.Second, "the kept certificate served", func() bool {
		c, ok := m.served(wild)
		return ok && c.Leaf.SerialNumber.Cmp(certB.Leaf.SerialNumber) == 0
	})
	cancel()
	<-done
	if n, _ := r.a.counts(); n != aReq {
		t.Fatal("a request reached the first authority")
	}
	if n, _ := r.b.counts(); n != bReq {
		t.Fatal("a request reached the second authority: a certificate was ordered again")
	}
	if logged(log, "certificate obtained") {
		t.Fatalf("a certificate was obtained: %q", log.all())
	}
}
