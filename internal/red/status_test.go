package red

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

const startTime = 1_700_000_000

// statusHost is a host whose service runs on a test clock.
func statusHost(t *testing.T) (*host, *testutil.Clock) {
	t.Helper()
	h := newHost(t)
	c := testutil.NewClock(time.Unix(startTime, 0))
	h.clock = c
	h.signedAt = startTime // files signed now by the service's clock
	h.statusEvery = time.Minute
	return h, c
}

// status asks the service for its status document through the locked
// account's code, and returns the document and its bytes.
func (h *host) status() (*push.Status, []byte) {
	h.t.Helper()
	var out bytes.Buffer
	if err := push.Receive(context.Background(), push.CommandStatus, strings.NewReader(""), &out, h.spool, fastPush); err != nil {
		h.t.Fatalf("status: %v", err)
	}
	st, err := push.ParseStatus(out.Bytes())
	if err != nil {
		h.t.Fatalf("ParseStatus: %v", err)
	}
	return st, out.Bytes()
}

// entry returns the status entry of p, which must be listed.
func (h *host) entry(p *testPortal) push.PortalStatus {
	h.t.Helper()
	st, _ := h.status()
	for _, e := range st.Portals {
		if e.PortalKey == p.pub.String() {
			return e
		}
	}
	h.t.Fatalf("machine %s is not in the status document", p.name)
	return push.PortalStatus{}
}

// waitEntry waits until cond holds for p's entry, and returns it.
func (h *host) waitEntry(p *testPortal, what string, cond func(e push.PortalStatus) bool) push.PortalStatus {
	h.t.Helper()
	var e push.PortalStatus
	testutil.Eventually(h.t, within, what, func() bool {
		st, _ := h.status()
		for _, x := range st.Portals {
			if x.PortalKey == p.pub.String() {
				e = x
				return cond(x)
			}
		}
		return false
	})
	return e
}

// settle gives the service's loop two full turns, so that what it was going
// to do with changes already made has been done.
func (h *host) settle() {
	h.t.Helper()
	h.status()
	h.status()
}

// reportEnv returns the envelope of a report that signer signs, about the
// machine key about.
func reportEnv(t testing.TB, signer *testPortal, about string, when int64) []byte {
	t.Helper()
	r := &grant.Report{
		Format: grant.Format, PortalKey: about, Time: when, StateCreated: 1,
		Certificates: []grant.Certificate{}, Links: []grant.LinkUse{}, Served: []grant.Served{},
	}
	payload, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.Ed25519Signer(signer.key)
	if err != nil {
		t.Fatal(err)
	}
	env, err := signed.Seal(signed.Report, payload, s)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func sendEnv(t testing.TB, b *blue, env []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := b.b.Send(ctx, tunnel.Message{Type: tunnel.TypeReport, Envelope: env}); err != nil {
		t.Fatalf("Send: %v", err)
	}
}

// record returns the record on disk of p, or nil if there is none.
func (h *host) record(p *testPortal) *record {
	h.t.Helper()
	b, err := os.ReadFile(filepath.Join(h.state.Path(), statusDirName, recordName(p.pub)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	r, err := parseRecord(b)
	if err != nil {
		h.t.Fatalf("the record on disk does not parse: %v", err)
	}
	return r
}

func (h *host) waitRecord(p *testPortal, what string, cond func(r *record) bool) *record {
	h.t.Helper()
	var r *record
	testutil.Eventually(h.t, within, what, func() bool {
		r = h.record(p)
		return r != nil && cond(r)
	})
	return r
}

// twoPortals pushes a file with two machines, a and b.
func (h *host) twoPortals() (a, b *testPortal) {
	h.t.Helper()
	a, b = newPortal(h.t, "alpha"), newPortal(h.t, "beta")
	file := h.file(h.goodStatement(1), h.grantFor(a, 1, "a.example.test"), h.grantFor(b, 1, "b.example.test"))
	if r := h.push(file); r.Result != push.Accepted || len(r.LeftOut) != 0 {
		h.t.Fatalf("answer %+v", r)
	}
	return a, b
}

// Proves SPEC §9: a status request is answered even before any file has been
// pushed, with an empty list and red's time.
func TestStatusBeforeAnyPush(t *testing.T) {
	h, _ := statusHost(t)
	h.run()
	st, raw := h.status()
	if len(st.Portals) != 0 || st.Time != startTime || st.Format != 1 {
		t.Fatalf("%+v", st)
	}
	if string(raw) != `{"format":1,"time":1700000000,"portals":[]}` {
		t.Fatalf("%s", raw)
	}
}

// Proves SPEC §4, §9: a report a machine sends up its tunnel comes back in the
// status document byte for byte, as the machine sent it; a machine red has
// never seen is listed with nothing.
func TestStatusReportComesBack(t *testing.T) {
	h, clk := statusHost(t)
	h.run()
	a, b := h.twoPortals()
	bl, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := reportEnv(t, a, a.pub.String(), 100)
	sendEnv(t, bl, env)
	e := h.waitEntry(a, "report", func(e push.PortalStatus) bool { return len(e.Report) > 0 })
	if !bytes.Equal(e.Report, env) || !e.Connected {
		t.Fatalf("%+v", e)
	}
	// A newer one replaces it: only the newest is kept.
	clk.Advance(time.Second)
	env2 := reportEnv(t, a, a.pub.String(), 200)
	sendEnv(t, bl, env2)
	h.waitEntry(a, "newer report", func(e push.PortalStatus) bool { return bytes.Equal(e.Report, env2) })

	other := h.entry(b)
	if other.Connected || other.LastConnected != 0 || other.Displaced != 0 || len(other.Report) != 0 {
		t.Fatalf("a machine red has not seen: %+v", other)
	}
	st, _ := h.status()
	if len(st.Portals) != 2 || st.Portals[0].PortalKey >= st.Portals[1].PortalKey {
		t.Fatalf("not in order: %+v", st.Portals)
	}
	// The admin opens the report with the machine's own key.
	if _, err := signed.Open(signed.Report, e.Report, a.pub, grant.MaxReport); err != nil {
		t.Errorf("the report does not open: %v", err)
	}
}

// Proves SPEC §11 ("Red's limits"): red handles at most one report a second from a machine's tunnel; those sooner are dropped unread, counted, and the count logged once when the tunnel ends, never a line for each.
func TestStatusReportRate(t *testing.T) {
	f := newWildcardFixture(t)
	a, b, bl := f.holder(t)
	s := f.r.impl
	kept := func() []byte {
		s.mu.Lock()
		defer s.mu.Unlock()
		if n := s.notes[a.pub]; n != nil {
			return n.report
		}
		return nil
	}
	dropped := func() uint64 {
		s.mu.Lock()
		pt := s.portals[a.pub]
		s.mu.Unlock()
		if pt == nil {
			return 0
		}
		return pt.reportsDropped.Load()
	}
	first := reportEnv(t, a, a.pub.String(), 100)
	sendEnv(t, bl, first)
	testutil.Eventually(t, within, "the first report kept", func() bool { return bytes.Equal(kept(), first) })
	// Within the second: dropped, even one that would not verify, which
	// would otherwise close the tunnel.
	f.clock.Advance(time.Second - time.Nanosecond)
	for i := range int64(5) {
		sendEnv(t, bl, reportEnv(t, a, a.pub.String(), 200+i))
	}
	sendEnv(t, bl, reportEnv(t, b, a.pub.String(), 250)) // signed by another key
	testutil.Eventually(t, within, "six reports dropped", func() bool { return dropped() == 6 })
	if !bytes.Equal(kept(), first) {
		t.Fatal("a report within the second was kept")
	}
	f.clock.Advance(time.Nanosecond)
	last := reportEnv(t, a, a.pub.String(), 300)
	sendEnv(t, bl, last)
	testutil.Eventually(t, within, "the report a second later kept", func() bool { return bytes.Equal(kept(), last) })
	if strings.Contains(f.log.String(), "report") {
		t.Fatalf("a dropped report was logged:\n%s", f.log.String())
	}
	bl.close()
	testutil.Eventually(t, within, "the count logged", func() bool {
		return strings.Contains(f.log.String(), "reports_dropped=6")
	})
}

// Proves SPEC §9: connected and last_connected follow the tunnel: while it is
// up the time is now; when it ends the time is when it ended.
func TestStatusConnectedFollowsTunnel(t *testing.T) {
	h, clk := statusHost(t)
	h.run()
	a, _ := h.twoPortals()
	bl, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := h.waitEntry(a, "connected", func(e push.PortalStatus) bool { return e.Connected })
	if e.LastConnected != startTime {
		t.Fatalf("last_connected %d", e.LastConnected)
	}
	clk.Advance(30 * time.Second)
	if e := h.entry(a); !e.Connected || e.LastConnected != startTime+30 {
		t.Fatalf("while up: %+v", e)
	}
	bl.close()
	e = h.waitEntry(a, "disconnected", func(e push.PortalStatus) bool { return !e.Connected })
	if e.LastConnected != startTime+30 {
		t.Fatalf("after the tunnel ended: %+v", e)
	}
	clk.Advance(10 * time.Minute)
	if e := h.entry(a); e.Connected || e.LastConnected != startTime+30 {
		t.Fatalf("later: %+v", e)
	}
}

// Proves SPEC §9: a second tunnel from the same key replaces the first and
// raises displaced by one; the machine stays connected when the first ends.
func TestStatusDisplaced(t *testing.T) {
	h, _ := statusHost(t)
	h.run()
	a, _ := h.twoPortals()
	first, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.waitEntry(a, "connected", func(e push.PortalStatus) bool { return e.Connected })
	if e := h.entry(a); e.Displaced != 0 {
		t.Fatalf("displaced %d", e.Displaced)
	}
	second, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.waitEntry(a, "displaced once", func(e push.PortalStatus) bool { return e.Displaced == 1 })
	select {
	case <-first.b.Done():
	case <-time.After(within):
		t.Fatal("the first tunnel was not closed")
	}
	h.settle()
	if e := h.entry(a); !e.Connected || e.Displaced != 1 {
		t.Fatalf("after the first ended: %+v", e)
	}
	third, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.waitEntry(a, "displaced twice", func(e push.PortalStatus) bool { return e.Displaced == 2 })
	_, _ = second, third
}

// Proves SPEC §4, §9: a report not signed by the machine's own key, one about
// another key, one too large and one that is not a report are not kept; the
// previous report stays.
// Proves SPEC §8 ("A compromised machine"): such a report closes the machine's tunnel, with one line logged, so that a machine cannot flood red's log with them.
func TestStatusRefusesReports(t *testing.T) {
	h, clk := statusHost(t)
	h.run()
	a, b := h.twoPortals()
	bl, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	good := reportEnv(t, a, a.pub.String(), 100)
	sendEnv(t, bl, good)
	h.waitEntry(a, "report", func(e push.PortalStatus) bool { return len(e.Report) > 0 })

	signer, err := signed.Ed25519Signer(a.key)
	if err != nil {
		t.Fatal(err)
	}
	huge, err := signed.Seal(signed.Report, bytes.Repeat([]byte{' '}, grant.MaxReport+1), signer)
	if err != nil {
		t.Fatal(err)
	}
	junk, err := signed.Seal(signed.Report, []byte(`{"not":"a report"}`), signer)
	if err != nil {
		t.Fatal(err)
	}
	bad := [][]byte{
		reportEnv(t, b, a.pub.String(), 300), // about a, signed by b
		reportEnv(t, a, b.pub.String(), 300), // signed by a, about b
		huge,
		junk,
	}
	clk.Advance(time.Second) // past the second after the good one
	for i, env := range bad {
		if i > 0 {
			if bl, err = h.dialBlue(a, nil); err != nil {
				t.Fatal(err)
			}
		}
		sendEnv(t, bl, env)
		// The tunnel is closed at the first such report: a second sent
		// after it never reaches red's log.
		_ = bl.b.Send(context.Background(), tunnel.Message{Type: tunnel.TypeReport, Envelope: env})
		testutil.Eventually(t, within, "the tunnel closed", func() bool {
			select {
			case <-bl.b.Done():
				return true
			default:
				return false
			}
		})
		want := i + 1
		testutil.Eventually(t, within, "refusal logged", func() bool {
			return strings.Count(h.log.String(), "a report that is not the machine's own") >= want
		})
	}
	h.settle()
	if n := strings.Count(h.log.String(), "a report that is not the machine's own"); n != len(bad) {
		t.Fatalf("%d refusals logged for %d tunnels", n, len(bad))
	}
	if e := h.entry(a); !bytes.Equal(e.Report, good) {
		t.Fatalf("the report kept is not the good one")
	}
	if e := h.entry(b); len(e.Report) != 0 {
		t.Fatalf("a report about b was kept for b")
	}
}

// Proves SPEC §7: after the service is stopped and started on the same state
// directory, each machine's last report and last-connected time are still
// returned; the displaced count starts again at 0 and nothing is connected.
func TestStatusSurvivesRestart(t *testing.T) {
	h, clk := statusHost(t)
	h.run()
	a, b := h.twoPortals()
	bl, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := reportEnv(t, a, a.pub.String(), 100)
	sendEnv(t, bl, env)
	h.waitEntry(a, "report", func(e push.PortalStatus) bool { return len(e.Report) > 0 })
	_, err = h.dialBlue(a, nil) // displaces the first
	if err != nil {
		t.Fatal(err)
	}
	h.waitEntry(a, "displaced", func(e push.PortalStatus) bool { return e.Displaced == 1 })
	clk.Advance(45 * time.Second)

	h.stopService() // the tunnel ends now, and the records are brought up to date
	clk.Advance(time.Hour)
	h.run()
	e := h.entry(a)
	if !bytes.Equal(e.Report, env) || e.LastConnected != startTime+45 || e.Connected || e.Displaced != 0 {
		t.Fatalf("after restart: %+v (want last_connected %d)", e, startTime+45)
	}
	if e := h.entry(b); e.LastConnected != 0 || len(e.Report) != 0 {
		t.Fatalf("the machine red never saw: %+v", e)
	}
}

// Proves SPEC §7: a machine removed by a new pushed file disappears from the
// document and its record is removed; put back, it starts with nothing.
func TestStatusPortalRemoved(t *testing.T) {
	h, _ := statusHost(t)
	h.run()
	a, b := h.twoPortals()
	bl, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	sendEnv(t, bl, reportEnv(t, a, a.pub.String(), 100))
	h.waitEntry(a, "report", func(e push.PortalStatus) bool { return len(e.Report) > 0 })
	h.waitRecord(a, "record of a", func(*record) bool { return true })

	only := h.file(h.goodStatement(2), h.grantFor(b, 2, "b.example.test"))
	if r := h.push(only); r.Result != push.Accepted {
		t.Fatalf("answer %+v", r)
	}
	st, _ := h.status()
	if len(st.Portals) != 1 || st.Portals[0].PortalKey != b.pub.String() {
		t.Fatalf("%+v", st.Portals)
	}
	if h.record(a) != nil {
		t.Fatal("the record of a machine no longer in the file is still there")
	}
	h.settle() // its tunnel ended, which must not bring the record back
	if h.record(a) != nil {
		t.Fatal("the end of the tunnel of a removed machine wrote its record")
	}

	again := h.file(h.goodStatement(3), h.grantFor(a, 3, "a.example.test"), h.grantFor(b, 3, "b.example.test"))
	if r := h.push(again); r.Result != push.Accepted {
		t.Fatalf("answer %+v", r)
	}
	if e := h.entry(a); len(e.Report) != 0 || e.LastConnected != 0 || e.Connected {
		t.Fatalf("a machine put back: %+v", e)
	}
}

// Proves SPEC §7, §8: a machine that reports, reconnects and displaces in a
// loop makes red write its record once at once and then at most once for each
// StatusEvery, always the newest; at shutdown what waits is written.
func TestStatusRecordWriteBudget(t *testing.T) {
	h, clk := statusHost(t)
	h.run()
	a, _ := h.twoPortals()

	bl, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The first write of a minute is at once: the tunnel coming up.
	r := h.waitRecord(a, "first record", func(*record) bool { return true })
	if r.LastConnected != startTime || len(r.Report) != 0 || r.Format != 1 {
		t.Fatalf("first record %+v", r)
	}

	// A stream of reports within the minute: none is written.
	var last []byte
	for i := int64(1); i <= 5; i++ {
		clk.Advance(time.Second)
		last = reportEnv(t, a, a.pub.String(), 100+i)
		sendEnv(t, bl, last)
		h.waitEntry(a, "report in memory", func(e push.PortalStatus) bool { return bytes.Equal(e.Report, last) })
	}
	h.settle()
	if r := h.record(a); len(r.Report) != 0 || r.LastConnected != startTime {
		t.Fatalf("a report was written within the minute: %+v", r)
	}
	clk.Advance(54 * time.Second) // 59 s since the write
	h.settle()
	if r := h.record(a); len(r.Report) != 0 {
		t.Fatalf("written before the minute was up")
	}
	clk.Advance(time.Second)
	r = h.waitRecord(a, "second record", func(r *record) bool { return len(r.Report) > 0 })
	if !bytes.Equal(r.Report, last) || r.LastConnected != startTime+60 {
		t.Fatalf("the record is not the newest: last %d", r.LastConnected)
	}

	// Reconnecting in a loop: the same budget covers it.
	bl.close()
	h.waitEntry(a, "disconnected", func(e push.PortalStatus) bool { return !e.Connected })
	for i := 0; i < 3; i++ {
		clk.Advance(time.Second)
		nb, err := h.dialBlue(a, nil)
		if err != nil {
			t.Fatal(err)
		}
		h.waitEntry(a, "connected", func(e push.PortalStatus) bool { return e.Connected })
		nb.close()
		h.waitEntry(a, "disconnected", func(e push.PortalStatus) bool { return !e.Connected })
	}
	h.settle()
	if r := h.record(a); r.LastConnected != startTime+60 {
		t.Fatalf("a reconnect was written within the minute: %d", r.LastConnected)
	}
	const endTime int64 = startTime + 63
	clk.Advance(time.Minute)
	h.waitRecord(a, "third record", func(r *record) bool { return r.LastConnected == endTime })

	// What waits at shutdown is written once.
	nb, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.waitEntry(a, "connected", func(e push.PortalStatus) bool { return e.Connected })
	_ = nb
	clk.Advance(time.Second)
	h.stopService()
	if r := h.record(a); r.LastConnected != endTime+60+1 {
		t.Fatalf("at shutdown: %d", r.LastConnected)
	}
}

// Proves SPEC §7: a record that does not parse strictly, one whose report is
// not the machine's own, and a stray file are ignored and removed when the
// service starts.
func TestStatusBadRecords(t *testing.T) {
	h, _ := statusHost(t)
	h.run()
	a, b := h.twoPortals()
	h.stopService()

	dir := filepath.Join(h.state.Path(), statusDirName)
	foreign := reportEnv(t, b, b.pub.String(), 5)
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// a's record holds b's report; b's is not in the one spelling.
	write(recordName(a.pub), `{"format":1,"last_connected":7,"report":`+string(foreign)+`}`)
	write(recordName(b.pub), `{"format":1, "last_connected":7}`)
	write("stray", "x")
	h.run()
	for _, p := range []*testPortal{a, b} {
		if e := h.entry(p); e.LastConnected != 0 || len(e.Report) != 0 {
			t.Errorf("%s: %+v", p.name, e)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("left in the status directory: %v %v", entries, err)
	}
}

// Proves SPEC §7: a record holds one report and a time in one spelling, and
// its name is the SHA-256 of the machine key's text.
func TestRecordSpelling(t *testing.T) {
	p := newPortal(t, "alpha")
	if got := recordName(p.pub); len(got) != 64 || strings.Trim(got, "0123456789abcdef") != "" {
		t.Errorf("name %q", got)
	}
	env := reportEnv(t, p, p.pub.String(), 9)
	good := &record{Format: 1, LastConnected: 12, Report: env}
	b, err := good.marshal()
	if err != nil || string(b) != `{"format":1,"last_connected":12,"report":`+string(env)+`}` {
		t.Fatalf("%s %v", b, err)
	}
	if r, err := parseRecord(b); err != nil || r.LastConnected != 12 || !bytes.Equal(r.Report, env) {
		t.Fatalf("%v", err)
	}
	for name, in := range map[string]string{
		"empty":         ``,
		"space":         `{"format":1, "last_connected":12}`,
		"trailing":      `{"format":1,"last_connected":12}` + "\n",
		"format":        `{"format":2,"last_connected":12}`,
		"negative":      `{"format":1,"last_connected":-1}`,
		"unknown":       `{"format":1,"last_connected":12,"x":1}`,
		"reordered":     `{"last_connected":12,"format":1}`,
		"report string": `{"format":1,"last_connected":12,"report":"x"}`,
		"report null":   `{"format":1,"last_connected":12,"report":null}`,
		"too large":     `{"format":1,"last_connected":12,"report":{"a":"` + strings.Repeat("b", maxRecord) + `"}}`,
	} {
		if _, err := parseRecord([]byte(in)); !errors.Is(err, errRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Proves SPEC §7: whatever the record parser accepts is what red would have
// written, and it never panics.
func FuzzParseRecord(f *testing.F) {
	p := newPortal(f, "alpha")
	env := reportEnv(f, p, p.pub.String(), 9)
	f.Add([]byte(`{"format":1,"last_connected":12,"report":` + string(env) + `}`))
	f.Add([]byte(`{"format":1,"last_connected":0}`))
	f.Add([]byte(``))
	f.Add([]byte(`{"format":1,"last_connected":1,"report":null}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		r, err := parseRecord(in)
		if err != nil {
			if r != nil || !errors.Is(err, errRecord) {
				t.Fatal("a refusal that returns a record or another error")
			}
			return
		}
		again, err := r.marshal()
		if err != nil || !bytes.Equal(again, in) {
			t.Fatal("an accepted record does not marshal to its own bytes")
		}
	})
}

// Proves SPEC §7: Restore seeds what red does not know, only for a machine in
// the file and only with a report that is the machine's own; Notes lists every
// machine in the file in order, connected or not.
func TestNotesRestore(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	a, b, stranger := newPortal(t, "alpha"), newPortal(t, "beta"), newPortal(t, "gamma")
	f.load(f.goodStatement(1), f.grantFor(a, 1, "a.example.test"), f.grantFor(b, 1, "b.example.test"))

	notes := f.r.Notes()
	if len(notes) != 2 || notes[0].Key.String() >= notes[1].Key.String() {
		t.Fatalf("%+v", notes)
	}
	for _, n := range notes {
		if n.Connected || !n.LastConnected.IsZero() || n.Displaced != 0 || n.Report != nil {
			t.Errorf("a machine never seen: %+v", n)
		}
	}
	when := time.Unix(startTime, 0)
	env := reportEnv(t, a, a.pub.String(), 1)
	if f.r.Restore(stranger.pub, when, nil) {
		t.Error("restored a machine that is not in the file")
	}
	if f.r.Restore(a.pub, when, reportEnv(t, b, a.pub.String(), 1)) {
		t.Error("restored another key's report")
	}
	if n, _ := f.r.Note(a.pub); !n.LastConnected.IsZero() || n.Report != nil {
		t.Errorf("a refused restore seeded something: %+v", n)
	}
	if !f.r.Restore(a.pub, when, env) {
		t.Fatal("a good restore was refused")
	}
	// It fills only what is unknown.
	if !f.r.Restore(a.pub, when.Add(time.Hour), reportEnv(t, a, a.pub.String(), 2)) {
		t.Fatal("second restore refused")
	}
	n, ok := f.r.Note(a.pub)
	if !ok || !n.LastConnected.Equal(when) || !bytes.Equal(n.Report, env) {
		t.Fatalf("%+v", n)
	}
	n.Report[0] = 'x' // a copy: red's note is unharmed
	if n2, _ := f.r.Note(a.pub); !bytes.Equal(n2.Report, env) {
		t.Error("a Note shares its report with red")
	}
	if _, ok := f.r.Note(stranger.pub); ok {
		t.Error("a note for a machine not in the file")
	}
}
