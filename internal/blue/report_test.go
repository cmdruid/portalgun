package blue

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// sendRefused sends a grant blue must refuse: it is for another machine key.
func (f *fixture) sendRefused() {
	f.t.Helper()
	f.sendEnvelope(grantFor(f.t, f.admin, f.redID.Public(), f.serial+100, []grant.Entry{static("app.example.test", grant.AccessOpen, 8080)}, nil))
}

// Proves SPEC §6 ("Proposed for phase O"): blue's first message in the tunnel is a hello, which carries nothing.
func TestHelloIsBluesFirstMessage(t *testing.T) {
	f := startFixture(t, fixtureOpts{noTunnel: true})
	var r *tunnel.Red
	select {
	case r = <-f.tunnels:
	case <-time.After(within):
		t.Fatal("red: no tunnel")
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	m, err := r.Receive(ctx)
	if err != nil || m.Type != tunnel.TypeHello {
		t.Fatalf("hello: %v", err)
	}
	if m.Envelope != nil || m.Value != "" {
		t.Fatalf("the hello carries %q %q", m.Envelope, m.Value)
	}
}

// Proves SPEC §4 ("blue signs its reports", with this version's SendTimeout): a report that red does not take in time ends the tunnel, with one fixed log line, and blue connects again by its ordinary rule.
func TestReportSendTimeout(t *testing.T) {
	f := startFixture(t, fixtureOpts{noTunnel: true, config: func(c *Config) {
		fastReports(time.Millisecond, time.Millisecond)(c)
		c.SendTimeout = 200 * time.Millisecond
	}})
	var r *tunnel.Red
	select {
	case r = <-f.tunnels:
	case <-time.After(within):
		t.Fatal("red: no tunnel")
	}
	// Red takes blue's hello and then reads nothing more, though it keeps
	// the tunnel alive.
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if m, err := r.Receive(ctx); err != nil || m.Type != tunnel.TypeHello {
		t.Fatalf("hello: %v", err)
	}
	testutil.Eventually(t, within, "the tunnel ended for a report not taken", func() bool {
		return f.log.count(msgReportNotTaken) == 1
	})
	select {
	case <-r.Done():
	case <-time.After(within):
		t.Fatal("the tunnel was not closed")
	}
	select {
	case <-f.tunnels:
	case <-time.After(within):
		t.Fatal("blue did not connect again")
	}
}

// fastReports sets the report timers in milliseconds.
func fastReports(soon, every time.Duration) func(*Config) {
	return func(c *Config) { c.ReportSoon, c.ReportEvery = soon, every }
}

func certFor(r *grant.Report, name string) (grant.Certificate, bool) {
	for _, c := range r.Certificates {
		if c.Name == name {
			return c, true
		}
	}
	return grant.Certificate{}, false
}

// Proves SPEC §4: a report arrives when the tunnel comes up; it opens under
// blue's machine key as a report, parses, names blue's key, carries blue's
// own time and when its state was created, and holds the statement blue
// accepted and nothing it has not.
func TestReportWhenTunnelUp(t *testing.T) {
	f := startFixture(t, fixtureOpts{})
	r := f.waitReport("the first report", func(*grant.Report) bool { return true })
	p := f.blue.impl
	s := f.blue.Status()
	if r.PortalKey != f.keys.Portal.String() {
		t.Fatal("the report names another key")
	}
	// Proves SPEC §6 ("Proposed for phase P"): blue's report is of format 5.
	if r.Format != grant.Format || grant.Format != 5 {
		t.Fatalf("format %d", r.Format)
	}
	if r.Time != p.blueNow() {
		t.Fatalf("report time %d; blue's time %d", r.Time, p.blueNow())
	}
	if r.StateCreated != s.StateCreated || r.StateCreated == 0 {
		t.Fatalf("state created %d; status %d", r.StateCreated, s.StateCreated)
	}
	if r.Grant != nil {
		t.Fatal("a grant is reported before any was accepted")
	}
	if r.Statement == nil || r.Statement.Serial != s.Statement.Serial || r.Statement.Hash != s.Statement.Hash {
		t.Fatalf("statement %+v; status %+v", r.Statement, s.Statement)
	}
	if r.Certificates == nil || len(r.Certificates) != 0 || r.Links == nil || len(r.Links) != 0 || r.Served == nil || len(r.Served) != 0 {
		t.Fatalf("lists %v %v %v; want empty, not nil", r.Certificates, r.Links, r.Served)
	}
	if r.Counts != (grant.Counts{}) || r.LastRefusal != nil {
		t.Fatalf("counts %+v refusal %+v", r.Counts, r.LastRefusal)
	}
}

// Proves SPEC §4: after a grant is accepted the next report holds its serial
// number and hash, and each served name's certificate with its expiry; after
// a refusal, the refusal and a higher count.
func TestReportFollowsChanges(t *testing.T) {
	f := startFixture(t, fixtureOpts{config: fastReports(20*time.Millisecond, time.Hour)})
	f.waitReport("the first report", func(*grant.Report) bool { return true })
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	f.waitServing("app.example.test")
	s := f.blue.Status()
	// A report made after the grant was accepted but before the name's
	// certificate was stored lists the name with no expiry yet; the one
	// awaited is the first made after the certificate.
	r := f.waitReport("a report with the grant and the certificate", func(r *grant.Report) bool {
		return r.Grant != nil && r.Grant.Serial == f.serial && len(r.Certificates) == 1 && r.Certificates[0].NotAfter != 0
	})
	if r.Grant.Hash != s.Grant.Hash {
		t.Fatal("the report's grant hash is not the one blue remembers")
	}
	c := r.Certificates[0]
	exp, _ := f.fake.expiry(nameSub(t, "app.example.test"))
	if c.Name != "app.example.test" || c.NotAfter != exp.Unix() || c.Failures != 0 || c.LastError != "" || c.LastAttempt != f.blue.impl.blueNow() {
		t.Fatalf("certificate %+v; want expiry %d", c, exp.Unix())
	}

	f.sendRefused()
	r = f.waitReport("a report with the refusal", func(r *grant.Report) bool { return r.Counts.GrantsRefused == 1 })
	if r.LastRefusal == nil || r.LastRefusal.What != "grant" || r.LastRefusal.Reason != "not for this portal" {
		t.Fatalf("refusal %+v", r.LastRefusal)
	}
	if r.Grant == nil || r.Grant.Serial != f.serial {
		t.Fatal("the grant in force is not reported after a refusal")
	}
}

// Proves SPEC §9 (proposed, "When blue reports"): several changes in quick
// succession make one report, and no two reports are closer together than
// ReportSoon.
func TestReportsCoalesce(t *testing.T) {
	const soon = 1500 * time.Millisecond
	f := startFixture(t, fixtureOpts{config: fastReports(soon, time.Hour)})
	f.waitReport("the first report", func(*grant.Report) bool { return true })

	// Three changes, all well within ReportSoon of the first report.
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080), static("b.example.test", grant.AccessOpen, 8081))
	f.sendRefused()
	testutil.Eventually(t, within, "three changes judged", func() bool {
		s := f.blue.Status()
		return s.Grant.Serial == 2 && s.Refused == 1
	})

	f.waitReport("a report with all three changes", func(r *grant.Report) bool {
		return r.Grant != nil && r.Grant.Serial == 2 && r.Counts.GrantsRefused == 1
	})
	if n := f.reportCount(); n != 2 {
		t.Fatalf("%d reports; want the first and one for all three changes", n)
	}

	// One more change: its report also keeps its distance.
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	f.waitReport("a report with the fourth change", func(r *grant.Report) bool { return r.Grant != nil && r.Grant.Serial == 3 })
	sent := f.log.when("report sent")
	if len(sent) != 3 {
		t.Fatalf("%d reports sent; want 3", len(sent))
	}
	for i := 1; i < len(sent); i++ {
		if gap := sent[i].Sub(sent[i-1]); gap < soon {
			t.Fatalf("reports %d and %d sent %v apart; want at least %v", i-1, i, gap, soon)
		}
	}
}

// Proves SPEC §9 (proposed, "When blue reports"): blue reports every
// ReportEvery with nothing changed.
func TestPeriodicReport(t *testing.T) {
	const every = 100 * time.Millisecond
	f := startFixture(t, fixtureOpts{config: fastReports(10*time.Millisecond, every)})
	testutil.Eventually(t, within, "three reports with nothing changed", func() bool { return f.reportCount() >= 3 })
	sent := f.log.when("report sent")
	for i := 1; i < len(sent); i++ {
		if gap := sent[i].Sub(sent[i-1]); gap < every {
			t.Fatalf("periodic reports %v apart; want at least %v", gap, every)
		}
	}
	rs := f.reports()
	if rs[0].Statement == nil || rs[len(rs)-1].Statement == nil || *rs[0].Statement != *rs[len(rs)-1].Statement {
		t.Fatal("the periodic reports do not hold the same state")
	}
}

// Proves SPEC §4: a report holds when the machine's state was created, which
// is set the first time and is the same after blue is stopped and started
// on the same state directory, by a later clock.
func TestStateCreatedKept(t *testing.T) {
	u := newUnit(t)
	created := u.p.status().StateCreated
	if created != u.clock.Now().Unix() {
		t.Fatalf("state created %d; want blue's time %d", created, u.clock.Now().Unix())
	}
	m, err := readMemory(u.dir)
	if err != nil || m.StateCreated != created {
		t.Fatalf("on disk %d (%v); want %d", m.StateCreated, err, created)
	}
	later := testutil.NewClock(u.clock.Now().Add(3 * day))
	p := u.open(later)
	if got := p.status().StateCreated; got != created {
		t.Fatalf("after a restart %d; want %d", got, created)
	}
	if got := p.currentReport().StateCreated; got != created {
		t.Fatalf("report after a restart %d; want %d", got, created)
	}
}

// Proves SPEC §4: a memory file written before blue kept its state's
// creation time is read strictly as before and gets the time at the next
// start, written to disk, with nothing else changed.
func TestStateCreatedUpgrade(t *testing.T) {
	u := newUnit(t)
	old := `{"grant":{"serial":7,"hash":"` + hash32() + `"},"statement":{"serial":0,"hash":""},"floor":5,"refused":2,"last_refusal":{"what":"grant","serial":3,"reason":"refused","time":4}}`
	if err := u.dir.Write(memoryFile, []byte(old)); err != nil {
		t.Fatal(err)
	}
	c := testutil.NewClock(u.clock.Now().Add(time.Hour))
	p := u.open(c)
	s := p.status()
	if s.StateCreated != c.Now().Unix() || s.Grant.Serial != 7 || s.Refused != 2 {
		t.Fatalf("status %+v", s)
	}
	m, err := readMemory(u.dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.StateCreated != s.StateCreated || m.Grant.Serial != 7 || m.Refused != 2 || m.LastRefusal == nil {
		t.Fatalf("on disk %+v", m)
	}
}

// hash32 is the text of a 32-byte hash.
func hash32() string { return signed.EncodeText(make([]byte, 32)) }

// Proves SPEC §4: a certificate that cannot be obtained is reported with its
// attempts failing in a row and one of blue's fixed error texts, and no
// expiry.
func TestReportFailingCertificate(t *testing.T) {
	f := startFixture(t, fixtureOpts{
		config: fastReports(20*time.Millisecond, time.Hour),
		fake:   func(fc *fakeCerts) { fc.failing = true },
	})
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	r := f.waitReport("one failure", func(r *grant.Report) bool {
		c, ok := certFor(r, "app.example.test")
		return ok && c.Failures == 1
	})
	c, _ := certFor(r, "app.example.test")
	if c.NotAfter != 0 || c.LastError != certErrUnreachable || c.LastAttempt != f.blue.impl.blueNow() {
		t.Fatalf("certificate %+v", c)
	}
	f.fake.failAgain()
	f.fake.failAgain()
	f.waitReport("three failures", func(r *grant.Report) bool {
		c, ok := certFor(r, "app.example.test")
		return ok && c.Failures == 3 && c.LastError == certErrUnreachable
	})
}

// Proves SPEC §4: the error text of a failed attempt is one of blue's own,
// chosen by its cause, and never the authority's or the library's words.
func TestCertErrorText(t *testing.T) {
	secret := "detail from the authority: secret.example.test"
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		// Proves SPEC §4: a challenge the authority could not validate.
		{"challenge", fmt.Errorf("authorization failed: %w", acme.Problem{Type: acme.ProblemTypeConnection, Detail: secret}), certErrChallenge},
		{"challenge tls", fmt.Errorf("x: %w", acme.Problem{Type: acme.ProblemTypeTLS, Detail: secret}), certErrChallenge},
		{"challenge unauthorized", fmt.Errorf("x: %w", acme.Problem{Type: acme.ProblemTypeUnauthorized, Detail: secret}), certErrChallenge},
		{"challenge caa", fmt.Errorf("x: %w", &acme.Problem{Type: acme.ProblemTypeCAA, Detail: secret}), certErrChallenge},
		// Proves SPEC §4: any other problem the authority reported.
		{"rate limited", fmt.Errorf("x: %w", acme.Problem{Type: acme.ProblemTypeRateLimited, Detail: secret}), certErrRefused},
		{"rejected", acme.Problem{Type: acme.ProblemTypeRejectedIdentifier, Detail: secret}, certErrRefused},
		// Proves SPEC §4: the authority could not be reached.
		{"network", fmt.Errorf("x: %w", &net.OpError{Op: "dial", Err: errors.New(secret)}), certErrUnreachable},
		{"url", &url.Error{Op: "Get", URL: "https://" + secret, Err: errors.New(secret)}, certErrUnreachable},
		// Proves SPEC §4 ("Proposed for phase P"): a request the gateway's relay refused, as the library flattens it to text, is the authority not reached (D-12).
		{"relay refused, flattened", errors.New(`getting ACME account: looking up account with server: provisioning client: performing request: Get "https://` + secret + `/dir": Forbidden`), certErrUnreachable},
		// Proves SPEC §4 ("Proposed for phase P"): a relay's 429, flattened, is the authority not reached, retried by the existing back-off (D-12).
		{"relay limit, flattened", errors.New(`attempt 3: https://` + secret + `/new-order: performing request: Post "https://` + secret + `/new-order": Too Many Requests`), certErrUnreachable},
		// Proves SPEC §4: anything else.
		{"other", errors.New(secret), certErrOther},
		{"nil", nil, certErrOther},
		{"canceled", fmt.Errorf("x: %w", context.Canceled), certErrOther},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := certErrorText(c.err)
			if got != c.want {
				t.Fatalf("%q; want %q", got, c.want)
			}
		})
	}
}

// Proves SPEC §4: makeReport never writes a report that breaks the
// report's rules from what blue holds: lists are never nil, certificates
// are in order and once each, and what blue holds none of is absent.
func TestMakeReport(t *testing.T) {
	key := newUnit(t).keys.Portal.String()
	r := makeReport(reportInput{
		portalKey: key, now: 100,
		mem: memory{StateCreated: 50, Refused: 3, Alarms: 2, LastRefusal: &grant.Refusal{What: "statement", Reason: "refused", Time: 90}},
		certs: []grant.Certificate{
			{Name: "b.example.test", NotAfter: 200},
			{Name: "a.example.test"},
			{Name: "b.example.test", NotAfter: 200},
		},
	})
	if _, err := r.Marshal(); err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if r.Grant != nil || r.Statement != nil {
		t.Fatal("held none, reported some")
	}
	if len(r.Certificates) != 2 || r.Certificates[0].Name != "a.example.test" {
		t.Fatalf("certificates %+v", r.Certificates)
	}
	if r.Counts != (grant.Counts{GrantsRefused: 3, Alarms: 2}) || r.Time != 100 || r.StateCreated != 50 {
		t.Fatalf("report %+v", r)
	}
}

// sendStatement sends a statement on the open tunnel, as red does when the
// admin has pushed a new one.
func (f *fixture) sendStatement(env []byte) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := f.red.Send(ctx, tunnel.Message{Type: tunnel.TypeStatement, Envelope: env}); err != nil {
		f.t.Fatalf("send statement: %v", err)
	}
}

// Proves SPEC §10 "Inside the tunnel": red sends the statement whenever it
// changes, and blue takes a newer one on the open tunnel under the checks of
// the handshake, so that what it reports holding is what the admin last
// signed.
func TestStatementOnOpenTunnel(t *testing.T) {
	f := startFixture(t, fixtureOpts{config: fastReports(20*time.Millisecond, time.Hour)})
	first := f.waitReport("the first report", func(r *grant.Report) bool { return r.Statement != nil })

	newer := statementWith(t, f.admin, testTunnel, f.redID.Public(), func(s *grant.Statement) { s.Serial = first.Statement.Serial + 5 })
	f.sendStatement(newer)
	r := f.waitReport("a report with the newer statement", func(r *grant.Report) bool {
		return r.Statement != nil && r.Statement.Serial == first.Statement.Serial+5
	})
	if r.Counts.GrantsRefused != 0 {
		t.Fatalf("a good statement was counted as refused: %+v", r.Counts)
	}

	// Proves SPEC §4: a statement that names another key than the one red
	// proved is refused; the tunnel and the statement held stay.
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := signed.Ed25519Signer(other)
	if err != nil {
		t.Fatal(err)
	}
	f.sendStatement(statementWith(t, f.admin, testTunnel, otherSigner.Public(), func(s *grant.Statement) { s.Serial = first.Statement.Serial + 9 }))
	r = f.waitReport("a report with the refusal", func(r *grant.Report) bool { return r.Counts.GrantsRefused == 1 })
	if r.LastRefusal == nil || r.LastRefusal.What != "statement" {
		t.Fatalf("refusal %+v", r.LastRefusal)
	}
	if r.Statement == nil || r.Statement.Serial != first.Statement.Serial+5 {
		t.Fatalf("the statement held changed after a refusal: %+v", r.Statement)
	}
	// The tunnel is still up: a grant sent now is taken.
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	f.waitServing("app.example.test")
}

// Proves SPEC §8: a report lists each name blue serves with where it leads,
// in order.
func TestMakeReportServed(t *testing.T) {
	key := newUnit(t).keys.Portal.String()
	g := &grant.Grant{
		Wildcard: "hive",
		Entries: []grant.Entry{
			{Kind: grant.KindStatic, Name: "web.example.test", Access: grant.AccessOpen, Port: 3001},
			{Kind: grant.KindStatic, Name: "app.example.test", Access: grant.AccessRestricted, Port: 3000},
			fixedEntry("grafana.hive.example.test", 3002),
			{Kind: grant.KindFixed, Name: "wiki.hive.example.test", Access: grant.AccessRestricted, Port: 3003},
			{Kind: grant.KindStatic, Name: "sock.example.test", Access: grant.AccessOpen, Socket: "/run/s/s.sock"},
		},
	}
	// Proves SPEC §6 ("Proposed for phase N"): a socket is listed by its path, with the words of its last walk and last connection.
	words := func(path string) socketWords {
		if path != "/run/s/s.sock" {
			t.Fatalf("words asked for another path")
		}
		return socketWords{path: grant.WordDirectoryWritable, connect: grant.WordDirectoryWritable}
	}
	// Proves SPEC §6 ("Proposed for phase N"): a port is listed with the word of its last connection, if there was one.
	ports := func(port int) string {
		if port == 3001 {
			return grant.WordNothingListening
		}
		return ""
	}
	r := makeReport(reportInput{portalKey: key, now: 100, mem: memory{StateCreated: 50}, served: servedList(grantView(g), words, ports)})
	if _, err := r.Marshal(); err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := []grant.Served{
		{Name: "app.example.test", Port: 3000},
		{Name: "grafana.hive.example.test", Port: 3002},
		{Name: "sock.example.test", Socket: "/run/s/s.sock", Path: grant.WordDirectoryWritable, Connect: grant.WordDirectoryWritable},
		{Name: "web.example.test", Port: 3001, Connect: grant.WordNothingListening},
		{Name: "wiki.hive.example.test", Port: 3003},
	}
	if len(r.Served) != len(want) {
		t.Fatalf("served %+v", r.Served)
	}
	for i := range want {
		got := r.Served[i]
		if got != want[i] {
			t.Fatalf("served[%d] = %+v; want %+v", i, got, want[i])
		}
	}
	// No grant in force: the list is present and empty.
	none := makeReport(reportInput{portalKey: key, now: 100, mem: memory{StateCreated: 50}, served: servedList(grantView(nil), nil, nil)})
	if _, err := none.Marshal(); err != nil || none.Served == nil || len(none.Served) != 0 {
		t.Fatalf("empty report: %v %+v", err, none.Served)
	}
}
