package blue

import (
	"bufio"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const day = 24 * time.Hour

// unit is a blue that is not running, judged through its methods,
// with a test clock and a state directory a second machine can be opened on.
type unit struct {
	t     *testing.T
	admin signed.Signer
	keys  Keys
	dir   *state.Dir
	clock *testutil.Clock
	log   *recorder
	p     *portal
}

func newUnit(t *testing.T) *unit {
	t.Helper()
	dir := newState(t)
	keys, err := initWithAccount(dir)
	if err == nil {
		// As setup leaves it: an empty links file.
		err = initLinks(dir)
	}
	if err != nil {
		t.Fatal(err)
	}
	u := &unit{t: t, admin: newAdmin(t), keys: keys, dir: dir, clock: testutil.NewClock(time.Now()), log: &recorder{}}
	u.p = u.open(u.clock)
	return u
}

// open starts a machine on u's state directory with clock c.
func (u *unit) open(c *testutil.Clock) *portal {
	u.t.Helper()
	p, err := newPortal(u.config(c))
	if err != nil {
		u.t.Fatal(err)
	}
	return p
}

func (u *unit) config(c *testutil.Clock) Config {
	return Config{
		State: u.dir, TunnelAddr: "x:443", TunnelName: mustName(u.t, testTunnel),
		AdminKey: u.admin.Public(), Authority: Authority{DirectoryURL: "https://127.0.0.1:1/dir"},
		Clock: c, Log: slog.New(u.log), AllowPorts: true,
	}
}

// grantEnv is a grant for u's machine signed at the unit clock's wall time,
// valid for 30 days, which edit may change.
func (u *unit) grantEnv(serial int64, edit func(*grant.Grant)) []byte {
	u.t.Helper()
	now := u.clock.Now().Unix()
	return grantFor(u.t, u.admin, u.keys.Portal, serial, []grant.Entry{static("app.example.test", grant.AccessOpen, 8080)}, func(g *grant.Grant) {
		g.Signed, g.Expires = now, now+lifetime
		if edit != nil {
			edit(g)
		}
	})
}

// stmtEnv is a statement for the key red proves, signed at c's wall time,
// valid for 30 days, which edit may change.
func stmtEnv(t testing.TB, admin signed.Signer, red signed.PublicKey, c *testutil.Clock, serial int64, edit func(*grant.Statement)) []byte {
	t.Helper()
	now := c.Now().Unix()
	return statementWith(t, admin, testTunnel, red, func(s *grant.Statement) {
		s.Serial, s.Signed, s.Expires = serial, now, now+lifetime
		if edit != nil {
			edit(s)
		}
	})
}

func payloadOf(t testing.TB, kind signed.Kind, env []byte, admin signed.Signer) []byte {
	t.Helper()
	max := grant.MaxGrant
	if kind == signed.Statement {
		max = grant.MaxStatement
	}
	payload, err := signed.Open(kind, env, admin.Public(), max)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// wantRefusal checks the last refusal and the count, and that the reason is
// a short fixed text.
func wantRefusal(t testing.TB, s Status, count uint64, what string, serial int64, reason string, at int64) {
	t.Helper()
	if s.Refused != count {
		t.Fatalf("refused count %d; want %d", s.Refused, count)
	}
	r := s.LastRefusal
	if r == nil {
		t.Fatal("no refusal recorded")
	}
	if r.What != what || r.Serial != serial || r.Reason != reason || r.Time != at {
		t.Fatalf("refusal %+v; want %s serial %d %q at %d", *r, what, serial, reason, at)
	}
	if !fixedText(r.Reason) {
		t.Fatalf("reason %q is not 1 to 100 printable ASCII bytes", r.Reason)
	}
}

func TestGrantRefusals(t *testing.T) {
	u := newUnit(t)
	held := u.grantEnv(100, nil)
	if !u.p.applyGrant(held, nil) {
		t.Fatal("first grant refused")
	}
	inForce := u.p.grant.Load()
	accepted := u.p.status().Grant
	now := u.clock.Now().Unix()
	cases := []struct {
		name   string
		env    []byte
		serial int64
		reason string
	}{
		// Proves SPEC §4: blue refuses a grant that has expired.
		{"expired", u.grantEnv(101, func(g *grant.Grant) { g.Signed, g.Expires = now-lifetime-3600, now-3600 }), 101, grant.ErrExpired.Error()},
		// Proves SPEC §4: blue refuses a grant signed more than two minutes in the future.
		{"future", u.grantEnv(101, func(g *grant.Grant) { g.Signed, g.Expires = now+121, now+121+lifetime }), 101, grant.ErrFuture.Error()},
		// Proves SPEC §4: blue refuses a grant valid for longer than 35 days.
		{"lifetime", u.grantEnv(101, func(g *grant.Grant) { g.Expires = g.Signed + grant.MaxLifetime + 1 }), 101, grant.ErrLifetime.Error()},
		// Proves SPEC §4: blue refuses a grant whose serial number is more than a day ahead of its clock.
		{"serial ahead", u.grantEnv(now+grant.SerialAhead+1, nil), now + grant.SerialAhead + 1, grant.ErrSerialAhead.Error()},
		// Proves SPEC §4: blue refuses a grant whose serial number is lower than the one it holds.
		{"serial lower", u.grantEnv(99, nil), 99, grant.ErrSerialLower.Error()},
		// Proves SPEC §4: a grant with the serial number held is refused unless it is the very same grant.
		{"serial reused", u.grantEnv(100, func(g *grant.Grant) { g.Entries[0].Port = 8081 }), 100, grant.ErrSerialReused.Error()},
		// Proves SPEC §4: blue refuses a grant that does not open under the admin key, and records no serial it could not read.
		{"wrong admin", grantFor(t, newAdmin(t), u.keys.Portal, 101, nil, nil), 0, "does not open under the admin key"},
		// Proves SPEC §4: blue refuses a grant that does not name its own key.
		{"other machine", grantFor(t, u.admin, newRedID(t).Public(), 101, nil, nil), 101, "not for this portal"},
		// Proves SPEC §4: blue refuses a grant that names another tunnel.
		{"other tunnel", u.grantEnv(101, func(g *grant.Grant) { g.Tunnel, g.Entries = "tunnel.other.test", []grant.Entry{} }), 101, "names another tunnel"},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if u.p.applyGrant(c.env, nil) {
				t.Fatal("accepted")
			}
			if u.p.grant.Load() != inForce {
				t.Fatal("a refused grant changed the grant in force")
			}
			s := u.p.status()
			if s.Grant != accepted {
				t.Fatalf("remembered grant changed to %+v", s.Grant)
			}
			wantRefusal(t, s, uint64(i+1), "grant", c.serial, c.reason, now)
			// The clock stands still: only the first refusal of the
			// interval is logged (TestRefusalFloodCostsLittle).
			if got := u.log.count("grant refused"); got != 1 {
				t.Fatalf("logged %d refusals; want 1", got)
			}
		})
	}
	// Proves SPEC §4: the refusals are kept on disk, in the same file, at the latest when blue stops.
	u.p.finalWrite()
	m, err := readMemory(u.dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.Refused != uint64(len(cases)) || m.LastRefusal == nil || m.LastRefusal.Reason != "names another tunnel" {
		t.Fatalf("memory on disk %+v", m)
	}
}

// Proves SPEC §10 "Tunnel handshake": a statement refused by an acceptance
// rule or a check ends the connection attempt, and the refusal is recorded
// with its serial number and a fixed reason.
func TestStatementRefusedThroughRun(t *testing.T) {
	cases := []struct {
		name   string
		stmt   func(f *fixture) []byte
		serial int64
		reason string
	}{
		// Proves SPEC §4: blue refuses a statement that has expired.
		{"expired", func(f *fixture) []byte {
			now := f.clock.Now().Unix()
			return stmtEnv(t, f.admin, f.redID.Public(), f.clock, 5, func(s *grant.Statement) { s.Signed, s.Expires = now-lifetime, now-1 })
		}, 5, grant.ErrExpired.Error()},
		// Proves SPEC §4: blue refuses a statement signed more than two minutes in the future.
		{"future", func(f *fixture) []byte {
			now := f.clock.Now().Unix()
			return stmtEnv(t, f.admin, f.redID.Public(), f.clock, 5, func(s *grant.Statement) { s.Signed, s.Expires = now+600, now+600+lifetime })
		}, 5, grant.ErrFuture.Error()},
		// Proves SPEC §4: blue refuses a statement valid for longer than 35 days.
		{"lifetime", func(f *fixture) []byte {
			return stmtEnv(t, f.admin, f.redID.Public(), f.clock, 5, func(s *grant.Statement) { s.Expires = s.Signed + grant.MaxLifetime + 1 })
		}, 5, grant.ErrLifetime.Error()},
		// Proves SPEC §4: blue refuses a statement whose serial number is more than a day ahead.
		{"serial ahead", func(f *fixture) []byte {
			return stmtEnv(t, f.admin, f.redID.Public(), f.clock, f.clock.Now().Unix()+2*grant.SerialAhead, nil)
		}, -1, grant.ErrSerialAhead.Error()},
		// Proves SPEC §10: a statement that does not open under the admin key is refused.
		{"wrong admin", func(f *fixture) []byte {
			return stmtEnv(t, newAdmin(t), f.redID.Public(), f.clock, 5, nil)
		}, 0, "does not open under the admin key"},
		// Proves SPEC §10: a statement for another tunnel is refused.
		{"other tunnel", func(f *fixture) []byte {
			return stmtEnv(t, f.admin, f.redID.Public(), f.clock, 5, func(s *grant.Statement) { s.Tunnel = "tunnel.other.test" })
		}, 5, "names another tunnel"},
		// Proves SPEC §10: a statement naming another key than the one red proved is refused.
		{"other key", func(f *fixture) []byte {
			return stmtEnv(t, f.admin, newRedID(t).Public(), f.clock, 5, nil)
		}, 5, "names another key than the one red proved"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// One attempt only: the next would come an hour later.
			f := startFixture(t, fixtureOpts{noTunnel: true, statement: c.stmt, config: func(c *Config) { c.ReconnectMin = time.Hour }})
			testutil.Eventually(t, within, "the statement refused", func() bool { return f.blue.Status().Refused >= 1 })
			f.nextWait()
			select {
			case err := <-f.done:
				t.Fatalf("Run returned %v after a refused statement", err)
			default:
			}
			serial := c.serial
			if serial < 0 {
				serial = f.clock.Now().Unix() + 2*grant.SerialAhead
			}
			s := f.blue.Status()
			wantRefusal(t, s, 1, "statement", serial, c.reason, f.clock.Now().Unix())
			if s.Statement != (grant.Accepted{}) {
				t.Fatalf("a refused statement was remembered: %+v", s.Statement)
			}
		})
	}
}

func TestStatementSerials(t *testing.T) {
	u := newUnit(t)
	red := newRedID(t).Public()
	first := stmtEnv(t, u.admin, red, u.clock, 5, nil)
	if err := u.p.verifyStatement(first, red); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §4: the very same statement again, as a reconnection delivers, is accepted and not counted as refused.
	if err := u.p.verifyStatement(first, red); err != nil {
		t.Fatal(err)
	}
	s := u.p.status()
	if s.Refused != 0 || s.Statement.Serial != 5 || s.Statement.Hash != grant.Hash(payloadOf(t, signed.Statement, first, u.admin)) {
		t.Fatalf("status %+v", s)
	}
	now := u.clock.Now().Unix()
	// Proves SPEC §4: a statement with a lower serial number than the one held is refused.
	err := u.p.verifyStatement(stmtEnv(t, u.admin, red, u.clock, 4, nil), red)
	if !errors.Is(err, grant.ErrSerialLower) {
		t.Fatalf("lower serial: %v", err)
	}
	wantRefusal(t, u.p.status(), 1, "statement", 4, grant.ErrSerialLower.Error(), now)
	// Proves SPEC §4: a statement with the serial number held but other content is refused.
	err = u.p.verifyStatement(stmtEnv(t, u.admin, red, u.clock, 5, func(s *grant.Statement) { s.Expires-- }), red)
	if !errors.Is(err, grant.ErrSerialReused) {
		t.Fatalf("reused serial: %v", err)
	}
	wantRefusal(t, u.p.status(), 2, "statement", 5, grant.ErrSerialReused.Error(), now)
	if u.p.status().Statement != s.Statement {
		t.Fatal("a refused statement changed the one remembered")
	}
}

// Proves SPEC §4: the same grant delivered again, as a reconnection does, is
// accepted and nothing is counted as refused.
func TestSameGrantTwice(t *testing.T) {
	u := newUnit(t)
	env := u.grantEnv(7, nil)
	for i := range 2 {
		if !u.p.applyGrant(env, nil) {
			t.Fatalf("delivery %d refused", i+1)
		}
	}
	s := u.p.status()
	if s.Refused != 0 || s.LastRefusal != nil || u.log.count("grant refused") != 0 {
		t.Fatalf("status %+v after the same grant twice", s)
	}
	if s.Grant.Serial != 7 || s.Grant.Hash != grant.Hash(payloadOf(t, signed.Grant, env, u.admin)) {
		t.Fatalf("remembered %+v", s.Grant)
	}
}

// Proves SPEC §4: a grant with a higher serial number replaces the one in
// force, and the memory shows its serial number and hash.
func TestHigherSerialReplaces(t *testing.T) {
	u := newUnit(t)
	if !u.p.applyGrant(u.grantEnv(1, nil), nil) {
		t.Fatal("first grant refused")
	}
	second := u.grantEnv(2, func(g *grant.Grant) { g.Entries = []grant.Entry{static("www.example.test", grant.AccessOpen, 8081)} })
	if !u.p.applyGrant(second, nil) {
		t.Fatal("second grant refused")
	}
	s := u.p.status()
	if s.Grant.Serial != 2 || s.Grant.Hash != grant.Hash(payloadOf(t, signed.Grant, second, u.admin)) {
		t.Fatalf("remembered %+v", s.Grant)
	}
	if g := u.p.inForce(); g == nil || g.Serial != 2 {
		t.Fatal("the second grant is not in force")
	}
	if _, ok := lookupServed(u.p.inForce(), mustName(t, "www.example.test")); !ok {
		t.Fatal("the new grant's name is not served")
	}
}

// Proves SPEC §4 "blue's clock is not taken on trust": blue judges by the
// later of its time floor and its wall clock, so a clock set back neither
// refuses a new grant nor keeps an old one alive; and an expired grant is
// served at neither the handshake nor the request rule.
func TestTimeFromFloor(t *testing.T) {
	f := startFixture(t, fixtureOpts{})
	svc := okService(t)
	entries := []grant.Entry{static("app.example.test", grant.AccessOpen, servicePort(t, svc))}
	start := f.clock.Now()
	at := func(serial int64, signedAt time.Time) []byte {
		return grantFor(t, f.admin, f.keys.Portal, serial, entries, func(g *grant.Grant) {
			g.Signed, g.Expires = signedAt.Unix(), signedAt.Unix()+lifetime
		})
	}
	f.sendEnvelope(at(1, start))
	f.waitServing("app.example.test")

	f.clock.SetWall(start.Add(-3 * day))
	f.clock.Advance(time.Hour)
	second := at(2, start.Add(time.Hour))
	// By the wall clock alone, the second grant is signed far in the future.
	if _, _, _, err := checkGrant(second, f.admin.Public(), f.keys.Portal, mustName(t, testTunnel), grant.Accepted{}, f.clock.Now().Unix(), true); !errors.Is(err, grant.ErrFuture) {
		t.Fatalf("by the wall clock: %v; want ErrFuture", err)
	}
	f.sendEnvelope(second)
	testutil.Eventually(t, within, "second grant accepted", func() bool { return f.blue.Status().Grant.Serial == 2 })
	if s := f.blue.Status(); s.Refused != 0 || s.Floor < start.Add(time.Hour).Unix() {
		t.Fatalf("status %+v", s)
	}
	// The grant is visible in the status a step before the clock is checked
	// (accept: remember, then checkClock), so the line is waited for.
	testutil.Eventually(t, within, "the clock set back logged", func() bool { return f.log.count("clock is behind the time floor") > 0 })
	if f.log.count("clock is behind the time floor") == 0 {
		t.Fatal("a clock set back was not logged")
	}
	f.waitServing("app.example.test")

	tc, err := f.dialTLS(ctxWithin(t), "app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	br := bufio.NewReader(tc)
	if code, _ := rawRequest(t, tc, br, "app.example.test"); code != 200 {
		t.Fatalf("status %d before expiry", code)
	}

	// The second grant expires 30 days after start+1h by the floor, while
	// the wall clock is still three days behind.
	f.clock.Advance(31 * day)
	if got := f.blue.Serving(); len(got) != 0 {
		t.Fatalf("serving %v after the grant expired", got)
	}
	// A request on a connection opened before the expiry is refused with
	// 421, or finds the connection already closed: blue closes the
	// connections of an expired grant's names (TestExpiredGrantClosesConnections).
	_ = tc.SetDeadline(time.Now().Add(within))
	if _, err := io.WriteString(tc, "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n"); err == nil {
		res, err := http.ReadResponse(br, nil)
		switch {
		case err == nil:
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != 421 || string(b) != bodyMisdirected {
				t.Fatalf("status %d after expiry; want 421", res.StatusCode)
			}
		case isTimeout(err):
			t.Fatal("no answer after expiry, and the connection not closed")
		}
	}
	if _, err := f.dialTLS(ctxWithin(t), "app.example.test"); !isSilentRefusal(err) {
		t.Fatalf("handshake after expiry: %v; want refused", err)
	}
}

// Proves SPEC §4: blue's memory survives a restart: a lower serial number is
// still refused, the floor does not go back with a clock set back, and the
// restarted machine holds the grant it last accepted (SPEC §7) before red
// sends one.
func TestMemorySurvivesRestart(t *testing.T) {
	u := newUnit(t)
	if !u.p.applyGrant(u.grantEnv(10, nil), nil) {
		t.Fatal("serial 10 refused")
	}
	before := u.p.status()

	back := testutil.NewClock(u.clock.Now().Add(-7 * day))
	p := u.open(back)
	if g := p.inForce(); g == nil || g.Serial != 10 {
		t.Fatal("a restarted machine does not hold the grant it last accepted")
	}
	s := p.status()
	if s.Grant != before.Grant || s.Floor < before.Floor {
		t.Fatalf("after restart %+v; before %+v", s, before)
	}
	if u.log.count("clock is behind the time floor") == 0 {
		t.Fatal("a clock behind the saved floor was not logged")
	}
	if p.applyGrant(u.grantEnv(9, nil), nil) {
		t.Fatal("serial 9 accepted after serial 10")
	}
	wantRefusal(t, p.status(), 1, "grant", 9, grant.ErrSerialLower.Error(), before.Floor)
	if !p.applyGrant(u.grantEnv(11, nil), nil) {
		t.Fatalf("serial 11 refused: %+v", p.status().LastRefusal)
	}
	if p.status().Grant.Serial != 11 {
		t.Fatal("serial 11 not remembered")
	}
}

// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the owner
// on 2026-11-14): a grant that passes every check but cannot be recorded is
// in force all the same: its name is served and a browser's handshake for it
// succeeds, it is reported as held, nothing is counted or reported as
// refused, the memory file still records no grant, and the "memory unsaved"
// alarm is raised and the log says so once.
func TestGrantNotRecordedIsInForce(t *testing.T) {
	f := startFixture(t, fixtureOpts{})
	p := f.blue.impl
	p.judge.Lock()
	p.write = func(string, []byte) error { return errors.New("disk full") }
	p.judge.Unlock()
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	f.waitServing("app.example.test")
	if g := p.inForce(); g == nil || g.Serial != f.serial {
		t.Fatal("the grant that was not recorded is not in force")
	}
	tc, err := f.dialTLS(ctxWithin(t), "app.example.test")
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	tc.Close()
	s := f.blue.Status()
	if s.Refused != 0 || s.LastRefusal != nil || f.log.count("grant refused") != 0 {
		t.Fatalf("an unsaved grant counted as refused: %d, %+v", s.Refused, s.LastRefusal)
	}
	if s.Grant.Serial != f.serial {
		t.Fatalf("remembered %+v", s.Grant)
	}
	if r := p.currentReport(); r.Grant == nil || r.Grant.Serial != f.serial || r.LastRefusal != nil {
		t.Fatalf("reported %+v, last refusal %+v", r.Grant, r.LastRefusal)
	}
	if raised(f.log, alarmMemory, memoryUnsaved) != 1 || f.log.count(logGrantUnsaved) != 1 {
		t.Fatalf("not alarmed or logged: %q", f.log.all())
	}
	m, err := readMemory(p.cfg.State)
	if err != nil {
		t.Fatal(err)
	}
	if m.Grant != (grant.Accepted{}) {
		t.Fatalf("on disk %+v", m.Grant)
	}
}

// Proves SPEC §4: a memory file that cannot be trusted stops New, rather
// than letting blue start from nothing and forget its serial numbers.
func TestBadMemoryFile(t *testing.T) {
	for _, c := range []struct{ name, data string }{
		{"not json", "{not json"},
		{"truncated", `{"grant":{"serial":10,"hash":"`},
		{"unknown field", `{"grant":{"serial":0,"hash":""},"floor":5,"extra":1}`},
		{"trailing data", `{"floor":5}{"floor":6}`},
		{"negative floor", `{"floor":-5}`},
		{"bad reason", `{"refused":1,"last_refusal":{"what":"grant","reason":"a\nb","time":1}}`},
		{"too large", `{"floor":5` + strings.Repeat(" ", maxMemory) + `}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newUnit(t)
			if err := u.dir.Write(memoryFile, []byte(c.data)); err != nil {
				t.Fatal(err)
			}
			if _, err := New(u.config(u.clock)); !errors.Is(err, errMemory) {
				t.Fatalf("New: %v; want errMemory", err)
			}
		})
	}
}

// Proves SPEC §4: Status returns copies; changing what it returned does not
// change blue's memory.
func TestStatusCopies(t *testing.T) {
	u := newUnit(t)
	b := &Blue{impl: u.p}
	if b.Status().LastRefusal != nil {
		t.Fatal("refusal before any")
	}
	u.p.applyGrant(u.grantEnv(5, func(g *grant.Grant) { g.Signed, g.Expires = g.Signed-lifetime, g.Signed-1 }), nil)
	s := b.Status()
	want := *s.LastRefusal
	s.LastRefusal.Reason, s.LastRefusal.Serial, s.LastRefusal.What = "changed", 99, "statement"
	s.Refused = 42
	again := b.Status()
	if *again.LastRefusal != want || again.Refused != 1 {
		t.Fatalf("Status changed through a copy: %+v", *again.LastRefusal)
	}
}

// Proves SPEC §4: a refusal's reason is a short fixed text of printable
// ASCII, and nothing a grant carries reaches a reason or the log.
func TestReasonsHoldNoInput(t *testing.T) {
	for _, err := range []error{
		grant.ErrLifetime, grant.ErrFuture, grant.ErrExpired, grant.ErrSerialAhead, grant.ErrSerialLower,
		grant.ErrSerialReused, errStatementOpen, errStatementParse, errStatementTunnel,
		errStatementKey, errGrantOpen, errGrantParse, errGrantPortal, errGrantTunnel,
		errors.New("anything else: \x1b[31m"),
	} {
		if r := reason(err); !fixedText(r) || strings.Contains(r, "\x1b") {
			t.Fatalf("reason %q for %v", r, err)
		}
	}

	const canary = "q9z-canary"
	u := newUnit(t)
	named := func(g *grant.Grant) { g.Portal = canary }
	if !u.p.applyGrant(u.grantEnv(3, named), nil) {
		t.Fatal("grant refused")
	}
	now := u.clock.Now().Unix()
	refused := [][]byte{
		u.grantEnv(4, func(g *grant.Grant) { named(g); g.Signed, g.Expires = now-lifetime, now-1 }),
		u.grantEnv(2, named),
		u.grantEnv(3, func(g *grant.Grant) { named(g); g.Entries[0].Port = 9 }),
		u.grantEnv(4, func(g *grant.Grant) { named(g); g.Tunnel, g.Entries = "tunnel.other.test", []grant.Entry{} }),
		grantFor(t, u.admin, newRedID(t).Public(), 4, nil, named),
	}
	for i, env := range refused {
		if u.p.applyGrant(env, nil) {
			t.Fatalf("grant %d accepted", i)
		}
		r := u.p.status().LastRefusal
		if !fixedText(r.Reason) || strings.Contains(r.Reason, canary) {
			t.Fatalf("reason %q", r.Reason)
		}
	}
	lines := u.log.all()
	if len(lines) == 0 {
		t.Fatal("nothing logged")
	}
	for _, l := range lines {
		if strings.Contains(l, canary) || strings.Contains(l, "other.test") {
			t.Fatalf("log line repeats the grant: %q", l)
		}
	}
}
