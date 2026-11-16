package grant

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/testutil"
)

var allAcceptErrors = []error{
	ErrLifetime, ErrFuture, ErrExpired, ErrSerialAhead, ErrSerialLower,
	ErrSerialReused, ErrFormatRetired,
}

// acceptCase is one row: the numbers of a grant or statement, what is held,
// and the machine's time. Zero numbers take the defaults set in acceptRows.
type acceptCase struct {
	name                    string
	serial, signed, expires int64
	format, oldest          int
	held                    Accepted
	noHeld                  bool
	now                     int64
	want                    error
}

const tNow = int64(1_000_000_000)

func acceptRows() []acceptCase {
	defHeld := Accepted{Serial: 100, Hash: "x"}
	ok := func(c acceptCase) acceptCase {
		if c.serial == 0 {
			c.serial = 101
		}
		if c.signed == 0 {
			c.signed = tNow - 10
		}
		if c.expires == 0 {
			c.expires = tNow + 1000
		}
		if c.format == 0 {
			c.format = 1
		}
		if c.oldest == 0 {
			c.oldest = 1
		}
		if c.now == 0 {
			c.now = tNow
		}
		if c.noHeld {
			c.held = Accepted{}
		} else if c.held == (Accepted{}) {
			c.held = defHeld
		}
		return c
	}
	return []acceptCase{
		// Proves SPEC §4: a lifetime of exactly 35 days is accepted.
		ok(acceptCase{name: "lifetime at max", signed: tNow - 10, expires: tNow - 10 + MaxLifetime}),
		// Proves SPEC §4: a lifetime over 35 days is refused.
		ok(acceptCase{name: "lifetime over max", signed: tNow - 10, expires: tNow - 10 + MaxLifetime + 1, want: ErrLifetime}),
		// Proves SPEC §4: a signing time two minutes ahead is accepted.
		ok(acceptCase{name: "signed at skew", signed: tNow + FutureSkew, expires: tNow + 1000}),
		// Proves SPEC §4: a signing time more than two minutes ahead is refused.
		ok(acceptCase{name: "signed over skew", signed: tNow + FutureSkew + 1, want: ErrFuture}),
		// Proves SPEC §4: a grant is expired at its expiry second.
		ok(acceptCase{name: "now equals expires", expires: tNow, want: ErrExpired}),
		// Proves SPEC §4: a grant is still valid the second before expiry.
		ok(acceptCase{name: "one before expires", expires: tNow + 1}),
		// Proves SPEC §4: a serial a day ahead of the clock is accepted.
		ok(acceptCase{name: "serial at ahead", serial: tNow + SerialAhead}),
		// Proves SPEC §4: a serial more than a day ahead is refused.
		ok(acceptCase{name: "serial over ahead", serial: tNow + SerialAhead + 1, want: ErrSerialAhead}),
		// Proves SPEC §4: a serial below the one held is refused.
		ok(acceptCase{name: "serial lower", serial: 99, want: ErrSerialLower}),
		// Proves SPEC §4: the same serial with another hash is refused.
		ok(acceptCase{name: "serial reused", serial: 100, want: ErrSerialReused}),
		// Proves SPEC §4: a held value of nothing accepts any serial.
		ok(acceptCase{name: "nothing held", serial: 1, noHeld: true}),
		// Proves SPEC §4: a format below the oldest held is refused.
		ok(acceptCase{name: "format retired", format: 1, held: Accepted{Serial: 100, Hash: "x", OldestFormat: 2}, want: ErrFormatRetired}),
		// Proves SPEC §4: a format equal to the oldest held is accepted.
		ok(acceptCase{name: "format equals oldest", format: 1, held: Accepted{Serial: 100, Hash: "x", OldestFormat: 1}}),
		// Proves SPEC §4: the first failing check names the refusal (lifetime before expiry).
		ok(acceptCase{name: "lifetime and expired", signed: tNow - MaxLifetime - 100, expires: tNow - 5, want: ErrLifetime}),
		// Proves SPEC §4: the first failing check names the refusal (future before serial ahead).
		ok(acceptCase{name: "future and serial ahead", signed: tNow + 500, serial: tNow + 2*SerialAhead, want: ErrFuture}),
		// Proves SPEC §4: the first failing check names the refusal (expired before serial lower).
		ok(acceptCase{name: "expired and lower", expires: tNow - 1, serial: 5, want: ErrExpired}),
		// Proves SPEC §4: the first failing check names the refusal (lower before format).
		ok(acceptCase{name: "lower and retired", serial: 5, held: Accepted{Serial: 100, Hash: "x", OldestFormat: 2}, want: ErrSerialLower}),
		// Proves SPEC §4: extreme numbers do not overflow the lifetime check.
		ok(acceptCase{name: "extreme lifetime", signed: math.MinInt64, expires: math.MaxInt64, want: ErrLifetime}),
		// Proves SPEC §4: extreme numbers do not overflow the future check.
		ok(acceptCase{name: "extreme future", signed: math.MaxInt64, expires: math.MaxInt64, now: math.MinInt64 + 1, want: ErrFuture}),
	}
}

func checkResult(t *testing.T, name string, got Accepted, err error, held Accepted, want error) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Fatalf("%s: refused: %v", name, err)
		}
		return
	}
	if err != want || !errors.Is(err, want) {
		t.Fatalf("%s: got %v; want %v", name, err, want)
	}
	if got != held {
		t.Fatalf("%s: refusal changed held: %+v vs %+v", name, got, held)
	}
}

func TestAcceptGrantTable(t *testing.T) {
	for _, c := range acceptRows() {
		g := validGrant(t)
		g.Serial, g.Signed, g.Expires, g.Format, g.OldestFormat = c.serial, c.signed, c.expires, c.format, c.oldest
		payload := []byte("payload-" + c.name)
		got, err := AcceptGrant(g, payload, c.held, c.now)
		checkResult(t, c.name, got, err, c.held, c.want)
		if c.want == nil {
			wantOld := max(c.held.OldestFormat, c.oldest)
			if got.Serial != c.serial || got.Hash != Hash(payload) || got.OldestFormat != wantOld {
				t.Fatalf("%s: accepted %+v", c.name, got)
			}
		}
	}
}

func TestAcceptStatementTable(t *testing.T) {
	for _, c := range acceptRows() {
		if c.want == ErrFormatRetired || c.name == "format equals oldest" {
			continue // statements have no format check
		}
		want := c.want
		if c.name == "lower and retired" {
			want = ErrSerialLower
		}
		s := validStatement(t)
		s.Serial, s.Signed, s.Expires = c.serial, c.signed, c.expires
		payload := []byte("payload-" + c.name)
		got, err := AcceptStatement(s, payload, c.held, c.now)
		checkResult(t, c.name, got, err, c.held, want)
		if want == nil {
			if got.Serial != c.serial || got.Hash != Hash(payload) || got.OldestFormat != c.held.OldestFormat {
				t.Fatalf("%s: accepted %+v", c.name, got)
			}
		}
	}
}

// Proves SPEC §4: a statement has no format, so the held oldest format does not refuse it.
func TestAcceptStatementIgnoresFormat(t *testing.T) {
	s := validStatement(t)
	s.Serial, s.Signed, s.Expires = 101, tNow-10, tNow+1000
	held := Accepted{Serial: 100, Hash: "x"}
	got, err := AcceptStatement(s, []byte("p"), held, tNow)
	if err != nil || got.OldestFormat != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

// Proves SPEC §4: a nil grant or statement is refused as expired, never a panic.
func TestAcceptNil(t *testing.T) {
	held := Accepted{Serial: 5, Hash: "h", OldestFormat: 1}
	got, err := AcceptGrant(nil, nil, held, tNow)
	checkResult(t, "nil grant", got, err, held, ErrExpired)
	got, err = AcceptStatement(nil, nil, held, tNow)
	checkResult(t, "nil statement", got, err, held, ErrExpired)
}

// Proves SPEC §4: the same grant or statement again is accepted and changes nothing.
func TestAcceptSameObject(t *testing.T) {
	g := validGrant(t)
	g.Serial, g.Signed, g.Expires = 50, tNow-10, tNow+1000
	payload, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	held := Accepted{Serial: 50, Hash: Hash(payload), OldestFormat: 1}
	got, err := AcceptGrant(g, payload, held, tNow)
	if err != nil || got != held {
		t.Fatalf("got %+v, %v; want %+v", got, err, held)
	}
	s := validStatement(t)
	s.Serial, s.Signed, s.Expires = 50, tNow-10, tNow+1000
	sp, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	sheld := Accepted{Serial: 50, Hash: Hash(sp)}
	sgot, err := AcceptStatement(s, sp, sheld, tNow)
	if err != nil || sgot != sheld {
		t.Fatalf("got %+v, %v; want %+v", sgot, err, sheld)
	}
}

// Proves SPEC §4: the same serial with a payload differing by one field is refused.
func TestAcceptSameSerialDifferentObject(t *testing.T) {
	g := validGrant(t)
	g.Serial, g.Signed, g.Expires = 50, tNow-10, tNow+1000
	payload, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	held := Accepted{Serial: 50, Hash: Hash(payload), OldestFormat: 1}
	g2 := *g
	g2.Portal = "beta"
	p2, err := g2.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := AcceptGrant(&g2, p2, held, tNow)
	checkResult(t, "grant differs", got, err, held, ErrSerialReused)

	s := validStatement(t)
	s.Serial, s.Signed, s.Expires = 50, tNow-10, tNow+1000
	sp, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	sheld := Accepted{Serial: 50, Hash: Hash(sp)}
	s2 := *s
	s2.Tunnel = "tunnel.other.test"
	sp2, err := s2.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	sgot, err := AcceptStatement(&s2, sp2, sheld, tNow)
	checkResult(t, "statement differs", sgot, err, sheld, ErrSerialReused)
}

// Proves SPEC §4: a higher serial replaces what is held.
func TestAcceptHigherReplaces(t *testing.T) {
	held := Accepted{Serial: 10, Hash: "old", OldestFormat: 1}
	payload := []byte("new payload")
	g := validGrant(t)
	g.Serial, g.Signed, g.Expires = 11, tNow-10, tNow+1000
	ga, ge := AcceptGrant(g, payload, held, tNow)
	if ge != nil || ga.Serial != 11 || ga.Hash != Hash(payload) {
		t.Fatalf("grant: %+v, %v", ga, ge)
	}
	s := validStatement(t)
	s.Serial, s.Signed, s.Expires = 11, tNow-10, tNow+1000
	sa, se := AcceptStatement(s, payload, held, tNow)
	if se != nil || sa.Serial != 11 || sa.Hash != Hash(payload) {
		t.Fatalf("statement: %+v, %v", sa, se)
	}
}

// Proves SPEC §4: the oldest format only rises.
func TestAcceptOldestFormatRises(t *testing.T) {
	for _, c := range []struct {
		heldOldest int
		want       error
		wantOldest int
	}{{0, nil, 1}, {1, nil, 1}, {2, ErrFormatRetired, 2}} {
		g := validGrant(t)
		g.Serial, g.Signed, g.Expires, g.Format, g.OldestFormat = 11, tNow-10, tNow+1000, 1, 1
		held := Accepted{Serial: 10, Hash: "h", OldestFormat: c.heldOldest}
		got, err := AcceptGrant(g, []byte("p"), held, tNow)
		if c.want != nil {
			checkResult(t, "retired", got, err, held, c.want)
			continue
		}
		if err != nil || got.OldestFormat != c.wantOldest {
			t.Fatalf("held %d: %+v, %v", c.heldOldest, got, err)
		}
	}
	g := validGrant(t)
	g.Serial, g.Signed, g.Expires, g.Format, g.OldestFormat = 11, tNow-10, tNow+1000, 1, 0
	got, err := AcceptGrant(g, []byte("p"), Accepted{Serial: 10, OldestFormat: 1}, tNow)
	if err != nil || got.OldestFormat != 1 {
		t.Fatalf("lowered: %+v, %v", got, err)
	}
}

// Proves SPEC §4: the refusal texts are short, printable, distinct and fixed.
func TestAcceptErrorTexts(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range allAcceptErrors {
		text := e.Error()
		if text == "" || len(text) > 100 {
			t.Fatalf("bad length: %q", text)
		}
		for _, r := range text {
			if r < 0x20 || r > 0x7e {
				t.Fatalf("not printable ASCII: %q", text)
			}
		}
		if seen[text] {
			t.Fatalf("duplicate text %q", text)
		}
		seen[text] = true
	}
	if len(seen) != 7 {
		t.Fatalf("want 7 texts, got %d", len(seen))
	}
}

// Proves SPEC §4: serial numbers rise with the clock and never repeat.
func TestNextSerial(t *testing.T) {
	if got := NextSerial(100, 50); got != 101 {
		t.Fatalf("clock behind: %d", got)
	}
	if got := NextSerial(100, 500); got != 500 {
		t.Fatalf("clock ahead: %d", got)
	}
	if got := NextSerial(100, 101); got != 101 {
		t.Fatalf("clock at last+1: %d", got)
	}
	if got := NextSerial(math.MaxInt64, 5); got != math.MaxInt64 {
		t.Fatalf("overflow edge: %d", got)
	}
	last := int64(0)
	for _, now := range []int64{1000, 900, 500, 1001, 10, 2000, 1500, 1500} {
		n := NextSerial(last, now)
		if n <= last {
			t.Fatalf("serial %d not above %d", n, last)
		}
		last = n
	}
}

// Proves SPEC §4: the admin refuses to sign with a clock that has gone back.
func TestCheckSigningClock(t *testing.T) {
	if err := CheckSigningClock(100, 100); err != nil {
		t.Fatal(err)
	}
	if err := CheckSigningClock(101, 100); err != nil {
		t.Fatal(err)
	}
	if err := CheckSigningClock(99, 100); err != ErrClockBehind || !errors.Is(err, ErrClockBehind) {
		t.Fatalf("got %v", err)
	}
}

var epoch = time.Unix(1_700_000_000, 0)

// Proves SPEC §4: with no floor, time is the wall clock's.
func TestFloorZero(t *testing.T) {
	c := testutil.NewClock(epoch)
	var f Floor
	if f.Value(c) != 0 || f.Now(c) != epoch.Unix() {
		t.Fatalf("value %d now %d", f.Value(c), f.Now(c))
	}
	c.Advance(10 * time.Second)
	if f.Now(c) != epoch.Unix()+10 {
		t.Fatalf("now %d", f.Now(c))
	}
	if f.ClockBehind(c, 0) {
		t.Fatal("zero floor is never behind")
	}
	if got := FloorFrom(0, c); got != (Floor{}) {
		t.Fatalf("FloorFrom(0) = %+v", got)
	}
	if got := FloorFrom(-5, c); got != (Floor{}) {
		t.Fatalf("FloorFrom(-5) = %+v", got)
	}
}

// Proves SPEC §4: a clock set back does not move the floor back, and the floor keeps counting.
func TestFloorHoldsAgainstClockSetBack(t *testing.T) {
	c := testutil.NewClock(epoch)
	signed := epoch.Unix()
	f := Floor{}.Raise(signed, c)
	c.SetWall(epoch.Add(-24 * time.Hour))
	if f.Now(c) != signed {
		t.Fatalf("now went back: %d", f.Now(c))
	}
	c.Advance(90 * time.Second)
	if f.Now(c) != signed+90 {
		t.Fatalf("now %d; want %d", f.Now(c), signed+90)
	}
	// Proves SPEC §4: raising with an older signing time never lowers the floor.
	g := f.Raise(signed-1000, c)
	if g.Value(c) != signed+90 {
		t.Fatalf("lowered: %d", g.Value(c))
	}
	// Proves SPEC §4: raising with a signing time ahead of the machine's own time does not lift the floor past it.
	if h := f.Raise(signed+5000, c); h.Value(c) != signed+90 {
		t.Fatalf("lifted past the machine's time: %d", h.Value(c))
	}
	// Proves SPEC §4: raising with a newer signing time lifts the floor, as far as the machine's own time.
	c.SetWall(time.Unix(signed+6000, 0))
	h := f.Raise(signed+5000, c)
	if h.Value(c) != signed+5000 {
		t.Fatalf("not lifted: %d", h.Value(c))
	}
	c.Advance(time.Second)
	if h.Value(c) != signed+5001 {
		t.Fatalf("not counting: %d", h.Value(c))
	}
	// Proves SPEC §4: a wall clock ahead of the floor wins.
	c.SetWall(epoch.Add(10 * 24 * time.Hour))
	if f.Now(c) != epoch.Unix()+10*24*3600 {
		t.Fatalf("wall did not win: %d", f.Now(c))
	}
}

// Proves SPEC §4: the floor counts whole seconds only.
func TestFloorWholeSeconds(t *testing.T) {
	c := testutil.NewClock(epoch)
	f := Floor{}.Raise(5000, c)
	c.Advance(1900 * time.Millisecond)
	if f.Value(c) != 5001 {
		t.Fatalf("value %d", f.Value(c))
	}
	c.Advance(100 * time.Millisecond)
	if f.Value(c) != 5002 {
		t.Fatalf("value %d", f.Value(c))
	}
}

// Proves SPEC §4: a floor restored from disk continues from the saved value.
func TestFloorFrom(t *testing.T) {
	c := testutil.NewClock(epoch)
	c.Advance(time.Hour) // the clock's measured time is not zero
	f := FloorFrom(9000, c)
	if f.Value(c) != 9000 {
		t.Fatalf("value %d", f.Value(c))
	}
	c.Advance(7 * time.Second)
	if f.Value(c) != 9007 {
		t.Fatalf("value %d", f.Value(c))
	}
}

// Proves SPEC §4: the clock is behind when more than the slack under the floor.
func TestFloorClockBehind(t *testing.T) {
	c := testutil.NewClock(epoch)
	now := epoch.Unix()
	f := FloorFrom(now+100, c)
	for _, row := range []struct {
		slack int64
		want  bool
	}{{0, true}, {99, true}, {100, false}, {101, false}, {math.MaxInt64, false}, {math.MinInt64, true}} {
		if got := f.ClockBehind(c, row.slack); got != row.want {
			t.Fatalf("slack %d: got %v", row.slack, got)
		}
	}
	c.SetWall(epoch.Add(100 * time.Second))
	if f.ClockBehind(c, 0) {
		t.Fatal("clock at floor is not behind")
	}
	c.SetWall(epoch.Add(200 * time.Second))
	if f.ClockBehind(c, 0) {
		t.Fatal("clock ahead of floor is not behind")
	}
}

// tornClock is a clock that another goroutine moves forward by step between
// any two of its reads, once torn is set: each call of Now or Elapsed
// returns the time as it stands, and then both move on. Its Read returns
// both times from one moment, as a clock's lock makes them.
type tornClock struct {
	wall    time.Time
	elapsed time.Duration
	step    time.Duration
	torn    bool
}

func (c *tornClock) move() {
	if c.torn {
		c.wall = c.wall.Add(c.step)
		c.elapsed += c.step
	}
}

func (c *tornClock) Now() time.Time {
	defer c.move()
	return c.wall
}

func (c *tornClock) Elapsed() time.Duration {
	defer c.move()
	return c.elapsed
}

func (c *tornClock) Read() clock.Reading {
	defer c.move()
	return clock.Reading{Wall: c.wall, Elapsed: c.elapsed}
}

// Proves SPEC §4: the floor judges from one reading of the clock: a clock
// moved between two reads cannot clear "the clock is behind", nor give the
// machine's time, or a raised floor, from two different moments.
func TestFloorJudgesFromOneReading(t *testing.T) {
	// floorAt returns a clock at epoch and a floor of value v on it; the
	// clock is torn from then on.
	floorAt := func(v int64) (*tornClock, Floor) {
		c := &tornClock{wall: epoch, step: time.Hour}
		f := FloorFrom(v, c)
		c.torn = true
		return c, f
	}
	t.Run("clock behind", func(t *testing.T) {
		c, f := floorAt(epoch.Unix() + 3600) // the wall clock an hour behind the floor
		if !f.ClockBehind(c, 300) {
			t.Fatal("a clock moved between two reads cleared clock-behind")
		}
	})
	t.Run("now", func(t *testing.T) {
		c, f := floorAt(epoch.Unix() - 1800) // the wall clock half an hour ahead
		if got := f.Now(c); got != epoch.Unix() {
			t.Fatalf("Now %d; want %d, the wall clock at the one reading", got, epoch.Unix())
		}
	})
	t.Run("raise", func(t *testing.T) {
		c, f := floorAt(epoch.Unix())
		// Signed far ahead: the floor rises to the wall clock at most, and
		// counts from the same moment.
		g := f.Raise(epoch.Unix()+100*3600, c)
		c.torn = false
		// One read has moved the clock an hour since that moment.
		if got, want := g.Value(c), epoch.Unix()+3600; got != want {
			t.Fatalf("raised floor %d; want %d, from one reading", got, want)
		}
	})
}

// Proves SPEC §4: a clock set back cannot keep an old grant alive, nor make a new one look future-dated.
func TestScenarioClockSetBack(t *testing.T) {
	c := testutil.NewClock(epoch)
	signedAt := epoch.Unix()
	old := validGrant(t)
	old.Serial, old.Signed, old.Expires = signedAt, signedAt, signedAt+30*24*3600
	var floor Floor
	held, err := AcceptGrant(old, []byte("old"), Accepted{}, floor.Now(c))
	if err != nil {
		t.Fatal(err)
	}
	floor = floor.Raise(old.Signed, c)

	c.SetWall(epoch.Add(-3 * 24 * time.Hour))
	c.Advance(time.Hour)

	next := validGrant(t)
	next.Serial, next.Signed, next.Expires = signedAt+3600, signedAt+3600, signedAt+3600+30*24*3600
	now := floor.Now(c)
	if now != signedAt+3600 {
		t.Fatalf("floor kept time badly: %d", now)
	}
	// the wall clock alone would call the new grant future-dated
	if _, err := AcceptGrant(next, []byte("next"), held, c.Now().Unix()); err != ErrFuture {
		t.Fatalf("scenario broken: wall clock alone gives %v", err)
	}
	if _, err := AcceptGrant(next, []byte("next"), held, now); err != nil {
		t.Fatalf("new grant refused: %v", err)
	}

	c.Advance(31 * 24 * time.Hour)
	// the wall clock alone would still call the old grant valid
	if _, err := AcceptGrant(old, []byte("old"), held, c.Now().Unix()); err != nil {
		t.Fatalf("scenario broken: wall clock alone gives %v", err)
	}
	if _, err := AcceptGrant(old, []byte("old"), held, floor.Now(c)); err != ErrExpired {
		t.Fatalf("old grant: got %v; want ErrExpired", err)
	}
}

// Proves SPEC §4: the floor is raised only as far as the machine's own time,
// so that something signed ahead of it cannot walk the floor forward.
func TestFloorRaiseRule(t *testing.T) {
	const w = int64(1_700_000_000)
	for _, row := range []struct {
		name                string
		signed, floor, wall int64
		want                int64
	}{
		// Proves SPEC §4: a signing time behind the floor leaves the floor where it is.
		{"signed behind floor", w - 100, w, w - 50, w},
		// Proves SPEC §4: a signing time between the floor and the wall clock lifts the floor to it.
		{"signed below wall", w + 50, w, w + 100, w + 50},
		// Proves SPEC §4: a signing time ahead of the wall clock lifts the floor only to the wall clock.
		{"signed ahead of wall", w + 120, w, w + 10, w + 10},
		// Proves SPEC §4: a signing time ahead of both, with the wall clock set back, leaves the floor where it is.
		{"signed ahead, wall behind", w + 120, w, w - 3600, w},
		// Proves SPEC §4: with no floor, a signing time ahead of the wall clock sets the floor to the wall clock.
		{"no floor, signed ahead", w + 120, 0, w, w},
		// Proves SPEC §4: with no floor, a signing time behind the wall clock sets the floor to it.
		{"no floor, signed behind", w - 10, 0, w, w - 10},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := RaisedFloor(row.signed, row.floor, row.wall); got != row.want {
				t.Fatalf("RaisedFloor(%d, %d, %d) = %d; want %d", row.signed, row.floor, row.wall, got, row.want)
			}
			c := testutil.NewClock(time.Unix(row.wall, 0))
			got := FloorFrom(row.floor, c).Raise(row.signed, c).Value(c)
			if got != row.want {
				t.Fatalf("Raise(%d) with floor %d and wall %d: %d; want %d", row.signed, row.floor, row.wall, got, row.want)
			}
		})
	}
}
