package grant

import (
	"errors"
	"math"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
)

// The limits a blue holds a grant or a statement to (SPEC §4), in
// seconds.
const (
	// MaxLifetime is the longest a grant or statement may be valid for, from
	// signing to expiry: 35 days.
	MaxLifetime = 35 * 24 * 3600
	// FutureSkew is how far ahead of the machine's time a signing time may
	// be: two minutes.
	FutureSkew = 120
	// SerialAhead is how far ahead of the machine's time a serial number may
	// be: a day. The admin never makes a serial number above the time it was
	// made, so one further ahead was not made by the admin's rule.
	SerialAhead = 24 * 3600
)

// The reasons a grant or statement that is well formed and well signed is
// still refused. Accept returns exactly one of them. Their texts are fixed,
// short and printable, and are what a report carries as the reason for a
// refusal.
var (
	ErrLifetime     = errors.New("valid for longer than 35 days")
	ErrFuture       = errors.New("signed more than two minutes in the future")
	ErrExpired      = errors.New("expired")
	ErrSerialAhead  = errors.New("serial number more than a day ahead of the clock")
	ErrSerialLower  = errors.New("serial number lower than the one held")
	ErrSerialReused = errors.New("same serial number as the one held, but not the same object")
)

// ErrSocketsOnly is the refusal of a grant one of whose entries leads to a
// port, by a machine set up without --allow-ports ("Proposed for phase P",
// D-3). Its text is fixed, short and printable: what a report carries as the
// reason for the refusal.
var ErrSocketsOnly = errors.New("leads to a port, and this machine takes sockets only")

// CheckSocketsOnly is D-3's rule, applied by a machine that takes sockets
// only after a grant has passed its form (ParseGrant): it returns
// ErrSocketsOnly if any entry of g leads to a port, and nil otherwise. The
// whole grant is refused, never one entry.
func CheckSocketsOnly(g *Grant) error {
	if g == nil {
		return nil
	}
	for i := range g.Entries {
		if g.Entries[i].Port != 0 {
			return ErrSocketsOnly
		}
	}
	return nil
}

// ErrClockBehind is returned by CheckSigningClock.
var ErrClockBehind = errors.New("grant: the clock is earlier than the newest signing time on record")

// Accepted is what a machine remembers of the grant, or of the statement, it
// last accepted. The zero value means it has accepted none.
type Accepted struct {
	Serial int64  `json:"serial"`
	Hash   string `json:"hash"` // Hash of the accepted payload
}

// AcceptGrant decides whether g, a grant that has already passed its
// signature and its form (ParseGrant), may replace what the machine holds.
// payload is g's payload, held is what the machine last accepted, and now is
// the machine's time in seconds since 1970, which the caller takes from its
// time floor (Floor.Now) and not from the clock alone.
//
// The checks, in this order, each with its own error:
//
//   - ErrLifetime: Expires is more than MaxLifetime after Signed.
//   - ErrFuture: Signed is more than FutureSkew after now.
//   - ErrExpired: now is at or after Expires.
//   - ErrSerialAhead: Serial is more than SerialAhead above now.
//   - ErrSerialLower: Serial is below held.Serial.
//   - ErrSerialReused: Serial equals held.Serial and Hash(payload) is not
//     held.Hash. The very same grant again is accepted: that is what a
//     reconnection delivers.
//
// On success it returns what to remember: g's serial number and the hash of
// payload. On refusal it returns held unchanged. A grant of another format
// never reaches it: ParseGrant refuses it (ErrFormat).
func AcceptGrant(g *Grant, payload []byte, held Accepted, now int64) (Accepted, error) {
	if g == nil {
		return held, ErrExpired
	}
	return accept(g.Serial, g.Signed, g.Expires, payload, held, now)
}

// AcceptStatement decides the same for a tunnel statement, by the same checks
// in the same order. held is the statement last accepted, which
// a machine keeps apart from its grant.
func AcceptStatement(s *Statement, payload []byte, held Accepted, now int64) (Accepted, error) {
	if s == nil {
		return held, ErrExpired
	}
	return accept(s.Serial, s.Signed, s.Expires, payload, held, now)
}

// NextSerial returns the serial number for the admin's next grant or
// statement: one more than the last it made, or the time now in seconds if
// that is greater (SPEC §4, "serial numbers"). It never goes back, whatever
// the clock does.
func NextSerial(last, now int64) int64 {
	if last == math.MaxInt64 {
		return last
	}
	return max(last+1, now)
}

// CheckSigningClock returns ErrClockBehind if now is earlier than
// newestSigned, the newest signing time the admin has recorded: the admin
// refuses to sign with a clock that has gone back.
func CheckSigningClock(now, newestSigned int64) error {
	if now < newestSigned {
		return ErrClockBehind
	}
	return nil
}

// Floor is a machine's time floor (SPEC §4, "blue's clock is not taken on
// trust"): the newest signing time it has accepted, plus the time it has
// measured since. The machine judges every expiry by the later of its floor
// and its wall clock, so that a clock set back cannot keep an old grant
// alive. The zero Floor is no floor: time is then the wall clock's.
//
// A Floor is a value; Raise returns a new one.
type Floor struct {
	base int64         // seconds since 1970 at the moment at
	at   time.Duration // the clock's measured time when base was set
	set  bool
}

// FloorFrom returns the floor a machine starts with after reading saved, the
// floor's value it last wrote to disk, in seconds since 1970. Time that
// passed while the machine was not running is not counted, since nothing
// measured it. A machine that writes the floor's value at a regular interval
// while it runs, and once more when it stops, therefore loses across a
// restart at most the time it was down plus that interval. A saved value of
// zero or less gives the zero Floor.
func FloorFrom(saved int64, c clock.Clock) Floor {
	if saved <= 0 {
		return Floor{}
	}
	return Floor{base: saved, at: c.Elapsed(), set: true}
}

// Value returns the floor itself at this moment, in seconds since 1970: what
// it was set to plus the whole seconds measured since. The zero Floor gives
// 0. It is what a machine writes to disk.
func (f Floor) Value(c clock.Clock) int64 {
	return f.valueAt(c.Elapsed())
}

// ValueAt is Value at the moment r was read.
func (f Floor) ValueAt(r clock.Reading) int64 {
	return f.valueAt(r.Elapsed)
}

func (f Floor) valueAt(elapsed time.Duration) int64 {
	if !f.set {
		return 0
	}
	d := elapsed - f.at
	if d <= 0 {
		return f.base
	}
	secs := int64(d / time.Second)
	if f.base > math.MaxInt64-secs {
		return math.MaxInt64
	}
	return f.base + secs
}

// Now returns the machine's time, in seconds since 1970: the later of the
// floor's Value and the wall clock, both from one reading of c.
func (f Floor) Now(c clock.Clock) int64 {
	return f.NowAt(clock.Read(c))
}

// NowAt is Now at the moment r was read.
func (f Floor) NowAt(r clock.Reading) int64 {
	return max(f.ValueAt(r), r.Wall.Unix())
}

// Raise returns the floor after the machine accepted something signed at
// signed: RaisedFloor of signed, the floor's present Value and the wall
// clock, measured from this moment, all from one reading of c. It never
// lowers the floor, and never lifts it past the machine's own time (Now).
func (f Floor) Raise(signed int64, c clock.Clock) Floor {
	r := clock.Read(c)
	return Floor{base: RaisedFloor(signed, f.ValueAt(r), r.Wall.Unix()), at: r.Elapsed, set: true}
}

// RaisedFloor is the rule of Raise (SPEC §4): the floor's value after the
// machine accepted something signed at signed, when the floor stood at floor
// and the wall clock read wall, all in seconds since 1970. It is the later of
// floor and signed, but never later than the machine's own time, the later of
// floor and wall. Something signed up to FutureSkew ahead is accepted, for
// clocks that differ a little; were the floor raised to its signing time,
// each such object would move the machine's time ahead by up to FutureSkew,
// and a chain of them signed with a stolen key would walk it out of the
// admin's reach.
func RaisedFloor(signed, floor, wall int64) int64 {
	return max(floor, min(signed, wall))
}

// ClockBehind reports whether the wall clock is more than slack seconds
// earlier than the floor's Value: the clock has been set back, or was wrong
// when something was accepted. Both are taken from one reading of c, so that
// a clock set, or moved, between two reads cannot decide it.
func (f Floor) ClockBehind(c clock.Clock, slack int64) bool {
	return f.ClockBehindAt(clock.Read(c), slack)
}

// ClockBehindAt is ClockBehind at the moment r was read.
func (f Floor) ClockBehindAt(r clock.Reading, slack int64) bool {
	if !f.set {
		return false
	}
	limit := f.ValueAt(r)
	switch {
	case slack > 0 && limit < math.MinInt64+slack:
		limit = math.MinInt64
	case slack < 0 && limit > math.MaxInt64+slack:
		limit = math.MaxInt64
	default:
		limit -= slack
	}
	return r.Wall.Unix() < limit
}

// accept applies the checks in their order.
func accept(serial, signed, expires int64, payload []byte, held Accepted, now int64) (Accepted, error) {
	if expires > signed && uint64(expires)-uint64(signed) > MaxLifetime {
		return held, ErrLifetime
	}
	if signed > now && uint64(signed)-uint64(now) > FutureSkew {
		return held, ErrFuture
	}
	if now >= expires {
		return held, ErrExpired
	}
	if serial > now && uint64(serial)-uint64(now) > SerialAhead {
		return held, ErrSerialAhead
	}
	if serial < held.Serial {
		return held, ErrSerialLower
	}
	h := Hash(payload)
	if serial == held.Serial && held.Serial != 0 && h != held.Hash {
		return held, ErrSerialReused
	}
	return Accepted{Serial: serial, Hash: h}, nil
}

// AcceptPushed decides whether red may take p, a pushed file that has passed
// OpenPushed, in place of the file whose statement it holds (SPEC §10, "what
// red accepts"). held is what red remembers of the statement in force, the
// zero Accepted if it holds none, and now is red's time in seconds since
// 1970.
//
// The file's statement is judged by AcceptStatement, the rules a blue
// applies: a refusal is returned as AcceptStatement's error (ErrLifetime,
// ErrFuture, ErrExpired, ErrSerialAhead, ErrSerialLower, ErrSerialReused),
// with held, and p is left as it was. Otherwise the grants that were not
// signed with the statement are left out (KeepSamePush), and AcceptPushed
// returns what to hold from now on: the statement's Accepted.
//
// It checks nothing else about the grants' times: each machine judges its own
// grant.
func AcceptPushed(p *Pushed, held Accepted, now int64) (Accepted, error) {
	if p == nil {
		return held, ErrExpired
	}
	out, err := AcceptStatement(p.Statement, p.StatementPayload, held, now)
	if err != nil {
		return held, err
	}
	KeepSamePush(p)
	return out, nil
}

// KeepSamePush moves each grant of p whose Signed is not its statement's
// Signed from p.Grants to p.Rejected, with ErrOtherPush, at its place in the
// file, keeping p.Rejected in ascending order of Index. The admin signs a
// statement and its grants in one push at one time; the file itself is not
// signed, so a grant signed at another time was put beside the statement by
// someone else. It applies no rule of time, so it may be applied to a stored
// file that was accepted when it arrived.
func KeepSamePush(p *Pushed) {
	if p == nil || p.Statement == nil {
		return
	}
	total := len(p.Grants) + len(p.Rejected)
	kept := make([]PushedGrant, 0, len(p.Grants))
	rejected := make([]Rejected, 0, total)
	g, r := 0, 0
	for i := 0; i < total; i++ {
		if r < len(p.Rejected) && p.Rejected[r].Index == i {
			rejected = append(rejected, p.Rejected[r])
			r++
			continue
		}
		if g >= len(p.Grants) {
			break // not reached: every grant of the file is in one list
		}
		pg := p.Grants[g]
		g++
		if pg.Grant == nil || pg.Grant.Signed != p.Statement.Signed {
			rejected = append(rejected, Rejected{Index: i, Err: ErrOtherPush})
			continue
		}
		kept = append(kept, pg)
	}
	// Not reached for a Pushed from OpenPushed, whose lists hold every place
	// in the file once: what the walk did not reach stays in its list, except
	// that a grant not signed with the statement is never kept.
	for _, pg := range p.Grants[g:] {
		if pg.Grant != nil && pg.Grant.Signed == p.Statement.Signed {
			kept = append(kept, pg)
		}
	}
	rejected = append(rejected, p.Rejected[r:]...)
	p.Grants, p.Rejected = kept, rejected
}
