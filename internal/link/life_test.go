package link

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

func sec(n int) time.Duration { return time.Duration(n) * time.Second }

// Proves SPEC §6: zero fields take the defaults, a given field is kept, a
// short session without an idle timeout is its own idle timeout.
func TestFilled(t *testing.T) {
	for _, c := range []struct {
		name     string
		in, want Options
	}{
		{"all zero", Options{}, DefaultOptions()},
		{"given kept", Options{TTL: sec(5), Uses: 4, Session: sec(60), Idle: sec(7), Payload: "p"},
			Options{TTL: sec(5), Uses: 4, Session: sec(60), Idle: sec(7), Payload: "p"}},
		{"short session, no idle", Options{Session: time.Hour},
			Options{TTL: DefaultTTL, Uses: DefaultUses, Session: time.Hour, Idle: time.Hour}},
		{"session equal to default idle", Options{Session: DefaultIdle},
			Options{TTL: DefaultTTL, Uses: DefaultUses, Session: DefaultIdle, Idle: DefaultIdle}},
		{"long session, no idle", Options{Session: 48 * time.Hour},
			Options{TTL: DefaultTTL, Uses: DefaultUses, Session: 48 * time.Hour, Idle: DefaultIdle}},
		{"idle given with default session", Options{Idle: time.Hour},
			Options{TTL: DefaultTTL, Uses: DefaultUses, Session: DefaultSession, Idle: time.Hour}},
		{"payload alone", Options{Payload: "x"},
			Options{TTL: DefaultTTL, Uses: DefaultUses, Session: DefaultSession, Idle: DefaultIdle, Payload: "x"}},
	} {
		if got := c.in.Filled(); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	if err := DefaultOptions().Filled().Validate(); err != nil {
		t.Errorf("defaults do not validate: %v", err)
	}
	if err := (Options{Session: sec(30)}).Filled().Validate(); err != nil {
		t.Errorf("short session filled does not validate: %v", err)
	}
}

func TestValidate(t *testing.T) {
	var printable []byte
	for c := byte(0x20); c <= 0x7E; c++ {
		printable = append(printable, c)
	}
	for _, c := range []struct {
		name string
		mod  func(*Options)
		ok   bool
	}{
		{"defaults", func(*Options) {}, true},
		// Proves SPEC §6: a link's lifetime is more than 0 and at most 7 days.
		{"ttl zero", func(o *Options) { o.TTL = 0 }, false},
		{"ttl negative", func(o *Options) { o.TTL = -time.Second }, false},
		{"ttl one second", func(o *Options) { o.TTL = time.Second }, true},
		{"ttl max", func(o *Options) { o.TTL = MaxTTL }, true},
		{"ttl max plus a second", func(o *Options) { o.TTL = MaxTTL + time.Second }, false},
		// Proves SPEC §6: uses are from 1 to 10.
		{"uses zero", func(o *Options) { o.Uses = 0 }, false},
		{"uses negative", func(o *Options) { o.Uses = -1 }, false},
		{"uses one", func(o *Options) { o.Uses = 1 }, true},
		{"uses max", func(o *Options) { o.Uses = MaxUses }, true},
		{"uses max plus one", func(o *Options) { o.Uses = MaxUses + 1 }, false},
		// Proves SPEC §6: a session's lifetime is more than 0 and at most 7 days.
		{"session zero", func(o *Options) { o.Session = 0 }, false},
		{"session negative", func(o *Options) { o.Session = -time.Second }, false},
		{"session one second", func(o *Options) { o.Session = time.Second; o.Idle = time.Second }, true},
		{"session max", func(o *Options) { o.Session = MaxSession }, true},
		{"session max plus a second", func(o *Options) { o.Session = MaxSession + time.Second }, false},
		// Proves SPEC §6: the idle timeout is more than 0 and at most the session's lifetime.
		{"idle zero", func(o *Options) { o.Idle = 0 }, false},
		{"idle negative", func(o *Options) { o.Idle = -time.Second }, false},
		{"idle equals session", func(o *Options) { o.Session = time.Hour; o.Idle = time.Hour }, true},
		{"idle one second over session", func(o *Options) { o.Session = time.Hour; o.Idle = time.Hour + time.Second }, false},
		// Proves SPEC §6: each duration is a whole number of seconds.
		{"ttl half second", func(o *Options) { o.TTL = 1500 * time.Millisecond }, false},
		{"ttl nanosecond", func(o *Options) { o.TTL = time.Nanosecond }, false},
		{"session a millisecond over", func(o *Options) { o.Session = time.Hour + time.Millisecond }, false},
		{"idle a nanosecond over", func(o *Options) { o.Idle = time.Minute + time.Nanosecond }, false},
		// Proves SPEC §6: a payload is at most 1024 bytes.
		{"payload empty", func(o *Options) { o.Payload = "" }, true},
		{"payload 1024", func(o *Options) { o.Payload = strings.Repeat("a", MaxPayload) }, true},
		{"payload 1025", func(o *Options) { o.Payload = strings.Repeat("a", MaxPayload+1) }, false},
		// Proves SPEC §6: a payload is printable ASCII.
		{"payload control byte", func(o *Options) { o.Payload = "a\x01b" }, false},
		{"payload NUL", func(o *Options) { o.Payload = "a\x00b" }, false},
		{"payload DEL", func(o *Options) { o.Payload = "a\x7fb" }, false},
		{"payload non-ASCII", func(o *Options) { o.Payload = "hé" }, false},
		{"payload high byte", func(o *Options) { o.Payload = "a\xffb" }, false},
		{"payload newline", func(o *Options) { o.Payload = "a\nb" }, false},
		{"payload tab", func(o *Options) { o.Payload = "a\tb" }, false},
		{"payload tilde", func(o *Options) { o.Payload = "~" }, true},
		{"payload every printable byte", func(o *Options) { o.Payload = strings.TrimSpace(string(printable)) }, true},
		// Proves SPEC §6: a payload neither begins nor ends with a space.
		{"payload leading space", func(o *Options) { o.Payload = " a" }, false},
		{"payload trailing space", func(o *Options) { o.Payload = "a " }, false},
		{"payload only a space", func(o *Options) { o.Payload = " " }, false},
		{"payload inner space", func(o *Options) { o.Payload = "a b" }, true},
	} {
		o := DefaultOptions()
		c.mod(&o)
		err := o.Validate()
		if c.ok && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrOptions) {
			t.Errorf("%s: err = %v, want ErrOptions", c.name, err)
		}
	}
}

// fill makes n links of name at now.
func fill(t *testing.T, s *Store, name names.Name, n int, o Options, now time.Time, r io.Reader) []Token {
	t.Helper()
	var toks []Token
	for i := 0; i < n; i++ {
		tok, _, err := s.NewLink(name, testEntry, o, now, r)
		if err != nil {
			t.Fatalf("link %d: %v", i, err)
		}
		toks = append(toks, tok)
	}
	return toks
}

// Proves SPEC §6: options outside the rules make no link.
func TestNewLinkRefusesInvalid(t *testing.T) {
	a := mustName(t, "a.example.test")
	s := NewStore()
	o := DefaultOptions()
	o.Payload = " leading"
	if _, _, err := s.NewLink(a, testEntry, o, t0, newRand()); !errors.Is(err, ErrOptions) {
		t.Errorf("err = %v", err)
	}
	o = DefaultOptions()
	o.TTL = MaxTTL + time.Second
	if _, _, err := s.NewLink(a, testEntry, o, t0, newRand()); !errors.Is(err, ErrOptions) {
		t.Errorf("err = %v", err)
	}
	if n, _ := s.Counts(a, t0); n != 0 {
		t.Error("a refused link was kept")
	}
}

// Proves SPEC §6: a name has at most 256 live links; another name is
// unaffected; a link that is spent or expired does not count.
func TestNewLinkFull(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	s := NewStore()
	o := DefaultOptions()
	r := newRand()
	toks := fill(t, s, a, MaxLinks, o, t0, r)
	before := encodeOf(t, s)
	if _, _, err := s.NewLink(a, testEntry, o, t0, r); !errors.Is(err, ErrLinksFull) {
		t.Fatalf("257th: err = %v, want ErrLinksFull", err)
	}
	if encodeOf(t, s) != before {
		t.Error("a refused link changed the store")
	}
	if _, _, err := s.NewLink(b, testEntry, o, t0, r); err != nil {
		t.Errorf("other name: %v", err)
	}
	// A spent link frees a place.
	if _, _, u, err := s.Confirm(a, toks[0], t0, r); u != Usable || err != nil {
		t.Fatal(u, err)
	}
	if _, _, err := s.NewLink(a, testEntry, o, t0, r); err != nil {
		t.Errorf("after one was spent: %v", err)
	}
	if _, _, err := s.NewLink(a, testEntry, o, t0, r); !errors.Is(err, ErrLinksFull) {
		t.Errorf("full again: err = %v", err)
	}
	// Expired links free every place.
	if _, _, err := s.NewLink(a, testEntry, o, t0.Add(DefaultTTL), r); err != nil {
		t.Errorf("after expiry: %v", err)
	}
}

// Proves SPEC §6: a name has at most 1024 live sessions; a refused
// confirmation counts no use; another name is unaffected; a session that
// has expired or gone idle does not count.
func TestConfirmFull(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	o := Options{TTL: 2 * time.Hour, Uses: MaxUses, Session: time.Hour, Idle: 10 * time.Minute}
	s := NewStore()
	r := newRand()
	var first Session
	for i := 0; i < MaxSessions; i += MaxUses {
		tok, _, err := s.NewLink(a, testEntry, o, t0, r)
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < MaxUses && i+j < MaxSessions; j++ {
			sess, _, u, err := s.Confirm(a, tok, t0, r)
			if u != Usable || err != nil {
				t.Fatalf("session %d: %v %v", i+j, u, err)
			}
			if i+j == 0 {
				first = sess
			}
		}
	}
	if _, n := s.Counts(a, t0); n != MaxSessions {
		t.Fatalf("sessions = %d", n)
	}
	tok, _, _ := s.NewLink(a, testEntry, o, t0, r)
	tokB, _, _ := s.NewLink(b, testEntry, o, t0, r)
	before := encodeOf(t, s)
	if _, c, u, err := s.Confirm(a, tok, t0, r); !errors.Is(err, ErrSessionsFull) || u != Usable || c != "" {
		t.Fatalf("1025th: %v %v", u, err)
	}
	if encodeOf(t, s) != before {
		t.Error("a refused confirmation changed the store")
	}
	if l, _ := s.Check(a, tok, t0); l.UsesLeft != MaxUses {
		t.Errorf("uses left = %d, the refusal counted one", l.UsesLeft)
	}
	if _, _, u, err := s.Confirm(b, tokB, t0, r); u != Usable || err != nil {
		t.Errorf("other name: %v %v", u, err)
	}
	// Once a session has ended, the same link confirms.
	if !s.End(first.ID) {
		t.Fatal("End")
	}
	if _, _, u, err := s.Confirm(a, tok, t0, r); u != Usable || err != nil {
		t.Errorf("after End: %v %v", u, err)
	}
	if _, _, _, err := s.Confirm(a, tok, t0, r); !errors.Is(err, ErrSessionsFull) {
		t.Errorf("full again: %v", err)
	}
	// Sessions kept busy are full until their lifetime is over, then not.
	s2 := s.Clone()
	busy := t0.Add(59 * time.Minute)
	for _, rec := range s2.sessions {
		s2.Touch(rec.ID, busy)
	}
	if _, n := s2.Counts(a, busy); n != MaxSessions {
		t.Fatalf("busy sessions = %d", n)
	}
	if _, _, _, err := s2.Confirm(a, tok, busy, r); !errors.Is(err, ErrSessionsFull) {
		t.Errorf("busy: %v", err)
	}
	if _, _, u, err := s2.Confirm(a, tok, t0.Add(time.Hour), r); u != Usable || err != nil {
		t.Errorf("expired: %v %v", u, err)
	}
	// Sessions gone idle do not count.
	if _, _, u, err := s.Confirm(a, tok, t0.Add(10*time.Minute), r); u != Usable || err != nil {
		t.Errorf("idle: %v %v", u, err)
	}
}

func listIDs(l Listing) (links, sessions []ID) {
	for _, x := range l.Links {
		links = append(links, x.ID)
	}
	for _, x := range l.Sessions {
		sessions = append(sessions, x.ID)
	}
	return
}

// Proves SPEC §6: a listing is of one name's live links and sessions, in
// ascending order of ID, and a session outlives its link in the listing.
func TestList(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	r := newRand()
	s := NewStore()
	o := Options{TTL: time.Hour, Uses: 3, Session: time.Hour, Idle: 10 * time.Minute}
	var toks []Token
	var ids []ID
	for i := 0; i < 5; i++ {
		tok, l, _ := s.NewLink(a, testEntry, o, t0, r)
		toks, ids = append(toks, tok), append(ids, l.ID)
	}
	tokB, lb, _ := s.NewLink(b, testEntry, o, t0, r)
	oShort := o
	oShort.TTL = time.Minute
	shortTok, short, _ := s.NewLink(a, testEntry, oShort, t0, r)
	spentTok, spent, _ := s.NewLink(a, testEntry, DefaultOptions(), t0, r)
	var sids []ID
	for _, tk := range append(slices.Clone(toks), spentTok, shortTok) {
		sess, _, _, _ := s.Confirm(a, tk, t0, r)
		sids = append(sids, sess.ID)
	}
	s.Confirm(b, tokB, t0, r)

	l := s.List(a, t0.Add(2*time.Minute))
	gl, gs := listIDs(l)
	slices.Sort(ids)
	slices.Sort(sids)
	if !slices.Equal(gl, ids) {
		t.Errorf("links = %v, want %v", gl, ids)
	}
	if !slices.Equal(gs, sids) {
		t.Errorf("sessions = %v, want %v", gs, sids)
	}
	for _, x := range l.Links {
		if x.Name != a || x.ID == lb.ID || x.ID == short.ID || x.ID == spent.ID {
			t.Errorf("wrong link listed: %+v", x)
		}
	}
	seen := map[ID]bool{}
	for _, x := range l.Sessions {
		seen[x.Link] = true
		if x.Name != a {
			t.Error("another name's session listed")
		}
	}
	if !seen[spent.ID] || !seen[short.ID] {
		t.Error("a session of a spent or expired link is not listed with its link's ID")
	}
	// Only the session of the spent link (idle timeout 2 h) is still live.
	if l := s.List(a, t0.Add(11*time.Minute)); len(l.Sessions) != 1 || l.Sessions[0].Link != spent.ID {
		t.Errorf("idle sessions listed: %+v", l.Sessions)
	}
	if l := s.List(mustName(t, "c.example.test"), t0); len(l.Links) != 0 || len(l.Sessions) != 0 {
		t.Error("an unknown name has a listing")
	}
	roundTrips(t, s)
}

// roundTrips checks that s encodes, decodes and encodes the same.
func roundTrips(t *testing.T, s *Store) {
	t.Helper()
	e := encodeOf(t, s)
	d, err := Decode([]byte(e))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if encodeOf(t, d) != e {
		t.Error("round trip differs")
	}
}

// Proves SPEC §6: revoking a link ends it and every session made by it,
// returns those sessions' IDs, and touches nothing of another name or link.
func TestRevoke(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	r := newRand()
	s := NewStore()
	o := Options{TTL: time.Hour, Uses: 3, Session: time.Hour, Idle: 10 * time.Minute, Payload: "p"}
	tok, l, _ := s.NewLink(a, testEntry, o, t0, r)
	tok2, _, _ := s.NewLink(a, testEntry, o, t0, r)
	tokB, lb, _ := s.NewLink(b, testEntry, o, t0, r)
	var want []ID
	var cookies []string
	for i := 0; i < 2; i++ {
		sess, c, _, _ := s.Confirm(a, tok, t0, r)
		want, cookies = append(want, sess.ID), append(cookies, c)
	}
	_, c2, _, _ := s.Confirm(a, tok2, t0, r)
	_, cb, _, _ := s.Confirm(b, tokB, t0, r)
	slices.Sort(want)

	// Proves SPEC §6: an ID of another name's link is not found and changes nothing.
	before := encodeOf(t, s)
	if e, ok := s.Revoke(a, lb.ID); ok || len(e) != 0 {
		t.Errorf("revoked another name's link: %v %v", e, ok)
	}
	if e, ok := s.Revoke(b, l.ID); ok || len(e) != 0 {
		t.Errorf("revoked another name's link: %v %v", e, ok)
	}
	if e, ok := s.Revoke(a, ID(strings.Repeat("0", 32))); ok || len(e) != 0 {
		t.Errorf("unknown id: %v %v", e, ok)
	}
	if encodeOf(t, s) != before {
		t.Error("a refused revoke changed the store")
	}

	got, ok := s.Revoke(a, l.ID)
	if !ok {
		t.Fatal("not found")
	}
	if !slices.Equal(got, want) {
		t.Errorf("ended = %v, want %v", got, want)
	}
	if _, u := s.Check(a, tok, t0); u != Unknown {
		t.Errorf("revoked token: %v", u)
	}
	for _, c := range cookies {
		if _, ok := s.Lookup(a, c, t0); ok {
			t.Error("a revoked link's session lives")
		}
	}
	if _, ok := s.Lookup(a, c2, t0); !ok {
		t.Error("another link's session ended")
	}
	if _, u := s.Check(a, tok2, t0); u != Usable {
		t.Errorf("other link: %v", u)
	}
	if _, ok := s.Lookup(b, cb, t0); !ok {
		t.Error("another name's session ended")
	}
	if _, u := s.Check(b, tokB, t0); u != Usable {
		t.Errorf("another name's link: %v", u)
	}
	roundTrips(t, s)
	if e, ok := s.Revoke(a, l.ID); ok || len(e) != 0 {
		t.Errorf("second revoke: %v %v", e, ok)
	}
}

// Proves SPEC §6: a revoke ends the sessions of a spent link, and of a
// link that is already gone.
func TestRevokeSpentAndGone(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, tok, l, r := newStoreWith(t, a, DefaultOptions())
	sess, cookie, _, _ := s.Confirm(a, tok, t0, r)
	if _, u := s.Check(a, tok, t0); u != Spent {
		t.Fatal(u)
	}
	ended, ok := s.Revoke(a, l.ID)
	if !ok || !slices.Equal(ended, []ID{sess.ID}) {
		t.Errorf("spent: revoke = %v %v", ended, ok)
	}
	if _, ok := s.Lookup(a, cookie, t0); ok {
		t.Error("session lives")
	}
	if _, u := s.Check(a, tok, t0); u != Unknown {
		t.Errorf("token: %v", u)
	}
	roundTrips(t, s)

	// The link was pruned, its session was not.
	o := Options{TTL: time.Hour, Uses: 3, Session: 5 * time.Hour, Idle: 5 * time.Hour}
	s, tok, l, r = newStoreWith(t, a, o)
	sess, cookie, _, _ = s.Confirm(a, tok, t0, r)
	later := t0.Add(2 * time.Hour)
	if e := s.Prune(later); len(e) != 0 {
		t.Fatalf("pruned %v", e)
	}
	if _, ok := s.Lookup(a, cookie, later); !ok {
		t.Fatal("session lost with its link")
	}
	ended, ok = s.Revoke(a, l.ID)
	if !ok || !slices.Equal(ended, []ID{sess.ID}) {
		t.Errorf("gone: revoke = %v %v", ended, ok)
	}
	if _, ok := s.Lookup(a, cookie, later); ok {
		t.Error("session lives")
	}
	roundTrips(t, s)
}

// Proves SPEC §6: revoking all of a name's links ends all of its links and
// sessions, and no other name's.
func TestRevokeAll(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	r := newRand()
	s := NewStore()
	o := Options{TTL: time.Hour, Uses: 3, Session: time.Hour, Idle: 10 * time.Minute}
	var want []ID
	var toks []Token
	var cookies []string
	for i := 0; i < 3; i++ {
		tok, _, _ := s.NewLink(a, testEntry, o, t0, r)
		toks = append(toks, tok)
		sess, c, _, _ := s.Confirm(a, tok, t0, r)
		want, cookies = append(want, sess.ID), append(cookies, c)
	}
	s.NewLink(a, testEntry, o, t0, r)
	tokB, lb, _ := s.NewLink(b, testEntry, o, t0, r)
	sb, cb, _, _ := s.Confirm(b, tokB, t0, r)
	slices.Sort(want)
	got := s.RevokeAll(a)
	if !slices.Equal(got, want) {
		t.Errorf("ended = %v, want %v", got, want)
	}
	if n, m := s.Counts(a, t0); n != 0 || m != 0 {
		t.Errorf("counts = %d %d", n, m)
	}
	for i, tk := range toks {
		if _, u := s.Check(a, tk, t0); u != Unknown {
			t.Errorf("token %d: %v", i, u)
		}
		if _, ok := s.Lookup(a, cookies[i], t0); ok {
			t.Errorf("cookie %d lives", i)
		}
	}
	if _, ok := s.Lookup(b, cb, t0); !ok {
		t.Error("another name's session ended")
	}
	if l := s.List(b, t0); len(l.Links) != 1 || l.Links[0].ID != lb.ID || len(l.Sessions) != 1 || l.Sessions[0].ID != sb.ID {
		t.Errorf("another name's listing changed: %+v", l)
	}
	if got := s.RevokeAll(a); len(got) != 0 {
		t.Errorf("second RevokeAll: %v", got)
	}
	roundTrips(t, s)
}

// Proves SPEC §6: ending a session ends that session and nothing else.
func TestEnd(t *testing.T) {
	a := mustName(t, "a.example.test")
	o := Options{TTL: time.Hour, Uses: 3, Session: time.Hour, Idle: 10 * time.Minute}
	s, tok, l, r := newStoreWith(t, a, o)
	s1, c1, _, _ := s.Confirm(a, tok, t0, r)
	_, c2, _, _ := s.Confirm(a, tok, t0, r)
	if !s.End(s1.ID) {
		t.Fatal("End = false")
	}
	if _, ok := s.Lookup(a, c1, t0); ok {
		t.Error("ended session lives")
	}
	if _, ok := s.Lookup(a, c2, t0); !ok {
		t.Error("another session ended")
	}
	got, u := s.Check(a, tok, t0)
	if u != Usable || got.ID != l.ID || got.UsesLeft != 1 {
		t.Errorf("link changed: %+v %v", got, u)
	}
	if s.End(s1.ID) {
		t.Error("End of an ended session = true")
	}
	if s.End(ID(strings.Repeat("0", 32))) {
		t.Error("End of an unknown id = true")
	}
	roundTrips(t, s)
}

// Proves SPEC §6: pruning removes spent links, expired links, expired
// sessions and idle sessions, keeps what is live, and returns exactly the
// sessions it removed; a session outlives the removal of its link.
func TestPrune(t *testing.T) {
	a := mustName(t, "a.example.test")
	r := newRand()
	s := NewStore()
	now := t0.Add(61 * time.Minute)
	long := Options{TTL: 2 * time.Hour, Uses: 1, Session: 5 * time.Hour, Idle: 30 * time.Minute, Payload: "keep me"}

	// Expired and spent; its session is still live.
	keepOpts := long
	keepOpts.TTL, keepOpts.Idle = time.Hour, 5*time.Hour
	keepTok, keepLink, _ := s.NewLink(a, testEntry, keepOpts, t0, r)
	keep, keepCookie, _, _ := s.Confirm(a, keepTok, t0, r)
	// Spent, not expired; its session has gone idle.
	idleTok, idleLink, _ := s.NewLink(a, testEntry, long, t0, r)
	idle, _, _, _ := s.Confirm(a, idleTok, t0, r)
	// Expired and unused.
	expOpts := long
	expOpts.TTL = time.Hour
	_, expLink, _ := s.NewLink(a, testEntry, expOpts, t0, r)
	// Live, unused.
	_, liveLink, _ := s.NewLink(a, testEntry, long, t0, r)
	// Live with a use left; its session has expired.
	briefOpts := long
	briefOpts.Uses, briefOpts.Session, briefOpts.Idle = 2, time.Hour, time.Hour
	briefTok, briefLink, _ := s.NewLink(a, testEntry, briefOpts, t0, r)
	brief, _, _, _ := s.Confirm(a, briefTok, t0, r)

	ended := s.Prune(now)
	want := []ID{idle.ID, brief.ID}
	slices.Sort(want)
	if !slices.Equal(ended, want) {
		t.Errorf("ended = %v, want %v", ended, want)
	}
	got, ok := s.Lookup(a, keepCookie, now)
	if !ok || got.ID != keep.ID || got.Link != keepLink.ID || got.Payload != "keep me" {
		t.Errorf("surviving session: %+v %v", got, ok)
	}
	gl, gs := listIDs(s.List(a, now))
	wantL := []ID{liveLink.ID, briefLink.ID}
	slices.Sort(wantL)
	if !slices.Equal(gl, wantL) || !slices.Equal(gs, []ID{keep.ID}) {
		t.Errorf("listing = %v %v", gl, gs)
	}
	after := encodeOf(t, s)
	for _, id := range []ID{idleLink.ID, expLink.ID, idle.ID, brief.ID} {
		if strings.Contains(after, string(id)) {
			t.Errorf("Encode still holds %s", id)
		}
	}
	// The pruned link is gone: only its session names it.
	if strings.Count(after, string(keepLink.ID)) != 1 {
		t.Error("Encode holds the pruned link")
	}
	roundTrips(t, s)
	if e := s.Prune(now); len(e) != 0 {
		t.Errorf("second prune ended %v", e)
	}
}

// Proves SPEC §6: pruning keeps every live link and every live session.
func TestPruneKeepsLive(t *testing.T) {
	a := mustName(t, "a.example.test")
	o := Options{TTL: time.Hour, Uses: 3, Session: time.Hour, Idle: 10 * time.Minute}
	s, tok, l, r := newStoreWith(t, a, o)
	sess, cookie, _, _ := s.Confirm(a, tok, t0, r)
	before := encodeOf(t, s)
	if e := s.Prune(t0.Add(5 * time.Minute)); len(e) != 0 {
		t.Errorf("ended %v", e)
	}
	if encodeOf(t, s) != before {
		t.Error("Prune changed a live store")
	}
	if _, u := s.Check(a, tok, t0); u != Usable {
		t.Error(u)
	}
	if got, ok := s.Lookup(a, cookie, t0); !ok || got.ID != sess.ID || got.Link != l.ID {
		t.Error("session lost")
	}
}
