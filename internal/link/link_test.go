package link

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func mustName(t testing.TB, s string) names.Name {
	t.Helper()
	n, err := names.Parse(s)
	if err != nil {
		t.Fatalf("names.Parse(%q): %v", s, err)
	}
	return n
}

// newRand is a fixed-seed source of bytes: each call starts the same
// stream, so a test that needs distinct secrets shares one source.
func newRand() io.Reader { return mrand.NewChaCha8([32]byte{1}) }

func secret(c byte) string { return strings.Repeat(string(c), SecretLen) }

// testEntry is the entry the tests' links are made under.
var testEntry = Entry{Generation: 1, Account: "svc", UID: 1001}

func newStoreWith(t testing.TB, name names.Name, o Options) (*Store, Token, Link, io.Reader) {
	t.Helper()
	r := newRand()
	s := NewStore()
	tok, l, err := s.NewLink(name, testEntry, o, t0, r)
	if err != nil {
		t.Fatalf("NewLink: %v", err)
	}
	return s, tok, l, r
}

func encodeOf(t testing.TB, s *Store) string {
	t.Helper()
	b, err := s.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return string(b)
}

// Proves SPEC §6: a token is 32 random bytes written as 43 characters of
// the base64url alphabet, and a failing source of bytes is ErrRandom.
func TestNewToken(t *testing.T) {
	r := newRand()
	a, err := NewToken(r)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewToken(r)
	if err != nil {
		t.Fatal(err)
	}
	if !validSecret(a.Reveal()) || len(a.Reveal()) != 43 {
		t.Errorf("token %q is not 43 base64url characters", a.Reveal())
	}
	if a.Reveal() == b.Reveal() {
		t.Error("two tokens are equal")
	}
	for name, rd := range map[string]io.Reader{
		"error": iotest.ErrReader(errors.New("boom")),
		"short": bytes.NewReader(make([]byte, 31)),
	} {
		if _, err := NewToken(rd); !errors.Is(err, ErrRandom) {
			t.Errorf("%s: err = %v, want ErrRandom", name, err)
		}
	}
}

// Proves SPEC §6: an identifier is 128 random bits as 32 lower-case
// hexadecimal digits.
func TestNewIDAndValid(t *testing.T) {
	r := newRand()
	a, err := NewID(r)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewID(r)
	if !a.Valid() || len(a) != 32 || a == b {
		t.Errorf("ids %q %q", a, b)
	}
	if _, err := NewID(iotest.ErrReader(io.EOF)); !errors.Is(err, ErrRandom) {
		t.Errorf("err = %v, want ErrRandom", err)
	}
	if _, err := NewID(bytes.NewReader(make([]byte, 15))); !errors.Is(err, ErrRandom) {
		t.Errorf("short: err = %v, want ErrRandom", err)
	}
	for _, c := range []struct {
		id string
		ok bool
	}{
		{strings.Repeat("0", 32), true},
		{strings.Repeat("a", 32), true},
		{strings.Repeat("A", 32), false},
		{strings.Repeat("a", 31), false},
		{strings.Repeat("a", 33), false},
		{strings.Repeat("g", 32), false},
		{"", false},
		{strings.Repeat("a", 31) + "\n", false},
	} {
		if got := ID(c.id).Valid(); got != c.ok {
			t.Errorf("ID(%q).Valid() = %v", c.id, got)
		}
	}
}

// tokenRows are the inputs of TokenFromQuery and TokenFromBody.
func tokenRows() []struct {
	name string
	in   string
	ok   bool
} {
	t43 := secret('a')
	return []struct {
		name string
		in   string
		ok   bool
	}{
		// Proves SPEC §6: the whole query is t= and exactly 43 base64url characters.
		{"exact", "t=" + t43, true},
		{"all alphabet", "t=" + "ABCxyz-_019" + secret('Q')[:32], true},
		// Proves SPEC §6: a token of 42 or 44 characters is not a token.
		{"42", "t=" + t43[:42], false},
		{"44", "t=" + t43 + "a", false},
		// Proves SPEC §6: an empty query, or t= alone, is not a token.
		{"empty", "", false},
		{"t alone", "t=", false},
		// Proves SPEC §6: the parameter is a lower-case t.
		{"capital", "T=" + t43, false},
		// Proves SPEC §6: a second t is not a token.
		{"second t", "t=" + t43 + "&t=" + t43, false},
		// Proves SPEC §6: any other parameter, before or after, is not a token.
		{"after", "t=" + t43 + "&x=1", false},
		{"before", "x=1&t=" + t43, false},
		// Proves SPEC §6: no escape, padding or other byte is accepted.
		{"escape", "t=" + t43[:40] + "%41", false},
		{"escape in place", "t=%41" + t43[:42], false},
		{"plus", "t=" + t43[:42] + "+", false},
		{"slash", "t=" + t43[:42] + "/", false},
		{"equals", "t=" + t43[:42] + "=", false},
		{"dot", "t=" + t43[:42] + ".", false},
		{"newline", "t=" + t43 + "\n", false},
		{"space", "t=" + t43 + " ", false},
		{"leading question mark", "?t=" + t43, false},
		{"nul", "t=" + t43[:42] + "\x00", false},
		{"non-ascii", "t=" + t43[:41] + "é", false},
		{"non-ascii high byte", "t=" + t43[:42] + "\xff", false},
	}
}

func TestTokenFromQuery(t *testing.T) {
	for _, c := range tokenRows() {
		tok, ok := TokenFromQuery(c.in)
		if ok != c.ok {
			t.Errorf("%s: ok = %v", c.name, ok)
		}
		if ok && "t="+tok.Reveal() != c.in {
			t.Errorf("%s: wrong token", c.name)
		}
		if !ok && tok != (Token{}) {
			t.Errorf("%s: non-zero token with false", c.name)
		}
	}
}

func TestTokenFromBody(t *testing.T) {
	for _, c := range tokenRows() {
		tok, ok := TokenFromBody([]byte(c.in))
		if ok != c.ok {
			t.Errorf("%s: ok = %v", c.name, ok)
		}
		if ok && "t="+tok.Reveal() != c.in {
			t.Errorf("%s: wrong token", c.name)
		}
	}
}

// Proves SPEC §6: blue keeps the SHA-256 hash of the token's characters.
func TestTokenHash(t *testing.T) {
	tok, ok := TokenFromQuery("t=" + secret('a'))
	if !ok {
		t.Fatal("not a token")
	}
	h := tok.Hash()
	if h != hashOf(secret('a')) {
		t.Error("hash differs from SHA-256 of the characters")
	}
	other, _ := TokenFromQuery("t=" + secret('b'))
	if other.Hash() == h {
		t.Error("different tokens share a hash")
	}
}

// Proves SPEC §6: a link takes its fields from the options, the entry it
// is made under, and the time.
func TestNewLink(t *testing.T) {
	name := mustName(t, "a.example.test")
	o := Options{TTL: time.Hour, Uses: 3, Session: 2 * time.Hour, Idle: 3 * time.Minute, Payload: "who=sheep"}
	s := NewStore()
	tok, l, err := s.NewLink(name, testEntry, o, t0, newRand())
	if err != nil {
		t.Fatal(err)
	}
	want := Link{ID: l.ID, Name: name, Entry: testEntry, Payload: "who=sheep", Made: t0, Expires: t0.Add(time.Hour),
		UsesLeft: 3, Session: 2 * time.Hour, Idle: 3 * time.Minute}
	if l != want || !l.ID.Valid() {
		t.Errorf("link = %+v", l)
	}
	// Proves SPEC §6: blue never keeps the token.
	if enc := encodeOf(t, s); strings.Contains(enc, tok.Reveal()) {
		t.Error("Encode holds the token")
	}
	if got, u := s.Check(name, tok, t0); u != Usable || got.ID != l.ID {
		t.Errorf("Check = %v", u)
	}
	// A failing source makes no link.
	s2 := NewStore()
	if _, _, err := s2.NewLink(name, testEntry, o, t0, iotest.ErrReader(io.EOF)); !errors.Is(err, ErrRandom) {
		t.Errorf("err = %v", err)
	}
	if n, _ := s2.Counts(name, t0); n != 0 {
		t.Error("a failed NewLink left a link")
	}
	// A source that repeats itself cannot make two links.
	rep := bytes.NewReader(bytes.Repeat([]byte{7}, 96))
	s3 := NewStore()
	if _, _, err := s3.NewLink(name, testEntry, o, t0, rep); err != nil {
		t.Fatal(err)
	}
	rep = bytes.NewReader(bytes.Repeat([]byte{7}, 96))
	if _, _, err := s3.NewLink(name, testEntry, o, t0, rep); !errors.Is(err, ErrRandom) {
		t.Errorf("repeat: err = %v, want ErrRandom", err)
	}
}

func TestNewLinkOptions(t *testing.T) {
	name := mustName(t, "a.example.test")
	for _, c := range []struct {
		name string
		mod  func(*Options)
		ok   bool
	}{
		{"defaults", func(*Options) {}, true},
		// Proves SPEC §6: TTL, session and idle are more than 0 and uses at least 1.
		{"ttl zero", func(o *Options) { o.TTL = 0 }, false},
		{"ttl negative", func(o *Options) { o.TTL = -time.Second }, false},
		{"session zero", func(o *Options) { o.Session = 0 }, false},
		{"session negative", func(o *Options) { o.Session = -1 }, false},
		{"idle zero", func(o *Options) { o.Idle = 0 }, false},
		{"idle negative", func(o *Options) { o.Idle = -1 }, false},
		{"uses zero", func(o *Options) { o.Uses = 0 }, false},
		{"uses negative", func(o *Options) { o.Uses = -1 }, false},
		{"uses one", func(o *Options) { o.Uses = 1 }, true},
	} {
		o := DefaultOptions()
		c.mod(&o)
		s := NewStore()
		_, _, err := s.NewLink(name, testEntry, o, t0, newRand())
		if c.ok && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.ok {
			if !errors.Is(err, ErrOptions) {
				t.Errorf("%s: err = %v, want ErrOptions", c.name, err)
			}
			if n, _ := s.Counts(name, t0); n != 0 {
				t.Errorf("%s: a refused link was kept", c.name)
			}
		}
	}
	// Proves SPEC §6: the defaults.
	d := DefaultOptions()
	if d.TTL != 24*time.Hour || d.Uses != 1 || d.Session != 12*time.Hour || d.Idle != 2*time.Hour || d.Payload != "" {
		t.Errorf("defaults = %+v", d)
	}
}

func TestCheck(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	o := DefaultOptions()
	s, tok, l, r := newStoreWith(t, a, o)
	before := encodeOf(t, s)
	unknown, _ := NewToken(newRand())
	spentS, spentTok, _, spentR := newStoreWith(t, a, o)
	if _, _, u, err := spentS.Confirm(a, spentTok, t0, spentR); u != Usable || err != nil {
		t.Fatal(u, err)
	}
	_ = r
	for _, c := range []struct {
		name string
		s    *Store
		n    names.Name
		tok  Token
		now  time.Time
		want Unusable
	}{
		// Proves SPEC §6: a link of the name before its expiry is usable.
		{"usable", s, a, tok, t0, Usable},
		{"usable last instant", s, a, tok, l.Expires.Add(-time.Nanosecond), Usable},
		// Proves SPEC §6: a token nobody was given is unknown.
		{"unknown", s, a, unknown, t0, Unknown},
		// Proves SPEC §6: a link is for one name only.
		{"other name", s, b, tok, t0, OtherName},
		// Proves SPEC §6: at its expiry a link is expired.
		{"expired at exactly", s, a, tok, l.Expires, Expired},
		{"expired later", s, a, tok, l.Expires.Add(time.Hour), Expired},
		// Proves SPEC §6: a link with no uses left is spent.
		{"spent", spentS, a, spentTok, t0, Spent},
	} {
		got, u := c.s.Check(c.n, c.tok, c.now)
		if u != c.want {
			t.Errorf("%s: %v, want %v", c.name, u, c.want)
		}
		if u == Usable && got.ID != l.ID {
			t.Errorf("%s: wrong link", c.name)
		}
		if u != Usable && got != (Link{}) {
			t.Errorf("%s: link returned with %v", c.name, u)
		}
	}
	// Proves SPEC §6: opening a link uses nothing.
	for i := 0; i < 2; i++ {
		s.Check(a, tok, t0)
	}
	if after := encodeOf(t, s); after != before {
		t.Error("Check changed the store")
	}
}

func TestUnusableString(t *testing.T) {
	seen := map[string]bool{}
	for u := Usable; u <= Spent; u++ {
		w := u.String()
		if w == "" || w == "invalid" || seen[w] {
			t.Errorf("%d: %q", u, w)
		}
		seen[w] = true
	}
	if Unusable(99).String() != "invalid" {
		t.Error("unknown value")
	}
}

func TestConfirmOneUse(t *testing.T) {
	a := mustName(t, "a.example.test")
	o := DefaultOptions()
	o.Payload = "p"
	s, tok, l, r := newStoreWith(t, a, o)
	now := t0.Add(time.Minute)
	// Proves SPEC §6: a confirmation counts a use and makes a session that
	// carries the link's ID and payload; a one-use link confirms once.
	sess, cookie, u, err := s.Confirm(a, tok, now, r)
	if u != Usable || err != nil {
		t.Fatal(u, err)
	}
	if sess.Link != l.ID || sess.Payload != "p" || sess.Name != a || !sess.ID.Valid() ||
		sess.Made != now || sess.Last != now || sess.Expires != now.Add(o.Session) {
		t.Errorf("session = %+v", sess)
	}
	if !validSecret(cookie) {
		t.Errorf("cookie %q", cookie)
	}
	if strings.Contains(encodeOf(t, s), cookie) {
		t.Error("Encode holds the cookie value")
	}
	if got, ok := s.Lookup(a, cookie, now); !ok || got.ID != sess.ID {
		t.Error("session not found")
	}
	if _, _, u, err := s.Confirm(a, tok, now, r); u != Spent || err != nil {
		t.Errorf("second: %v %v", u, err)
	}
	// Proves SPEC §6: an unusable confirmation makes no session.
	if _, c, u, _ := s.Confirm(mustName(t, "b.example.test"), tok, now, r); u != OtherName || c != "" {
		t.Errorf("other name: %v", u)
	}
	if _, sessions := s.Counts(a, now); sessions != 1 {
		t.Errorf("sessions = %d", sessions)
	}
}

// Proves SPEC §6: a link of three uses confirms three times, each a new
// session with a cookie of its own.
func TestConfirmThreeUses(t *testing.T) {
	a := mustName(t, "a.example.test")
	o := DefaultOptions()
	o.Uses = 3
	s, tok, l, r := newStoreWith(t, a, o)
	ids, cookies := map[ID]bool{}, map[string]bool{}
	for i := 0; i < 3; i++ {
		sess, cookie, u, err := s.Confirm(a, tok, t0, r)
		if u != Usable || err != nil {
			t.Fatalf("use %d: %v %v", i, u, err)
		}
		if sess.Link != l.ID {
			t.Error("wrong link")
		}
		ids[sess.ID], cookies[cookie] = true, true
	}
	if len(ids) != 3 || len(cookies) != 3 {
		t.Errorf("ids %d cookies %d", len(ids), len(cookies))
	}
	if _, _, u, _ := s.Confirm(a, tok, t0, r); u != Spent {
		t.Errorf("fourth: %v", u)
	}
	if _, sessions := s.Counts(a, t0); sessions != 3 {
		t.Errorf("sessions = %d", sessions)
	}
}

// Proves SPEC §6: a session lives for its own lifetime, which may run past
// its link's expiry, and outlives its link being spent.
func TestSessionOutlivesLink(t *testing.T) {
	a := mustName(t, "a.example.test")
	o := Options{TTL: time.Minute, Uses: 1, Session: 10 * time.Hour, Idle: 5 * time.Hour}
	s, tok, l, r := newStoreWith(t, a, o)
	now := t0.Add(30 * time.Second)
	sess, cookie, u, err := s.Confirm(a, tok, now, r)
	if u != Usable || err != nil {
		t.Fatal(u, err)
	}
	if sess.Expires != now.Add(10*time.Hour) || !sess.Expires.After(l.Expires) {
		t.Errorf("expires %v", sess.Expires)
	}
	later := l.Expires.Add(time.Hour)
	if _, ok := s.Lookup(a, cookie, later); !ok {
		t.Error("session ended with its link")
	}
	if links, sessions := s.Counts(a, later); links != 0 || sessions != 1 {
		t.Errorf("counts %d %d", links, sessions)
	}
}

// Proves SPEC §6: a failing source of bytes is ErrRandom and counts no use.
func TestConfirmRandomFails(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, tok, _, r := newStoreWith(t, a, DefaultOptions())
	before := encodeOf(t, s)
	for _, n := range []int{0, 16, 20, 47} {
		rd := io.MultiReader(bytes.NewReader(make([]byte, n)), iotest.ErrReader(io.ErrUnexpectedEOF))
		if _, c, _, err := s.Confirm(a, tok, t0, rd); !errors.Is(err, ErrRandom) || c != "" {
			t.Errorf("%d bytes: err = %v", n, err)
		}
	}
	if encodeOf(t, s) != before {
		t.Error("a failed Confirm changed the store")
	}
	if _, _, u, err := s.Confirm(a, tok, t0, r); u != Usable || err != nil {
		t.Errorf("use was counted: %v %v", u, err)
	}
}

func TestLookup(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	o := Options{TTL: time.Hour, Uses: 1, Session: time.Hour, Idle: 10 * time.Minute}
	s, tok, _, r := newStoreWith(t, a, o)
	sess, cookie, _, err := s.Confirm(a, tok, t0, r)
	if err != nil {
		t.Fatal(err)
	}
	idle := o.Idle
	for _, c := range []struct {
		name   string
		n      names.Name
		cookie string
		now    time.Time
		ok     bool
	}{
		// Proves SPEC §6: a live session is found by its cookie's value.
		{"live", a, cookie, t0.Add(time.Minute), true},
		// Proves SPEC §6: a session belongs to the name its link was for.
		{"other name", b, cookie, t0.Add(time.Minute), false},
		// Proves SPEC §6: at its Expires a session is over.
		{"at expires", a, cookie, sess.Expires, false},
		// Proves SPEC §6: idle for exactly the link's Idle, a session is over.
		{"just before idle", a, cookie, t0.Add(idle - time.Nanosecond), true},
		{"idle exactly", a, cookie, t0.Add(idle), false},
		// Proves SPEC §6: a value of the wrong length or alphabet is no session.
		{"short", a, cookie[:42], t0, false},
		{"long", a, cookie + "a", t0, false},
		{"empty", a, "", t0, false},
		{"bad alphabet", a, cookie[:42] + "+", t0, false},
		{"padding", a, cookie[:42] + "=", t0, false},
		{"unknown", a, secret('z'), t0, false},
	} {
		got, ok := s.Lookup(c.n, c.cookie, c.now)
		if ok != c.ok {
			t.Errorf("%s: ok = %v", c.name, ok)
		}
		if ok && got != sess {
			t.Errorf("%s: session = %+v", c.name, got)
		}
		if !ok && got != (Session{}) {
			t.Errorf("%s: session with false", c.name)
		}
	}
}

// Proves SPEC §6: Touch records a use, so an idle session that is used stays
// alive; and it never moves Last backwards.
func TestTouch(t *testing.T) {
	a := mustName(t, "a.example.test")
	o := Options{TTL: time.Hour, Uses: 1, Session: time.Hour, Idle: 10 * time.Minute}
	s, tok, _, r := newStoreWith(t, a, o)
	sess, cookie, _, _ := s.Confirm(a, tok, t0, r)
	if !s.Touch(sess.ID, t0.Add(8*time.Minute)) {
		t.Fatal("Touch: no session")
	}
	if _, ok := s.Lookup(a, cookie, t0.Add(15*time.Minute)); !ok {
		t.Error("a touched session went idle at the first deadline")
	}
	if _, ok := s.Lookup(a, cookie, t0.Add(18*time.Minute)); ok {
		t.Error("session still live 10 minutes after the touch")
	}
	// Last stays at the later time.
	s.Touch(sess.ID, t0.Add(time.Minute))
	got, ok := s.Lookup(a, cookie, t0.Add(9*time.Minute))
	if !ok || !got.Last.Equal(t0.Add(8*time.Minute)) {
		t.Errorf("Last moved back: %v %v", got.Last, ok)
	}
	if s.Touch(ID(strings.Repeat("0", 32)), t0) {
		t.Error("Touch found a session that does not exist")
	}
	// Lookup alone changes nothing.
	before := encodeOf(t, s)
	s.Lookup(a, cookie, t0.Add(9*time.Minute))
	if encodeOf(t, s) != before {
		t.Error("Lookup changed the store")
	}
}

// Proves SPEC §6: a name's live links and sessions are counted, and no
// other name's.
func TestCounts(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	r := newRand()
	s := NewStore()
	o := Options{TTL: time.Hour, Uses: 3, Session: time.Hour, Idle: 10 * time.Minute}
	tok1, _, _ := s.NewLink(a, testEntry, o, t0, r)
	o2 := o
	o2.TTL = time.Minute
	_, _, _ = s.NewLink(a, testEntry, o2, t0, r)
	_, _, _ = s.NewLink(b, testEntry, o, t0, r)
	spent, _, _ := s.NewLink(a, testEntry, DefaultOptions(), t0, r)
	if _, _, u, _ := s.Confirm(a, spent, t0, r); u != Usable {
		t.Fatal(u)
	}
	s.Confirm(a, tok1, t0, r)
	s.Confirm(a, tok1, t0, r)
	cases := []struct {
		n      names.Name
		now    time.Time
		l, ses int
	}{
		{a, t0, 2, 3},                       // the spent link is not live; three sessions
		{a, t0.Add(2 * time.Minute), 1, 3},  // one link expired
		{a, t0.Add(11 * time.Minute), 1, 1}, // two sessions idle
		{a, t0.Add(2 * time.Hour), 0, 0},    // all over
		{b, t0, 1, 0},                       // other name
		{mustName(t, "c.example.test"), t0, 0, 0},
	}
	for i, c := range cases {
		l, ses := s.Counts(c.n, c.now)
		if l != c.l || ses != c.ses {
			t.Errorf("case %d: %d %d, want %d %d", i, l, ses, c.l, c.ses)
		}
	}
}

func TestSessionCookie(t *testing.T) {
	v := secret('v')
	w := secret('w')
	c := CookieName + "=" + v
	for _, tc := range []struct {
		name  string
		lines []string
		want  string
		ok    bool
	}{
		// Proves SPEC §6: exactly one cookie of the exact name gives its value.
		{"one", []string{c}, v, true},
		{"beside others", []string{"a=1; " + c + "; b=2"}, v, true},
		{"others on other lines", []string{"a=1", c, "b=2"}, v, true},
		// Proves SPEC §6: none is no session.
		{"none", []string{"a=1"}, "", false},
		{"no lines", nil, "", false},
		{"empty line", []string{""}, "", false},
		// Proves SPEC §6: two or more, in one line or several, is no session.
		{"two in a line", []string{c + "; " + CookieName + "=" + w}, "", false},
		{"two lines", []string{c, CookieName + "=" + w}, "", false},
		{"same twice", []string{c, c}, "", false},
		// Proves SPEC §6: the name is matched exactly, and a near name is not a second.
		{"lower case", []string{"__host-portalgun.session=" + w}, "", false},
		{"lower case beside", []string{"__host-portalgun.session=" + w + "; " + c}, v, true},
		{"longer", []string{CookieName + "x=" + w + "; " + c}, v, true},
		{"longer alone", []string{CookieName + "x=" + w}, "", false},
		{"shorter beside", []string{"__Host-portalgun.sessio=" + w + "; " + c}, v, true},
		// Proves SPEC §6: every other cookie passes as it came, so the form of another cookie cannot end a session.
		{"beside odd cookies", []string{"garbage; x=\"a\\\"b\"; y=\xc3\xa9; =z; " + c + "; ;", "w"}, v, true},
		// Proves SPEC §6: two are no session, whatever stands between them.
		{"two around odd cookies", []string{c + "; garbage; y=\xc3\xa9", "x=\"; " + CookieName + "=" + w}, "", false},
	} {
		got, ok := SessionCookie(tc.lines)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: %q %v", tc.name, got, ok)
		}
	}
}

// Proves SPEC §6: what is saved is a store that behaves the same, and in a
// form that holds no secret.
func TestEncodeDecodeRoundTrip(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	r := newRand()
	s := NewStore()
	o := Options{TTL: time.Hour, Uses: 2, Session: time.Hour, Idle: 10 * time.Minute, Payload: "hello \"q\" \\ {}"}
	tokA, _, _ := s.NewLink(a, testEntry, o, t0, r)
	tokB, _, _ := s.NewLink(b, testEntry, DefaultOptions(), t0, r)
	sess, cookie, _, _ := s.Confirm(a, tokA, t0, r)
	s.Touch(sess.ID, t0.Add(time.Minute))
	enc, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{tokA.Reveal(), tokB.Reveal(), cookie} {
		if bytes.Contains(enc, []byte(secret)) {
			t.Error("Encode holds a secret")
		}
	}
	d, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if got := encodeOf(t, d); got != string(enc) {
		t.Errorf("re-encode differs:\n%s\n%s", got, enc)
	}
	if _, u := d.Check(a, tokA, t0); u != Usable {
		t.Errorf("old token: %v", u)
	}
	if _, u := d.Check(b, tokB, t0); u != Usable {
		t.Errorf("old token B: %v", u)
	}
	got, ok := d.Lookup(a, cookie, t0.Add(2*time.Minute))
	if !ok || got != sess.withLast(t0.Add(time.Minute)) {
		t.Errorf("old cookie: %+v %v", got, ok)
	}
	if _, ok := d.Lookup(a, cookie, t0.Add(12*time.Minute)); ok {
		t.Error("idle rule lost in the round trip")
	}
	// Proves SPEC §6: Encode is deterministic, a clone's too.
	for i := 0; i < 5; i++ {
		if encodeOf(t, s) != string(enc) || encodeOf(t, s.Clone()) != string(enc) {
			t.Fatal("Encode is not deterministic")
		}
	}
	// An empty store round-trips.
	e := encodeOf(t, NewStore())
	if d, err := Decode([]byte(e)); err != nil || encodeOf(t, d) != e {
		t.Errorf("empty: %v", err)
	}
}

func (s Session) withLast(t time.Time) Session { s.Last = t; return s }

// Proves SPEC §6: links are saved in ascending order of ID.
func TestEncodeOrder(t *testing.T) {
	a := mustName(t, "a.example.test")
	r := newRand()
	s := NewStore()
	var ids []string
	for i := 0; i < 20; i++ {
		_, l, err := s.NewLink(a, testEntry, DefaultOptions(), t0, r)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, string(l.ID))
	}
	enc := encodeOf(t, s)
	pos := map[string]int{}
	for _, id := range ids {
		pos[id] = strings.Index(enc, id)
		if pos[id] < 0 {
			t.Fatal("id missing")
		}
	}
	for _, x := range ids {
		for _, y := range ids {
			if x < y && pos[x] > pos[y] {
				t.Fatalf("%s saved after %s", x, y)
			}
		}
	}
}

// goodState returns a valid saved state to damage.
func goodState(t testing.TB) (string, string) {
	a := mustName(t, "a.example.test")
	r := newRand()
	s := NewStore()
	o := DefaultOptions()
	o.Uses = 2
	tok, _, _ := s.NewLink(a, testEntry, o, t0, r)
	_, _, _, _ = s.Confirm(a, tok, t0, r)
	return encodeOf(t, s), tok.Reveal()
}

func TestDecodeRefuses(t *testing.T) {
	good, _ := goodState(t)
	if _, err := Decode([]byte(good)); err != nil {
		t.Fatalf("good state refused: %v", err)
	}
	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)
	id1, id2 := strings.Repeat("1", 32), strings.Repeat("2", 32)
	const entry = `"entry":{"generation":1,"account":"svc","uid":1001}`
	link := func(id, hash, name string, uses, sess, idle int64) string {
		return fmt.Sprintf(`{"id":%q,"hash":%q,"name":%q,`+entry+`,"payload":"","made":1,"expires":2,"uses_left":%d,"session_ns":%d,"idle_ns":%d}`,
			id, hash, name, uses, sess, idle)
	}
	session := func(id, link, hash, name string, idle int64) string {
		return fmt.Sprintf(`{"id":%q,"link":%q,"hash":%q,"name":%q,`+entry+`,"payload":"","made":1,"expires":2,"last":1,"idle_ns":%d}`,
			id, link, hash, name, idle)
	}
	doc := func(links, sessions string) string {
		return `{"version":1,"links":[` + links + `],"sessions":[` + sessions + `]}`
	}
	okLink := link(id1, hashA, "a.example.test", 1, 5, 5)
	if _, err := Decode([]byte(doc(okLink, session(id2, id1, hashB, "a.example.test", 5)))); err != nil {
		t.Fatalf("hand-made state refused: %v", err)
	}
	// Proves SPEC §6: a session may outlive its link.
	if _, err := Decode([]byte(doc("", session(id2, id1, hashB, "a.example.test", 5)))); err != nil {
		t.Errorf("session without link refused: %v", err)
	}
	for _, c := range []struct{ name, in string }{
		// Proves SPEC §6: saved state over MaxState bytes is refused.
		{"too big", good[:len(good)-1] + strings.Repeat(" ", MaxState) + "}"},
		// Proves SPEC §6: an unknown field is refused.
		{"unknown field", strings.Replace(good, `"version":1`, `"version":1,"extra":1`, 1)},
		{"unknown link field", strings.Replace(doc(okLink, ""), `"payload"`, `"x":1,"payload"`, 1)},
		// Proves SPEC §6: nothing may follow the value.
		{"trailing bytes", good + "x"},
		{"trailing value", good + good},
		{"trailing newline is still bytes", good + "\n{}"},
		// Proves SPEC §6: an ID is 32 lower-case hexadecimal digits.
		{"bad id", doc(link(strings.Repeat("A", 32), hashA, "a.example.test", 1, 5, 5), "")},
		{"short id", doc(link("abc", hashA, "a.example.test", 1, 5, 5), "")},
		{"bad session id", doc("", session("zz", id1, hashB, "a.example.test", 5))},
		{"bad session link id", doc("", session(id2, "zz", hashB, "a.example.test", 5))},
		// Proves SPEC §6: no ID twice.
		{"duplicate link id", doc(okLink+","+link(id1, hashB, "a.example.test", 1, 5, 5), "")},
		{"duplicate session id", doc("", session(id2, id1, hashA, "a.example.test", 5)+","+session(id2, id1, hashB, "a.example.test", 5))},
		// Proves SPEC §6: no hash twice.
		{"duplicate link hash", doc(okLink+","+link(id2, hashA, "a.example.test", 1, 5, 5), "")},
		{"duplicate session hash", doc("", session(id1, id1, hashA, "a.example.test", 5)+","+session(id2, id1, hashA, "a.example.test", 5))},
		{"bad hash", doc(link(id1, "abc", "a.example.test", 1, 5, 5), "")},
		{"upper-case hash", doc(link(id1, strings.Repeat("A", 64), "a.example.test", 1, 5, 5), "")},
		// Proves SPEC §6: a name that names.Parse refuses is refused.
		{"bad name", doc(link(id1, hashA, "NOT A NAME", 1, 5, 5), "")},
		{"empty name", doc(link(id1, hashA, "", 1, 5, 5), "")},
		{"bad session name", doc("", session(id2, id1, hashB, "..", 5))},
		// Proves SPEC §6: negative durations and uses are refused.
		{"negative uses", doc(link(id1, hashA, "a.example.test", -1, 5, 5), "")},
		{"negative session", doc(link(id1, hashA, "a.example.test", 1, -5, 5), "")},
		{"negative idle", doc(link(id1, hashA, "a.example.test", 1, 5, -5), "")},
		{"zero idle", doc(link(id1, hashA, "a.example.test", 1, 5, 0), "")},
		{"negative session idle", doc("", session(id2, id1, hashB, "a.example.test", -5))},
		// Proves SPEC §6: saved state the rules could not have made is refused.
		{"uses above the limit", doc(link(id1, hashA, "a.example.test", MaxUses+1, 5, 5), "")},
		{"link payload with a newline", doc(strings.Replace(okLink, `"payload":""`, `"payload":"a\nb"`, 1), "")},
		{"link payload not ASCII", doc(strings.Replace(okLink, `"payload":""`, `"payload":"hé"`, 1), "")},
		{"link payload leading space", doc(strings.Replace(okLink, `"payload":""`, `"payload":" a"`, 1), "")},
		{"link payload too long", doc(strings.Replace(okLink, `"payload":""`, `"payload":"`+strings.Repeat("a", MaxPayload+1)+`"`, 1), "")},
		{"session payload with DEL", doc("", strings.Replace(session(id2, id1, hashB, "a.example.test", 5), `"payload":""`, `"payload":"a\u007f"`, 1))},
		// Proves SPEC §6: a link saved without the entry it was made under (a file from before links recorded it) is refused.
		{"link without entry", doc(strings.Replace(okLink, entry+",", "", 1), "")},
		// Proves SPEC §6: a session saved without its entry is refused.
		{"session without entry", doc("", strings.Replace(session(id2, id1, hashB, "a.example.test", 5), entry+",", "", 1))},
		// Proves SPEC §6: a null entry is refused.
		{"null entry", doc(strings.Replace(okLink, entry, `"entry":null`, 1), "")},
		// Proves SPEC §6: an entry of generation 0, which no link entry has, is refused.
		{"generation 0", doc(strings.Replace(okLink, `"generation":1`, `"generation":0`, 1), "")},
		// Proves SPEC §6: an entry with a number and no account name is refused.
		{"number without account", doc(strings.Replace(okLink, `"account":"svc"`, `"account":""`, 1), "")},
		// Proves SPEC §6: an account name outside the grant's pattern is refused.
		{"bad account name", doc(strings.Replace(okLink, `"account":"svc"`, `"account":"Svc"`, 1), "")},
		{"unknown entry field", doc(strings.Replace(okLink, `"uid":1001`, `"uid":1001,"x":1`, 1), "")},
		// Proves SPEC §6: an unknown version is refused.
		{"version 0", `{"version":0,"links":[],"sessions":[]}`},
		{"version 2", `{"version":2,"links":[],"sessions":[]}`},
		{"no version", `{"links":[],"sessions":[]}`},
		{"not json", "nonsense"},
		{"empty", ""},
		{"null", "null"},
	} {
		s, err := Decode([]byte(c.in))
		if !errors.Is(err, ErrState) || s != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		// Proves SPEC §6: the error never repeats the input.
		if len(c.in) < 1000 && c.in != "" && strings.Contains(err.Error(), c.in) {
			t.Errorf("%s: error repeats input", c.name)
		}
	}
	if _, err := Decode(nil); !errors.Is(err, ErrState) {
		t.Errorf("nil: %v", err)
	}
	if _, err := Decode(bytes.Repeat([]byte{' '}, MaxState+1)); !errors.Is(err, ErrState) {
		t.Errorf("max+1: %v", err)
	}
	if strings.Contains(ErrState.Error(), "{") {
		t.Error("ErrState text")
	}
}

// Proves SPEC §6: blue changes a copy, so a change to a clone leaves the
// original as it was.
func TestClone(t *testing.T) {
	a := mustName(t, "a.example.test")
	o := DefaultOptions()
	o.Uses = 2
	s, tok, _, r := newStoreWith(t, a, o)
	sess, cookie, _, _ := s.Confirm(a, tok, t0, r)
	before := encodeOf(t, s)
	for name, f := range map[string]func(c *Store){
		"new link": func(c *Store) {
			if _, _, err := c.NewLink(a, testEntry, DefaultOptions(), t0, r); err != nil {
				t.Fatal(err)
			}
		},
		"confirm": func(c *Store) {
			if _, _, u, err := c.Confirm(a, tok, t0, r); u != Usable || err != nil {
				t.Fatal(u, err)
			}
		},
		"touch": func(c *Store) { c.Touch(sess.ID, t0.Add(time.Minute)) },
	} {
		c := s.Clone()
		if encodeOf(t, c) != before {
			t.Fatalf("%s: clone differs", name)
		}
		f(c)
		if encodeOf(t, c) == before {
			t.Errorf("%s: change did not show in the clone", name)
		}
		if encodeOf(t, s) != before {
			t.Errorf("%s: original changed", name)
		}
	}
	if _, ok := s.Lookup(a, cookie, t0); !ok {
		t.Error("original lost its session")
	}
}

func TestStringsHoldNoSecret(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, tok, l, r := newStoreWith(t, a, DefaultOptions())
	sess, cookie, _, _ := s.Confirm(a, tok, t0, r)
	for _, v := range []any{l, sess, tok.Hash(), l.ID, Spent, ErrState, ErrOptions, ErrRandom} {
		out := fmt.Sprintf("%v %+v %s", v, v, v)
		if strings.Contains(out, tok.Reveal()) || strings.Contains(out, cookie) {
			t.Errorf("%T prints a secret", v)
		}
	}
}

// Proves SPEC §6: a link is made only under an entry a link name could
// have, and its sessions carry its entry.
func TestLinkEntry(t *testing.T) {
	a := mustName(t, "a.example.test")
	for _, e := range []Entry{
		{},
		{Generation: 0, Account: "svc", UID: 1001},
		{Generation: 1, Account: "", UID: 1001},
		{Generation: 1, Account: "Svc", UID: 1001},
		{Generation: 1, Account: "-svc", UID: 1001},
		{Generation: 1, Account: strings.Repeat("a", 33), UID: 1001},
	} {
		if _, _, err := NewStore().NewLink(a, e, DefaultOptions(), t0, newRand()); !errors.Is(err, ErrOptions) {
			t.Errorf("%+v: %v", e, err)
		}
	}
	for _, e := range []Entry{testEntry, {Generation: 7}, {Generation: 1, Account: "_a-9", UID: 0}} {
		s := NewStore()
		o := DefaultOptions()
		o.Uses = 2
		tok, l, err := s.NewLink(a, e, o, t0, newRand())
		if err != nil || l.Entry != e {
			t.Fatalf("%+v: %v %+v", e, err, l.Entry)
		}
		sess, _, _, err := s.Confirm(a, tok, t0, newRand())
		if err != nil || sess.Entry != e {
			t.Fatalf("%+v: the session's entry %+v", e, sess.Entry)
		}
		d, err := Decode([]byte(encodeOf(t, s)))
		if err != nil {
			t.Fatal(err)
		}
		if l, u := d.Check(a, tok, t0); u != Usable || l.Entry != e {
			t.Fatalf("%+v: saved and read again: %v %+v", e, u, l.Entry)
		}
	}
}

// Proves SPEC §6 ("a change to the name ends its links"): EndOthers ends
// every link and session whose name is not in the table of current
// entries, or whose entry differs from the table's in generation, account
// name or number, keeps those whose entry is the table's, and names the
// names it ended something of.
func TestEndOthers(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	e := testEntry
	for _, c := range []struct {
		name    string
		current map[names.Name]Entry
		ends    bool
	}{
		// Proves SPEC §6: the same entry keeps a name's links.
		{"same entry", map[names.Name]Entry{a: e, b: e}, false},
		// Proves SPEC §6: a raised generation ends them.
		{"generation", map[names.Name]Entry{a: {Generation: 2, Account: "svc", UID: 1001}}, true},
		// Proves SPEC §6: a lower generation ends them too.
		{"generation lower", map[names.Name]Entry{a: {Generation: 0, Account: "svc", UID: 1001}}, true},
		// Proves SPEC §6: another account name ends them.
		{"account name", map[names.Name]Entry{a: {Generation: 1, Account: "other", UID: 1001}}, true},
		// Proves SPEC §6: another account number ends them.
		{"account number", map[names.Name]Entry{a: {Generation: 1, Account: "svc", UID: 1002}}, true},
		// Proves SPEC §6: an account removed ends them.
		{"account removed", map[names.Name]Entry{a: {Generation: 1}}, true},
		// Proves SPEC §6: a name not in the table loses its links.
		{"name gone", map[names.Name]Entry{b: e}, true},
		// Proves SPEC §6: no table at all ends everything.
		{"no table", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := NewStore()
			r := newRand()
			o := DefaultOptions()
			o.Uses = 2
			tok, _, _ := s.NewLink(a, e, o, t0, r)
			sess, cookie, _, _ := s.Confirm(a, tok, t0, r)
			// b's link, under b's entry, is kept whenever b is in the table
			// with it, and the test's tables never hold b with another.
			btok, _, _ := s.NewLink(b, e, DefaultOptions(), t0, r)
			ended, gone := s.EndOthers(c.current)
			found := slices.Contains(gone, a)
			_, lu := s.Check(a, tok, t0)
			_, live := s.Lookup(a, cookie, t0)
			if c.ends {
				if !found || lu != Unknown || live || len(ended) != 1 || ended[0] != sess.ID {
					t.Fatalf("not ended: found %v link %v session %v ended %v", found, lu, live, ended)
				}
			} else if found || lu != Usable || !live || len(ended) != 0 {
				t.Fatalf("ended: found %v link %v session %v ended %v", found, lu, live, ended)
			}
			_, bu := s.Check(b, btok, t0)
			if _, inTable := c.current[b]; inTable != (bu == Usable) {
				t.Fatalf("b's link: %v", bu)
			}
		})
	}
}

// Proves SPEC §6: Holds says whether a link of that hash is held with a use
// left: not once spent, revoked, or for a hash no link has.
func TestHolds(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, tok, l, r := newStoreWith(t, a, DefaultOptions())
	if !s.Holds(tok.Hash()) || s.Holds(hashOf(secret('x'))) {
		t.Fatal("Holds of a new link, or of no link")
	}
	if _, _, _, err := s.Confirm(a, tok, t0, r); err != nil {
		t.Fatal(err)
	}
	if s.Holds(tok.Hash()) {
		t.Fatal("Holds of a spent link")
	}
	tok2, l2, _ := s.NewLink(a, testEntry, DefaultOptions(), t0, r)
	s.Revoke(a, l2.ID)
	if s.Holds(tok2.Hash()) || l.ID == l2.ID {
		t.Fatal("Holds of a revoked link")
	}
}
