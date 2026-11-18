package link

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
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

// at is t0 plus n seconds.
func at(n int) time.Time { return t0.Add(time.Duration(n) * time.Second) }

// placeA is where the tests' link names lead.
var placeA = Place{Access: grant.AccessRestricted, Port: 8080}

// listed is a link as a grant would list it: first listed by grant 5,
// expiring an hour after t0, with uses, sessions of ten minutes and an idle
// time of a minute.
func listed(id string, uses int) *Listed {
	return &Listed{ID: ID(id), Since: 5, Expires: at(3600).Unix(), Uses: uses,
		Session: 10 * time.Minute, Idle: time.Minute, Payload: "p", Place: placeA}
}

// window is the window of a grant whose credentials end two hours after t0.
var window = Window{LinksFrom: 0, CredentialsUntil: at(7200).Unix()}

func hexN(n int) string { return fmt.Sprintf("%032x", n) }

func token(t testing.TB, c byte) Token {
	t.Helper()
	tok, ok := TokenFromQuery("t=" + secret(c))
	if !ok {
		t.Fatal("not a token")
	}
	return tok
}

func encodeOf(t testing.TB, s *Store) []byte {
	t.Helper()
	b, err := s.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return b
}

func decodeOf(t testing.TB, b []byte) *Store {
	t.Helper()
	s, err := Decode(b)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	return s
}

func confirm(t testing.TB, s *Store, name names.Name, tok Token, l *Listed, now time.Time, r io.Reader) (Session, string) {
	t.Helper()
	sess, cookie, u, err := s.Confirm(name, tok, l, window, now, r)
	if err != nil || u != Usable {
		t.Fatalf("Confirm: %v %v", u, err)
	}
	return sess, cookie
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

// Proves SPEC §6 ("Proposed for phase N"): a link's hash is SHA-256 of
// "portalgun/link", a zero byte and the token's 43 characters, so that it is
// never the plain hash nor a key's; it is spelled in base64url and read back
// only in that one spelling.
func TestTokenHashTagged(t *testing.T) {
	tok := token(t, 'a')
	h := tok.Hash()
	if h != Hash(sha256.Sum256([]byte("portalgun/link\x00"+secret('a')))) {
		t.Fatal("hash is not tagged with portalgun/link")
	}
	if h == Hash(sha256.Sum256([]byte(secret('a')))) || h == Hash(sha256.Sum256([]byte("portalgun/key\x00"+secret('a')))) {
		t.Fatal("hash is the plain one or a key's")
	}
	if token(t, 'b').Hash() == h {
		t.Fatal("different tokens share a hash")
	}
	if back, ok := ParseHash(h.Text()); !ok || back != h || len(h.Text()) != 43 {
		t.Fatal("ParseHash does not read Text back")
	}
	for _, bad := range []string{"", h.Text() + "=", h.Text()[:42], strings.Repeat("a", 64)} {
		if _, ok := ParseHash(bad); ok {
			t.Errorf("ParseHash(%q) accepted", bad)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a token is usable for a name only
// when the grant in force lists it under that name, it was first listed at
// or after links_from, it has not expired, its uses are not all spent, the
// grant's credentials have not ended, and the grant is recorded; each
// refusal has its own word, judged in that order.
func TestCheck(t *testing.T) {
	tok := token(t, 'a')
	spent := NewStore()
	spent.spent[tok.Hash()] = spentRec{Used: 1, Until: at(3600).Unix()}
	rows := []struct {
		name  string
		store *Store
		l     *Listed
		w     Window
		now   time.Time
		want  Unusable
	}{
		{"usable", NewStore(), listed(hexN(1), 1), window, t0, Usable},
		// Proves SPEC §6 ("Proposed for phase N"): a token the grant does not list under the name is unknown.
		{"not listed", NewStore(), nil, window, t0, Unknown},
		// Proves SPEC §6 ("Proposed for phase N"): a link first listed before links_from is lost.
		{"lost", NewStore(), listed(hexN(1), 1), Window{LinksFrom: 6, CredentialsUntil: window.CredentialsUntil}, t0, Lost},
		{"since at links_from", NewStore(), listed(hexN(1), 1), Window{LinksFrom: 5, CredentialsUntil: window.CredentialsUntil}, t0, Usable},
		// Proves SPEC §6 ("Proposed for phase N"): a link is not usable at or after its expiry.
		{"at expiry", NewStore(), listed(hexN(1), 1), window, at(3600), Expired},
		{"a second before expiry", NewStore(), listed(hexN(1), 1), window, at(3599), Usable},
		// Proves SPEC §6 ("Proposed for phase N"): a link whose uses are all counted is spent.
		{"spent", spent, listed(hexN(1), 1), window, t0, Spent},
		{"one use of two left", spent, listed(hexN(1), 2), window, t0, Usable},
		// Proves SPEC §6 ("Proposed for phase N"): nothing is usable at or after credentials_until.
		{"ended", NewStore(), listed(hexN(1), 1), Window{CredentialsUntil: at(60).Unix()}, at(60), Ended},
		{"no credentials_until", NewStore(), listed(hexN(1), 1), Window{}, t0, Ended},
		// Proves SPEC §6 ("Proposed for phase N", V-6): no link is confirmed while the grant in force is not recorded.
		{"unsaved", NewStore(), listed(hexN(1), 1), Window{CredentialsUntil: window.CredentialsUntil, Unsaved: true}, t0, Unsaved},
		{"lost before expired", NewStore(), listed(hexN(1), 1), Window{LinksFrom: 9}, at(9999), Lost},
		{"spent before ended", spent, listed(hexN(1), 1), Window{}, t0, Spent},
	}
	for _, row := range rows {
		if got := row.store.Check(tok, row.l, row.w, row.now); got != row.want {
			t.Errorf("%s: %v; want %v", row.name, got, row.want)
		}
	}
}

// Proves SPEC §6: each refusal has a short fixed word.
func TestUnusableString(t *testing.T) {
	want := map[Unusable]string{Usable: "usable", NotAToken: "not-a-token", Unknown: "unknown", Lost: "lost",
		Expired: "expired", Spent: "spent", Ended: "ended", Unsaved: "unsaved", Full: "full", Unusable(99): "invalid"}
	for u, w := range want {
		if u.String() != w {
			t.Errorf("%d: %q", u, u.String())
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a one-use link confirmed once is
// spent, in the store and in what is saved and read back (a restart), and
// makes a session at the link's place with its payload.
func TestConfirmOneUse(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, r := NewStore(), newRand()
	tok, l := token(t, 'a'), listed(hexN(1), 1)
	sess, cookie := confirm(t, s, a, tok, l, t0, r)
	if sess.Link != l.ID || sess.Place != placeA || sess.Payload != "p" || !sess.Expires.Equal(t0.Add(10*time.Minute)) || !validSecret(cookie) {
		t.Fatalf("session %+v", sess)
	}
	if got := s.Check(tok, l, window, t0); got != Spent {
		t.Fatalf("after one use: %v", got)
	}
	back := decodeOf(t, encodeOf(t, s))
	if got := back.Check(tok, l, window, t0); got != Spent {
		t.Fatalf("after a restart: %v", got)
	}
	if got, ok := back.Lookup(a, cookie, t0); !ok || got != sess {
		t.Fatalf("session not read back: %+v %v", got, ok)
	}
	if _, _, u, _ := back.Confirm(a, tok, l, window, t0, r); u != Spent {
		t.Fatalf("confirm after a restart: %v", u)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a link of three uses makes three
// sessions and then is spent.
func TestConfirmThreeUses(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, r := NewStore(), newRand()
	tok, l := token(t, 'a'), listed(hexN(1), 3)
	for i := range 3 {
		confirm(t, s, a, tok, l, at(i), r)
		if s.Used(tok.Hash()) != i+1 {
			t.Fatalf("used %d after %d", s.Used(tok.Hash()), i+1)
		}
	}
	if s.Check(tok, l, window, at(3)) != Spent || s.Live(a, at(3)) != 3 {
		t.Fatal("not spent after three")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): the same hash listed again with
// other fields (another identifier, expiry, session, payload) is not a new
// link: its uses stay counted.
func TestRelistedNotReset(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, r := NewStore(), newRand()
	tok := token(t, 'a')
	confirm(t, s, a, tok, listed(hexN(1), 1), t0, r)
	again := &Listed{ID: ID(hexN(2)), Since: 9, Expires: at(5000).Unix(), Uses: 1, Session: time.Hour, Idle: time.Hour, Payload: "other", Place: placeA}
	if got := s.Check(tok, again, window, t0); got != Spent {
		t.Fatalf("listed again: %v", got)
	}
	// The record is kept until the later expiry it is listed with, past
	// its first one.
	s.Prune(at(3600), map[Hash]int64{tok.Hash(): again.Expires})
	if got := s.Check(tok, again, window, at(3600)); got != Spent {
		t.Fatalf("listed again, after the first expiry: %v", got)
	}
	s.Prune(at(5000), map[Hash]int64{tok.Hash(): again.Expires})
	if s.Used(tok.Hash()) != 0 {
		t.Fatal("record kept past the latest expiry")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a record of spent uses is kept
// until blue's time reaches the link's expiry, whether or not the grant
// still lists the link, and then removed.
func TestPruneSpent(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, r := NewStore(), newRand()
	tok := token(t, 'a')
	confirm(t, s, a, tok, listed(hexN(1), 1), t0, r)
	s.Prune(at(3599), nil)
	if s.Used(tok.Hash()) != 1 {
		t.Fatal("record removed before its expiry")
	}
	s.Prune(at(3600), nil)
	if s.Used(tok.Hash()) != 0 {
		t.Fatal("record kept at its expiry")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): blue keeps at most 4096 records;
// a confirmation that needs one more is refused as full, and counts nothing,
// while a link that has a record is still confirmed.
func TestConfirmFull(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, r := NewStore(), newRand()
	tok := token(t, 'a')
	confirm(t, s, a, tok, listed(hexN(1), 2), t0, r)
	for i := 1; i < MaxSpent; i++ {
		s.spent[Hash(sha256.Sum256([]byte{byte(i), byte(i >> 8)}))] = spentRec{Used: 1, Until: at(3600).Unix()}
	}
	other := token(t, 'b')
	if _, _, u, err := s.Confirm(a, other, listed(hexN(2), 1), window, t0, r); u != Full || err != nil {
		t.Fatalf("one more: %v %v", u, err)
	}
	if s.Used(other.Hash()) != 0 || len(s.spent) != MaxSpent {
		t.Fatal("a full confirmation counted")
	}
	confirm(t, s, a, tok, listed(hexN(1), 2), t0, r)
}

// Proves SPEC §6: a name with 1024 live sessions gets no more, and nothing
// is counted.
func TestConfirmSessionsFull(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	s, r := NewStore(), newRand()
	for i := range MaxSessions {
		s.sessions[Hash(sha256.Sum256([]byte{byte(i), byte(i >> 8)}))] = sessionRec{
			Session: Session{ID: ID(hexN(1000 + i)), Link: ID(hexN(1)), Name: a, Place: placeA, Expires: at(600), Last: t0}, Idle: time.Minute}
	}
	tok := token(t, 'a')
	if _, _, u, err := s.Confirm(a, tok, listed(hexN(2), 1), window, t0, r); u != Usable || !errors.Is(err, ErrSessionsFull) {
		t.Fatalf("%v %v", u, err)
	}
	if s.Used(tok.Hash()) != 0 {
		t.Fatal("use counted")
	}
	confirm(t, s, b, tok, listed(hexN(2), 1), t0, r)
	// Sessions no longer live do not count.
	if s.Live(a, at(61)) != 0 {
		t.Fatal("idle sessions counted live")
	}
}

// Proves SPEC §6: a source of random bytes that fails makes no session and
// counts no use.
func TestConfirmRandomFails(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, tok := NewStore(), token(t, 'a')
	if _, _, u, err := s.Confirm(a, tok, listed(hexN(1), 1), window, t0, iotest.ErrReader(io.EOF)); u != Usable || !errors.Is(err, ErrRandom) {
		t.Fatalf("%v %v", u, err)
	}
	if s.Used(tok.Hash()) != 0 || len(s.sessions) != 0 {
		t.Fatal("something changed")
	}
}

// Proves SPEC §6: a session is found by its cookie on its own name only,
// while it is live: before its expiry and less than its idle time after its
// last use, which Touch moves on.
func TestLookupAndTouch(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	s, r := NewStore(), newRand()
	sess, cookie := confirm(t, s, a, token(t, 'a'), listed(hexN(1), 1), t0, r)
	if _, ok := s.Lookup(b, cookie, t0); ok {
		t.Fatal("found on another name")
	}
	if _, ok := s.Lookup(a, secret('z'), t0); ok {
		t.Fatal("found by another cookie")
	}
	if _, ok := s.Lookup(a, cookie+"x", t0); ok {
		t.Fatal("found by a cookie that is not 43 characters")
	}
	if _, ok := s.Lookup(a, cookie, at(60)); ok {
		t.Fatal("found after its idle time")
	}
	if !s.Touch(sess.ID, at(59)) || s.Touch(ID(hexN(9)), t0) {
		t.Fatal("Touch")
	}
	if _, ok := s.Lookup(a, cookie, at(118)); !ok {
		t.Fatal("not found after a touch")
	}
	s.Touch(sess.ID, at(30))
	if _, ok := s.Lookup(a, cookie, at(118)); !ok {
		t.Fatal("an earlier touch moved its last use back")
	}
	for i := 1; i <= 9; i++ {
		s.Touch(sess.ID, at(59*i))
	}
	if _, ok := s.Lookup(a, cookie, at(600)); ok {
		t.Fatal("found at its expiry")
	}
	if !s.End(sess.ID) || s.End(sess.ID) {
		t.Fatal("End")
	}
	if _, ok := s.Lookup(a, cookie, at(1)); ok {
		t.Fatal("found after End")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a grant accepted ends every
// session whose name it no longer serves as a link name, whose name leads
// elsewhere (another access, port or socket), or whose link it no longer
// lists under the name; it keeps the others, and never forgets a use.
func TestEndOthers(t *testing.T) {
	a := mustName(t, "a.example.test")
	keep := Served{Place: placeA, Links: map[ID]bool{ID(hexN(1)): true}}
	rows := []struct {
		name string
		cur  map[names.Name]Served
		ends bool
	}{
		{"same", map[names.Name]Served{a: keep}, false},
		{"name gone", map[names.Name]Served{}, true},
		{"link not listed", map[names.Name]Served{a: {Place: placeA, Links: map[ID]bool{ID(hexN(2)): true}}}, true},
		{"access changed", map[names.Name]Served{a: {Place: Place{Access: grant.AccessOpen, Port: 8080}, Links: keep.Links}}, true},
		{"port changed", map[names.Name]Served{a: {Place: Place{Access: grant.AccessRestricted, Port: 8081}, Links: keep.Links}}, true},
		{"socket in place of port", map[names.Name]Served{a: {Place: Place{Access: grant.AccessRestricted, Socket: "/run/a/a.sock"}, Links: keep.Links}}, true},
	}
	for _, row := range rows {
		s, r := NewStore(), newRand()
		tok := token(t, 'a')
		sess, _ := confirm(t, s, a, tok, listed(hexN(1), 1), t0, r)
		ended := s.EndOthers(row.cur)
		if row.ends != (len(ended) == 1 && ended[0] == sess.ID) || row.ends == (s.Live(a, t0) == 1) {
			t.Errorf("%s: ended %v", row.name, ended)
		}
		if s.Used(tok.Hash()) != 1 {
			t.Errorf("%s: a use was forgotten", row.name)
		}
	}
}

// Proves SPEC §6: the sessions live for each link are counted for the
// report.
func TestLiveByLink(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, r := NewStore(), newRand()
	confirm(t, s, a, token(t, 'a'), listed(hexN(1), 2), t0, r)
	confirm(t, s, a, token(t, 'a'), listed(hexN(1), 2), t0, r)
	confirm(t, s, a, token(t, 'b'), listed(hexN(2), 1), at(50), r)
	got := s.LiveByLink(at(70))
	if len(got) != 1 || got[ID(hexN(2))] != 1 {
		t.Fatalf("%v", got)
	}
	if got := s.LiveByLink(at(50)); got[ID(hexN(1))] != 2 || got[ID(hexN(2))] != 1 {
		t.Fatalf("%v", got)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): what is saved is a store that
// behaves the same, in its one form (version 4, records by hash, sessions by
// identifier) that holds no token and no cookie.
func TestEncodeDecodeRoundTrip(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	s, r := NewStore(), newRand()
	ta, tb := token(t, 'a'), token(t, 'b')
	_, ca := confirm(t, s, a, ta, listed(hexN(1), 2), t0, r)
	sock := &Listed{ID: ID(hexN(2)), Since: 1, Expires: at(100).Unix(), Uses: 1, Session: time.Hour, Idle: time.Hour,
		Payload: `a "quoted" <payload> & more`, Place: Place{Access: grant.AccessRestricted, Socket: "/run/b/b.sock"}}
	_, cb := confirm(t, s, b, tb, sock, t0, r)
	data := encodeOf(t, s)
	for _, secretText := range []string{ta.Reveal(), tb.Reveal(), ca, cb} {
		if bytes.Contains(data, []byte(secretText)) {
			t.Fatal("the saved form holds a secret")
		}
	}
	if !bytes.HasPrefix(data, []byte(`{"version":4,"confirmed":2,"spent":[{"hash":"`)) || !bytes.Contains(data, []byte(`"payload":"a \"quoted\" <payload> & more"`)) {
		t.Fatalf("form: %s", data)
	}
	back := decodeOf(t, data)
	if !bytes.Equal(encodeOf(t, back), data) {
		t.Fatal("saved again differently")
	}
	for _, c := range []struct {
		n      names.Name
		cookie string
	}{{a, ca}, {b, cb}} {
		x, ok1 := s.Lookup(c.n, c.cookie, t0)
		y, ok2 := back.Lookup(c.n, c.cookie, t0)
		if !ok1 || !ok2 || x != y {
			t.Fatalf("session differs: %+v %+v", x, y)
		}
	}
	if back.Used(ta.Hash()) != 1 || back.Used(tb.Hash()) != 1 {
		t.Fatal("uses differ")
	}
	empty := encodeOf(t, NewStore())
	if string(empty) != `{"version":4,"spent":[],"sessions":[]}` {
		t.Fatalf("empty store: %s", empty)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): the links file carries the serial
// below which blue refuses links, which only goes up, and the count of uses
// it has recorded, which each use raises and a record begun anew carries on
// from; both outlive a save and a clone.
func TestStoreCarriesLinksFromAndCount(t *testing.T) {
	s, r := NewStore(), newRand()
	s.RaiseLinksFrom(7)
	s.RaiseLinksFrom(3)
	s.RaiseConfirmed(5)
	s.RaiseConfirmed(2)
	if s.LinksFrom() != 7 || s.Confirmed() != 5 {
		t.Fatalf("raised: %d %d", s.LinksFrom(), s.Confirmed())
	}
	confirm(t, s, mustName(t, "a.example.test"), token(t, 'a'), listed(hexN(1), 2), t0, r)
	if s.Confirmed() != 6 {
		t.Fatalf("a use counted: %d", s.Confirmed())
	}
	data := encodeOf(t, s)
	if !bytes.HasPrefix(data, []byte(`{"version":4,"links_from":7,"confirmed":6,"spent":[`)) {
		t.Fatalf("form: %s", data)
	}
	back := decodeOf(t, data)
	if back.LinksFrom() != 7 || back.Confirmed() != 6 {
		t.Fatalf("read back: %d %d", back.LinksFrom(), back.Confirmed())
	}
	if c := back.Clone(); c.LinksFrom() != 7 || c.Confirmed() != 6 {
		t.Fatalf("cloned: %d %d", c.LinksFrom(), c.Confirmed())
	}
}

// goodState is a saved store with one record and one session, and the
// session's cookie.
func goodState(t testing.TB) (string, string) {
	t.Helper()
	s, r := NewStore(), newRand()
	_, cookie := confirm(t, s, mustName(t, "a.example.test"), token(t, 'a'), listed(hexN(1), 1), t0, r)
	return string(encodeOf(t, s)), cookie
}

// Proves SPEC §6 ("Proposed for phase N"): the links file is read only in
// its one form; anything else is refused whole, with an error that holds no input.
func TestDecodeRefuses(t *testing.T) {
	good, _ := goodState(t)
	if _, err := Decode([]byte(good)); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name string
		in   string
		want error
	}{
		// Proves SPEC §6 ("Proposed for phase O"): only the links file's version 4 is read; a file of another version is not valid, as any other.
		{"version 1", `{"version":1,"links":[],"sessions":[]}`, ErrState},
		{"version 2", `{"version":2}`, ErrState},
		{"version 3", strings.Replace(good, `"version":4`, `"version":3`, 1), ErrState},
		{"version 5", strings.Replace(good, `"version":4`, `"version":5`, 1), ErrState},
		{"no version", `{"spent":[],"sessions":[]}`, ErrState},
		{"version 0", `{"version":0,"spent":[],"sessions":[]}`, ErrState},
		{"null", `null`, ErrState},
		{"empty", ``, ErrState},
		{"not json", `{{`, ErrState},
		{"spent null", `{"version":4,"spent":null,"sessions":[]}`, ErrState},
		{"sessions missing", `{"version":4,"spent":[]}`, ErrState},
		{"unknown field", strings.Replace(good, `"sessions":[`, `"x":1,"sessions":[`, 1), ErrState},
		{"trailing", good + " ", ErrState},
		{"trailing value", good + "{}", ErrState},
		{"used 0", strings.Replace(good, `"used":1`, `"used":0`, 1), ErrState},
		{"used 11", strings.Replace(good, `"used":1`, `"used":11`, 1), ErrState},
		{"until 0", strings.Replace(good, `"until":`+fmt.Sprint(at(3600).Unix()), `"until":0`, 1), ErrState},
		{"spaced", strings.Replace(good, `"version":4,`, `"version": 3,`, 1), ErrState},
		{"payload escaped", strings.Replace(good, `"payload":"p"`, `"payload":"`+"\\"+`u0070"`, 1), ErrState},
		{"payload control", strings.Replace(good, `"payload":"p"`, `"payload":"p\u0001"`, 1), ErrState},
		{"access open", strings.Replace(good, `"access":"restricted"`, `"access":"open"`, 1), ErrState},
		{"old access word", strings.Replace(good, `"access":"restricted"`, `"access":"link"`, 1), ErrState},
		{"old field mode", strings.Replace(good, `"access":"restricted"`, `"mode":"link"`, 1), ErrState},
		{"no destination", strings.Replace(good, `"port":8080,`, ``, 1), ErrState},
		{"port and socket", strings.Replace(good, `"port":8080,`, `"port":8080,"socket":"/a/b",`, 1), ErrState},
		{"socket not plain", strings.Replace(good, `"port":8080,`, `"socket":"/a/../b",`, 1), ErrState},
		{"idle 0", strings.Replace(good, `"idle":60`, `"idle":0`, 1), ErrState},
		{"name upper", strings.Replace(good, `"name":"a.example.test"`, `"name":"A.example.test"`, 1), ErrState},
		{"id short", strings.Replace(good, `"link":"`+hexN(1)+`"`, `"link":"abc"`, 1), ErrState},
		{"hash hex", strings.Replace(good, `"spent":[{"hash":"`, `"spent":[{"hash":"00`, 1), ErrState},
		{"links_from negative", strings.Replace(good, `"version":4,`, `"version":4,"links_from":-1,`, 1), ErrState},
		{"links_from 0 written", strings.Replace(good, `"version":4,`, `"version":4,"links_from":0,`, 1), ErrState},
		{"confirmed negative", strings.Replace(good, `"confirmed":1,`, `"confirmed":-1,`, 1), ErrState},
		{"confirmed after spent", strings.Replace(strings.Replace(good, `"confirmed":1,`, ``, 1), `"sessions":[`, `"confirmed":1,"sessions":[`, 1), ErrState},
	}
	for _, row := range rows {
		_, err := Decode([]byte(row.in))
		if !errors.Is(err, row.want) {
			t.Errorf("%s: %v; want %v", row.name, err, row.want)
		}
	}
	// Two records of one hash, and out of order.
	s := decodeOf(t, []byte(good))
	h1, h2 := token(t, 'x').Hash(), token(t, 'y').Hash()
	s.spent[h1] = spentRec{Used: 1, Until: 9}
	s.spent[h2] = spentRec{Used: 1, Until: 9}
	two := string(encodeOf(t, s))
	i := strings.Index(two, `{"hash":"`)
	j := strings.Index(two[i+1:], `{"hash":"`) + i + 1
	k := strings.Index(two[j+1:], `{"hash":"`) + j + 1
	swapped := two[:i] + two[j:k] + two[i:j] + two[k:]
	if _, err := Decode([]byte(swapped)); !errors.Is(err, ErrState) {
		t.Errorf("records out of order: %v", err)
	}
	dup := strings.Replace(two, h2.Text(), h1.Text(), 1)
	if _, err := Decode([]byte(dup)); !errors.Is(err, ErrState) {
		t.Errorf("a hash twice: %v", err)
	}
	if _, err := Decode(bytes.Repeat([]byte(" "), MaxState+1)); !errors.Is(err, ErrState) {
		t.Errorf("too large: %v", err)
	}
	if strings.Contains(ErrState.Error(), "a.example.test") {
		t.Fatal("an error holds input")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): whatever is done to the store,
// saved and read back between steps, a link's count of uses never goes down
// while its record must be kept, and a session is never made past the
// link's uses.
func TestUsedNeverDecreases(t *testing.T) {
	a := mustName(t, "a.example.test")
	rng := mrand.New(mrand.NewPCG(1, 2))
	r := newRand()
	toks := []Token{token(t, 'a'), token(t, 'b'), token(t, 'c')}
	s := NewStore()
	used := map[Hash]int{}
	now := t0
	for step := range 2000 {
		i := rng.IntN(len(toks))
		l := listed(hexN(i), 1+i*2)
		switch rng.IntN(5) {
		case 0, 1:
			_, _, u, err := s.Confirm(a, toks[i], l, window, now, r)
			if err == nil && u == Usable {
				used[toks[i].Hash()]++
			}
		case 2:
			s.Prune(now, map[Hash]int64{toks[i].Hash(): l.Expires})
		case 3:
			s = decodeOf(t, encodeOf(t, s))
		case 4:
			s.EndOthers(map[names.Name]Served{})
		}
		now = now.Add(time.Duration(rng.IntN(3)) * time.Second)
		for _, tok := range toks {
			h := tok.Hash()
			if now.Unix() < at(3600).Unix() && s.Used(h) != used[h] {
				t.Fatalf("step %d: used %d; counted %d", step, s.Used(h), used[h])
			}
		}
		for j, tok := range toks {
			if s.Used(tok.Hash()) > 1+j*2 {
				t.Fatalf("step %d: more uses than the link allows", step)
			}
		}
	}
}

func TestStringsHoldNoSecret(t *testing.T) {
	a := mustName(t, "a.example.test")
	s, r := NewStore(), newRand()
	tok := token(t, 'a')
	sess, cookie := confirm(t, s, a, tok, listed(hexN(1), 1), t0, r)
	for _, v := range []any{sess, tok.Hash(), tok.Hash().Text(), Spent, ErrState, ErrOptions, ErrRandom} {
		out := fmt.Sprintf("%v %+v %s", v, v, v)
		if strings.Contains(out, tok.Reveal()) || strings.Contains(out, cookie) {
			t.Errorf("%T prints a secret", v)
		}
	}
}
