package key

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func newRand() io.Reader { return mrand.NewChaCha8([32]byte{1}) }

var testEntry = Entry{Generation: 1, Account: "svc", UID: 1001, Mode: ModeKey, Dest: DestPort}

const nm = "app.example.test"

func mustNew(t testing.TB, s *Store, name string, e Entry, ttl, max time.Duration, r io.Reader) (Secret, Key) {
	t.Helper()
	sec, k, err := s.New(name, e, ttl, max, "", t0, r)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return sec, k
}

// Proves SPEC §6 ("Proposed for phase K"): a key is 32 random bytes written
// as 43 base64url characters, kept only as a hash and with no String method.
func TestSecret(t *testing.T) {
	s := NewStore()
	sec, k := mustNew(t, s, nm, testEntry, 0, 0, newRand())
	if len(sec.Reveal()) != SecretLen || !validSecret(sec.Reveal()) {
		t.Fatalf("secret %q", sec.Reveal())
	}
	if !validID(k.ID) {
		t.Fatalf("id %q", k.ID)
	}
	if strings.Contains(string(s.Encode()), sec.Reveal()) {
		t.Fatal("state holds the secret")
	}
	if h, ok := HashOf(sec.Reveal()); !ok || h != sec.Hash() {
		t.Fatal("HashOf differs from Hash")
	}
	if _, isStr := any(sec).(fmt.Stringer); isStr {
		t.Fatal("Secret has a String method")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): a candidate is a key only if it is
// exactly 43 characters of the base64url alphabet.
func TestHashOfRefusals(t *testing.T) {
	ok43 := strings.Repeat("a", SecretLen)
	for _, c := range []struct {
		name, in string
		ok       bool
	}{
		{"43", ok43, true},
		{"alphabet", strings.Repeat("-_Az09", 7) + "a", true},
		{"42", ok43[1:], false},
		{"44", ok43 + "a", false},
		{"empty", "", false},
		{"padding", ok43[1:] + "=", false},
		{"plus", ok43[1:] + "+", false},
		{"slash", ok43[1:] + "/", false},
		{"percent", ok43[1:] + "%", false},
		{"nul", ok43[1:] + "\x00", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, ok := HashOf(c.in); ok != c.ok {
				t.Fatalf("HashOf(%q) = %v", c.in, ok)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase K"): a key records the entry it was
// made under, and an entry must be valid.
func TestEntryValid(t *testing.T) {
	for _, c := range []struct {
		name string
		e    Entry
		ok   bool
	}{
		{"good", testEntry, true},
		{"link,key socket", Entry{1, "svc", 1, ModeLinkKey, DestSocket}, true},
		{"no account", Entry{1, "", 0, ModeKey, DestPort}, true},
		{"generation 0", Entry{0, "svc", 1, ModeKey, DestPort}, false},
		{"mode empty", Entry{1, "svc", 1, "", DestPort}, false},
		{"mode link", Entry{1, "svc", 1, "link", DestPort}, false},
		{"dest other", Entry{1, "svc", 1, ModeKey, "tcp"}, false},
		{"account bad", Entry{1, "9svc", 1, ModeKey, DestPort}, false},
		{"no account with uid", Entry{1, "", 5, ModeKey, DestPort}, false},
		{"uid 0", Entry{1, "svc", 0, ModeKey, DestPort}, false},
		{"uid 65534", Entry{1, "svc", 65534, ModeKey, DestPort}, false},
		{"uid 65533", Entry{1, "svc", 65533, ModeKey, DestPort}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.e.Valid() != c.ok {
				t.Fatalf("Valid = %v", !c.ok)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase K"): New refuses what a key may not
// be, and a ttl of 0 means the longest life the name carries.
func TestNew(t *testing.T) {
	s := NewStore()
	long := strings.Repeat("x", MaxPayload+1)
	for _, c := range []struct {
		name    string
		n       string
		e       Entry
		ttl, mx time.Duration
		payload string
	}{
		{"bad entry", nm, Entry{}, 0, 0, ""},
		{"bad name", "Bad Name", testEntry, 0, 0, ""},
		{"payload too long", nm, testEntry, 0, 0, long},
		{"payload control", nm, testEntry, 0, 0, "a\x01"},
		{"payload leading space", nm, testEntry, 0, 0, " a"},
		{"over max", nm, testEntry, 2 * time.Hour, time.Hour, ""},
		{"negative", nm, testEntry, -time.Second, 0, ""},
		{"fraction", nm, testEntry, time.Millisecond, 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := s.New(c.n, c.e, c.ttl, c.mx, c.payload, t0, newRand())
			if !errors.Is(err, ErrOptions) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	if len(s.keys) != 0 {
		t.Fatal("a refused key was kept")
	}
	r := newRand()
	_, k, err := s.New(nm, testEntry, 0, 0, strings.Repeat("x", MaxPayload), t0, r)
	if err != nil || k.Expires != 0 {
		t.Fatalf("no ttl, no max: %v %+v", err, k)
	}
	_, k, _ = s.New(nm, testEntry, 0, time.Hour, "p", t0, r)
	if k.Expires != t0.Unix()+3600 || k.Made != t0.Unix() || k.Payload != "p" {
		t.Fatalf("ttl 0 with max: %+v", k)
	}
	_, k, _ = s.New(nm, testEntry, time.Minute, time.Hour, "", t0, r)
	if k.Expires != t0.Unix()+60 {
		t.Fatalf("ttl under max: %+v", k)
	}
	if _, _, err := s.New(nm, testEntry, 0, 0, "", t0, iotest.ErrReader(errors.New("x"))); !errors.Is(err, ErrRandom) {
		t.Fatalf("random failure: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): a name has at most 64 live keys;
// an expired key does not count, and nothing is ended to make room.
func TestKeysFull(t *testing.T) {
	s := NewStore()
	r := newRand()
	for i := 0; i < MaxKeys; i++ {
		mustNew(t, s, nm, testEntry, time.Hour, 0, r)
	}
	if _, _, err := s.New(nm, testEntry, 0, 0, "", t0, r); !errors.Is(err, ErrKeysFull) {
		t.Fatalf("65th: %v", err)
	}
	if _, _, err := s.New("other.example.test", testEntry, 0, 0, "", t0, r); err != nil {
		t.Fatalf("another name: %v", err)
	}
	if n := s.Counts()[nm]; n != MaxKeys {
		t.Fatalf("count %d", n)
	}
	if _, _, err := s.New(nm, testEntry, 0, 0, "", t0.Add(2*time.Hour), r); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): a store never holds more than
// MaxKeys keys of a name, expired ones included, so what is saved is always
// read back whole.
func TestKeysFullWithExpired(t *testing.T) {
	s := NewStore()
	r := newRand()
	for i := 0; i < 10; i++ {
		mustNew(t, s, nm, testEntry, 10*time.Second, 0, r)
	}
	later := t0.Add(time.Hour)
	for i := 0; i < MaxKeys; i++ {
		if _, _, err := s.New(nm, testEntry, time.Hour, 0, "", later, r); err != nil {
			t.Fatalf("New %d: %v", i, err)
		}
	}
	if n := s.Counts()[nm]; n > MaxKeys {
		t.Fatalf("the store holds %d keys of the name", n)
	}
	if n := len(s.List(nm)); n > MaxKeys {
		t.Fatalf("List returns %d keys", n)
	}
	d, err := Decode(s.Encode())
	if err != nil {
		t.Fatalf("Decode(Encode()): %v", err)
	}
	if n := d.Counts()[nm]; n > MaxKeys {
		t.Fatalf("decoded %d keys", n)
	}
	if _, _, err := s.New(nm, testEntry, time.Hour, 0, "", later, r); !errors.Is(err, ErrKeysFull) {
		t.Fatalf("one more: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): a key is looked up by its hash
// within the name asked for, under the current entry, until it expires.
func TestCheck(t *testing.T) {
	s := NewStore()
	sec, _ := mustNew(t, s, nm, testEntry, time.Hour, 0, newRand())
	h := sec.Hash()
	other := testEntry
	other.Generation = 2
	for _, c := range []struct {
		name string
		n    string
		cur  Entry
		now  time.Time
		ok   bool
	}{
		{"live", nm, testEntry, t0, true},
		{"last second", nm, testEntry, t0.Add(time.Hour - time.Second), true},
		{"expired", nm, testEntry, t0.Add(time.Hour), false},
		{"other name", "other.example.test", testEntry, t0, false}, // K-26
		{"other entry", nm, other, t0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, ok := s.Check(c.n, h, c.cur, c.now); ok != c.ok {
				t.Fatalf("Check = %v", !c.ok)
			}
		})
	}
	if _, ok := s.Check(nm, Hash{}, testEntry, t0); ok {
		t.Fatal("unknown hash")
	}
	forever := NewStore()
	fs, _ := mustNew(t, forever, nm, testEntry, 0, 0, newRand())
	if _, ok := forever.Check(nm, fs.Hash(), testEntry, t0.Add(1000*time.Hour)); !ok {
		t.Fatal("a key until revoked expired")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): keys end by revocation, by a
// change to the name's entry, and by expiry; another name's keys are never
// touched.
func TestEnding(t *testing.T) {
	s := NewStore()
	r := newRand()
	a1, k1 := mustNew(t, s, nm, testEntry, 0, 0, r)
	a2, _ := mustNew(t, s, nm, testEntry, time.Hour, 0, r)
	b1, kb := mustNew(t, s, "b.example.test", testEntry, 0, 0, r)
	if l := s.List(nm); len(l) != 2 || l[0].ID > l[1].ID {
		t.Fatalf("List = %+v", l)
	}
	if s.Revoke("b.example.test", k1.ID) || s.Revoke(nm, "nope") {
		t.Fatal("revoked what is not there")
	}
	if !s.Revoke(nm, k1.ID) {
		t.Fatal("Revoke")
	}
	if _, ok := s.Check(nm, a1.Hash(), testEntry, t0); ok {
		t.Fatal("revoked key checks")
	}
	if n := s.Prune(t0.Add(2 * time.Hour)); n != 1 {
		t.Fatalf("Prune = %d", n)
	}
	if _, ok := s.Check(nm, a2.Hash(), testEntry, t0); ok {
		t.Fatal("pruned key checks")
	}
	c := testEntry
	c.Generation = 2
	mustNew(t, s, nm, testEntry, 0, 0, r)
	mustNew(t, s, "c.example.test", c, 0, 0, r)
	if n := s.EndOthers(map[string]Entry{nm: c, "c.example.test": c}); n != 2 { // nm's, and b's (absent)
		t.Fatalf("EndOthers = %d", n)
	}
	if got := s.Counts(); len(got) != 1 || got["c.example.test"] != 1 {
		t.Fatalf("Counts = %v", got)
	}
	_ = b1
	_ = kb
	if n := s.RevokeAll("c.example.test"); n != 1 || len(s.Counts()) != 0 {
		t.Fatalf("RevokeAll = %d", n)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): a clone shares nothing with its
// original.
func TestClone(t *testing.T) {
	s := NewStore()
	mustNew(t, s, nm, testEntry, 0, 0, newRand())
	c := s.Clone()
	c.RevokeAll(nm)
	if len(s.Counts()) != 1 {
		t.Fatal("clone changed the original")
	}
}

func goodState(t testing.TB) (string, *Store) {
	t.Helper()
	s := NewStore()
	r := newRand()
	mustNew(t, s, nm, testEntry, time.Hour, 0, r)
	_, _, err := s.New(nm, Entry{2, "", 0, ModeLinkKey, DestSocket}, 0, 0, `a "q" <b>`, t0, r)
	if err != nil {
		t.Fatal(err)
	}
	return string(s.Encode()), s
}

// Proves SPEC §6 ("Proposed for phase K"): the saved state reads back as it
// was written, in one spelling, and a state with any key lacking a valid
// entry is refused whole (K-21).
func TestState(t *testing.T) {
	good, s := goodState(t)
	d, err := Decode([]byte(good))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if string(d.Encode()) != good || len(d.keys) != len(s.keys) {
		t.Fatal("round trip differs")
	}
	if e, err := Decode(NewStore().Encode()); err != nil || len(e.keys) != 0 {
		t.Fatalf("empty: %v", err)
	}
	var many strings.Builder
	many.WriteString(good)
	rep := func(old, new string) string { return strings.Replace(good, old, new, 1) }
	for _, c := range []struct{ name, in string }{
		{"trailing", good + "x"},
		{"unknown field", rep(`"keys"`, `"x":1,"keys"`)},
		{"version", rep(`"version":1`, `"version":2`)},
		{"no entry", strings.Replace(good, `"entry":{"generation":1,"account":"svc","uid":1001,"mode":"key","dest":"port"},`, "", 1)},
		{"null entry", strings.Replace(good, `"entry":{"generation":1,"account":"svc","uid":1001,"mode":"key","dest":"port"}`, `"entry":null`, 1)},
		{"generation 0", rep(`"generation":1`, `"generation":0`)},
		{"mode", rep(`"mode":"key"`, `"mode":"link"`)},
		{"dest", rep(`"dest":"port"`, `"dest":"tcp"`)},
		{"escaped spelling", rep(`<b>`, `\u003cb>`)},
		{"payload control", rep(`"payload":""`, `"payload":"a\u0001"`)},
		{"bad hash", rep(`"hash":"`, `"hash":"X`)},
		{"bad name", rep(nm, "Bad Name")},
		{"expires before made", rep(`"expires":`+fmt.Sprint(t0.Unix()+3600), `"expires":1`)},
		{"empty", ""},
		{"null", "null"},
		{"huge", strings.Repeat(" ", MaxState+1)},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Decode([]byte(c.in))
			if !errors.Is(err, ErrState) {
				t.Fatalf("err = %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "Bad Name") {
				t.Fatal("error repeats input")
			}
		})
	}
	// duplicates and limits
	one := s.List(nm)
	_ = one
	dupID := NewStore()
	r := newRand()
	mustNew(t, dupID, nm, testEntry, 0, 0, r)
	enc := string(dupID.Encode())
	i := strings.Index(enc, `{"id"`)
	k := enc[i : len(enc)-2]
	if _, err := Decode([]byte(enc[:len(enc)-2] + "," + k + "]}")); !errors.Is(err, ErrState) {
		t.Fatalf("duplicate key: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): a saved state holding a key made
// under an account number the grant refuses (0 or 65534) is refused whole.
func TestStateRefusesAccountNumber(t *testing.T) {
	for _, uid := range []uint32{0, 65534} {
		s := NewStore()
		_, k, err := NewStore().New(nm, testEntry, 0, 0, "", t0, newRand())
		if err != nil {
			t.Fatal(err)
		}
		k.Entry.UID = uid
		sec, _ := newSecret(newRand())
		s.keys[sec.Hash()] = k
		if _, err := Decode(s.Encode()); !errors.Is(err, ErrState) {
			t.Fatalf("uid %d: %v", uid, err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): a saved state holds at most
// MaxKeys keys of a name and MaxNames names.
func TestStateLimits(t *testing.T) {
	r := newRand()
	s := NewStore()
	for i := 0; i <= MaxKeys; i++ {
		_, k, err := NewStore().New(nm, testEntry, 0, 0, "", t0, r)
		if err != nil {
			t.Fatal(err)
		}
		sec, _ := newSecret(r)
		s.keys[sec.Hash()] = k
	}
	if _, err := Decode(s.Encode()); !errors.Is(err, ErrState) {
		t.Fatalf("65 keys of a name: %v", err)
	}
	s = NewStore()
	for i := 0; i <= MaxNames; i++ {
		_, k, err := NewStore().New(fmt.Sprintf("n%d.example.test", i), testEntry, 0, 0, "", t0, r)
		if err != nil {
			t.Fatal(err)
		}
		sec, _ := newSecret(r)
		s.keys[sec.Hash()] = k
		if i == MaxNames-1 {
			if _, err := Decode(s.Encode()); err != nil {
				t.Fatalf("300 names: %v", err)
			}
		}
	}
	if _, err := Decode(s.Encode()); !errors.Is(err, ErrState) {
		t.Fatalf("301 names: %v", err)
	}
	if !bytes.Equal(NewStore().Encode(), NewStore().Encode()) {
		t.Fatal("encoding not stable")
	}
}
