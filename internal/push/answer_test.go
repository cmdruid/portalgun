package push

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

const tunnelHost = "tunnel.example.test"

// world is an admin, a red tunnel key, and a way to make pushed files.
type world struct {
	t      testing.TB
	admin  signed.Signer
	other  signed.Signer // an admin nobody trusts
	redPub signed.PublicKey
}

func newSigner(t testing.TB) signed.Signer {
	t.Helper()
	pem, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.ECDSASignerFromPEM(pem)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newPortalKey(t testing.TB) signed.PublicKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.Ed25519Signer(key)
	if err != nil {
		t.Fatal(err)
	}
	return s.Public()
}

func newWorld(t testing.TB) *world {
	return &world{t: t, admin: newSigner(t), other: newSigner(t), redPub: newPortalKey(t)}
}

func (w *world) statement(signer signed.Signer, key signed.PublicKey) []byte {
	w.t.Helper()
	p, err := (&grant.Statement{Format: grant.Format, Tunnel: tunnelHost, TunnelKey: key.String(), Serial: 1, Signed: 1000, Expires: 2000}).Marshal()
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := signed.Seal(signed.Statement, p, signer)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

func (w *world) grant(signer signed.Signer, portal signed.PublicKey, tunnel string, host string) []byte {
	return w.grantEdit(signer, portal, tunnel, host, nil)
}

// grantEdit is grant with its payload changed after it was validated.
func (w *world) grantEdit(signer signed.Signer, portal signed.PublicKey, tunnel string, host string, edit func([]byte) []byte) []byte {
	w.t.Helper()
	g := &grant.Grant{
		Format: grant.Format, Portal: "p", PortalKey: portal.String(),
		Tunnel: tunnel, Serial: 1, Signed: 1000, Expires: 2000, CredentialsUntil: 2000,
		Entries: []grant.Entry{{Kind: grant.KindStatic, Name: host, Access: grant.AccessOpen, Port: 8080}},
	}
	p, err := g.Marshal()
	if err != nil {
		w.t.Fatal(err)
	}
	if edit != nil {
		p = edit(p)
	}
	env, err := signed.Seal(signed.Grant, p, signer)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

func (w *world) file(statement []byte, grants ...[]byte) []byte {
	w.t.Helper()
	b, err := grant.MarshalPushed(statement, grants)
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

func (w *world) answer(file []byte) Answer {
	p, err := grant.OpenPushed(file, w.admin.Public(), w.redPub)
	return NewAnswer(file, p, err, "")
}

// Proves SPEC §9: a refused file gets one reason from the fixed list, and
// each grant left out one reason from its own list, by its place in the file.
func TestNewAnswerReasons(t *testing.T) {
	w := newWorld(t)
	good := w.statement(w.admin, w.redPub)
	pk1, pk2 := newPortalKey(t), newPortalKey(t)
	g1 := w.grant(w.admin, pk1, tunnelHost, "a.example.test")

	oversize := make([]byte, grant.MaxPushed+1)
	oversize[0] = '{'

	fileCases := []struct {
		what string
		file []byte
		want string
	}{
		{"too large", oversize, ReasonSize},
		{"not in the one spelling", []byte(`{}`), ReasonSpelling},
		{"empty", nil, ReasonSpelling},
		{"another format", bytes.Replace(w.file(good, g1), []byte(`{"format":4`), []byte(`{"format":5`), 1), ReasonFormat},
		{"statement of another admin", w.file(w.statement(w.other, w.redPub), g1), ReasonStatement},
		{"statement for another key", w.file(w.statement(w.admin, newPortalKey(t)), g1), ReasonStatement},
	}
	for _, c := range fileCases {
		a := w.answer(c.file)
		if a.Result != Refused || a.Reason != c.want || len(a.LeftOut) != 0 || a.LeftOut == nil {
			t.Errorf("%s: %+v, want refused for %q", c.what, a, c.want)
		}
		if _, err := a.Marshal(); err != nil {
			t.Errorf("%s: Marshal: %v", c.what, err)
		}
	}

	grantCases := []struct {
		what   string
		grants [][]byte
		want   []LeftOut
	}{
		{"all good", [][]byte{g1}, []LeftOut{}},
		{"signature", [][]byte{g1, w.grant(w.other, pk2, tunnelHost, "b.example.test")}, []LeftOut{{1, GrantSignature}}},
		{"form", [][]byte{[]byte(`1`), g1}, []LeftOut{{0, GrantForm}}},
		{"form: a rule of the grant", [][]byte{w.grantEdit(w.admin, pk2, tunnelHost, "b.example.test", func(p []byte) []byte {
			return bytes.Replace(p, []byte(`"port":8080`), []byte(`"port":0`), 1)
		}), g1}, []LeftOut{{0, GrantForm}}},
		{"form: not a grant", [][]byte{w.grantEdit(w.admin, pk2, tunnelHost, "b.example.test", func([]byte) []byte { return []byte(`{"x":1}`) }), g1}, []LeftOut{{0, GrantForm}}},
		{"tunnel", [][]byte{g1, w.grant(w.admin, pk2, "tunnel.other.test", "b.other.test")}, []LeftOut{{1, GrantTunnel}}},
		{"machine key taken", [][]byte{g1, w.grant(w.admin, pk1, tunnelHost, "b.example.test")}, []LeftOut{{1, GrantPortalKey}}},
		{"name held", [][]byte{g1, w.grant(w.admin, pk2, tunnelHost, "a.example.test")}, []LeftOut{{1, GrantNameHeld}}},
		{"several, in order", [][]byte{[]byte(`1`), g1, w.grant(w.admin, pk2, tunnelHost, "a.example.test"), w.grant(w.other, pk2, tunnelHost, "c.example.test")},
			[]LeftOut{{0, GrantForm}, {2, GrantNameHeld}, {3, GrantSignature}}},
	}
	for _, c := range grantCases {
		a := w.answer(w.file(good, c.grants...))
		if a.Result != Accepted || a.Reason != "" || a.LeftOut == nil || len(a.LeftOut) != len(c.want) {
			t.Errorf("%s: %+v, want accepted with %v", c.what, a, c.want)
			continue
		}
		for i := range c.want {
			if a.LeftOut[i] != c.want[i] {
				t.Errorf("%s: left out %v, want %v", c.what, a.LeftOut, c.want)
			}
		}
		if _, err := a.Marshal(); err != nil {
			t.Errorf("%s: Marshal: %v", c.what, err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): red reads format 4 alone and
// says so in every answer; a file of format 4 holding a grant of format 4 is
// accepted with nothing left out; a grant of format 2, 3 or 5 in it is left out
// for its form, and a file of format 2, 3 or 5 is refused whole.
func TestAnswerReadsFormat4(t *testing.T) {
	if got := SupportedFormats(); len(got) != 1 || got[0] != 4 {
		t.Fatalf("SupportedFormats %v; want [4]", got)
	}
	w := newWorld(t)
	good := w.statement(w.admin, w.redPub)
	as := func(f string) func([]byte) []byte {
		return func(p []byte) []byte { return bytes.Replace(p, []byte(`{"format":4,`), []byte(`{"format":`+f+`,`), 1) }
	}
	g3 := w.grantEdit(w.admin, newPortalKey(t), tunnelHost, "a.example.test", func(p []byte) []byte { return p })
	g2 := w.grantEdit(w.admin, newPortalKey(t), tunnelHost, "b.example.test", as("2"))
	g4 := w.grantEdit(w.admin, newPortalKey(t), tunnelHost, "c.example.test", as("3"))
	for _, c := range []struct {
		what string
		file []byte
		want []LeftOut
	}{
		{"format-4 grant", w.file(good, g3), []LeftOut{}},
		{"format-2 grant", w.file(good, g3, g2), []LeftOut{{1, GrantForm}}},
		{"format-3 grant", w.file(good, g3, g4), []LeftOut{{1, GrantForm}}},
	} {
		a := w.answer(c.file)
		if a.Result != Accepted || len(a.LeftOut) != len(c.want) || (len(c.want) > 0 && a.LeftOut[0] != c.want[0]) {
			t.Errorf("%s: %+v; want accepted, left out %v", c.what, a, c.want)
		}
		if len(a.Formats) != 1 || a.Formats[0] != 4 {
			t.Errorf("%s: formats %v", c.what, a.Formats)
		}
	}
	for _, f := range []string{"1", "2", "3", "5"} {
		a := w.answer(as(f)(w.file(good, g3)))
		if a.Result != Refused || a.Reason != ReasonFormat {
			t.Errorf("file of format %s: %+v; want refused for its format", f, a)
		}
	}
}

// Proves SPEC §9: errors that the table does not name become "other" for a
// grant and "spelling" for a file; the state and busy reasons are red's own.
func TestNewAnswerUnmapped(t *testing.T) {
	file := []byte("x")
	if a := NewAnswer(file, nil, errors.New("unknown"), ""); a.Reason != ReasonSpelling || a.Result != Refused {
		t.Errorf("unmapped file error: %+v", a)
	}
	if a := NewAnswer(file, nil, nil, ""); a.Reason != ReasonSpelling || a.Result != Refused {
		t.Errorf("nil, nil: %+v", a)
	}
	p := &grant.Pushed{Rejected: []grant.Rejected{{Index: 3, Err: errors.New("unknown")}}}
	a := NewAnswer(file, p, nil, "")
	if a.Result != Accepted || len(a.LeftOut) != 1 || a.LeftOut[0] != (LeftOut{3, GrantOther}) {
		t.Errorf("unmapped grant error: %+v", a)
	}
	for _, r := range []string{ReasonState, ReasonBusy, ReasonSize} {
		a := NewRefused(file, r, "")
		if _, err := a.Marshal(); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
}

func TestNewAnswerAcceptance(t *testing.T) {
	file := []byte("x")
	rows := []struct {
		err  error
		want string
	}{
		// Proves SPEC §10: a file whose statement has expired by red's clock is refused with "expired".
		{grant.ErrExpired, ReasonExpired},
		// Proves SPEC §10: a file whose statement was signed more than two minutes ahead is refused with "future".
		{grant.ErrFuture, ReasonFuture},
		// Proves SPEC §10: a file whose statement's serial number is more than a day ahead is refused with "future".
		{grant.ErrSerialAhead, ReasonFuture},
		// Proves SPEC §10: a file with a lower serial number than the one red holds is refused with "older".
		{grant.ErrSerialLower, ReasonOlder},
		// Proves SPEC §10: another statement with the serial number red holds is refused with "older".
		{grant.ErrSerialReused, ReasonOlder},
		// Proves SPEC §10: a statement valid for longer than the longest lifetime is refused with "lifetime".
		{grant.ErrLifetime, ReasonLifetime},
	}
	for _, r := range rows {
		a := NewAnswer(file, nil, r.err, "")
		if a.Result != Refused || a.Reason != r.want {
			t.Errorf("%v: %+v, want refused for %q", r.err, a, r.want)
			continue
		}
		b, err := a.Marshal()
		if err != nil {
			t.Errorf("%s: Marshal: %v", r.want, err)
			continue
		}
		if got, err := ParseAnswer(b); err != nil || got.Reason != r.want {
			t.Errorf("%s: ParseAnswer: %v", r.want, err)
		}
	}

	// Proves SPEC §10: a grant not signed with the file's statement is left out with "other-push".
	p := &grant.Pushed{Rejected: []grant.Rejected{{Index: 1, Err: grant.ErrNameHeld}, {Index: 2, Err: grant.ErrOtherPush}}}
	a := NewAnswer(file, p, nil, "")
	if a.Result != Accepted || len(a.LeftOut) != 2 || a.LeftOut[1] != (LeftOut{2, GrantOtherPush}) || a.LeftOut[0] != (LeftOut{1, GrantNameHeld}) {
		t.Fatalf("other push: %+v", a)
	}
	b, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAnswer(b); err != nil {
		t.Errorf("ParseAnswer: %v", err)
	}
}

func goodAnswer() Answer {
	return Answer{Format: 1, Formats: []int{4}, File: FileHash([]byte("f")), Result: Accepted, Held: FileHash([]byte("s")), LeftOut: []LeftOut{{2, GrantSignature}}}
}

// Proves SPEC §10: every answer says which statement red holds after the
// push: an accepted file's own, a refused file's the one held before, or
// none.
func TestAnswerHeld(t *testing.T) {
	w := newWorld(t)
	file := w.file(w.statement(w.admin, w.redPub))
	p, err := grant.OpenPushed(file, w.admin.Public(), w.redPub)
	if err != nil {
		t.Fatal(err)
	}
	before := FileHash([]byte("before"))
	if a := NewAnswer(file, p, nil, before); a.Result != Accepted || a.Held != grant.Hash(p.StatementPayload) {
		t.Errorf("accepted: held %q", a.Held)
	}
	if a := NewAnswer(file, nil, grant.ErrSerialLower, before); a.Result != Refused || a.Held != before {
		t.Errorf("refused: held %q", a.Held)
	}
	if a := NewRefused(file, ReasonHeldDiffers, ""); a.Held != "" || a.Reason != ReasonHeldDiffers {
		t.Errorf("held none: %+v", a)
	}
	for _, a := range []Answer{NewRefused(file, ReasonHeldDiffers, before), NewRefused(file, ReasonHeldDiffers, "")} {
		b, err := a.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ParseAnswer(b); err != nil || got.Held != a.Held || got.Reason != ReasonHeldDiffers {
			t.Errorf("ParseAnswer: %v %+v", err, got)
		}
	}
}

// Proves SPEC §10: an answer has one spelling, byte for byte what Marshal
// writes.
func TestAnswerSpelling(t *testing.T) {
	a := goodAnswer()
	b, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"format":1,"formats":[4],"file":"` + a.File + `","result":"accepted","reason":"","held":"` + a.Held + `","left_out":[{"index":2,"reason":"signature"}]}`
	if string(b) != want {
		t.Fatalf("Marshal wrote %s", b)
	}
	got, err := ParseAnswer(b)
	if err != nil || got.File != a.File || got.Held != a.Held || len(got.LeftOut) != 1 {
		t.Fatalf("ParseAnswer: %v %+v", err, got)
	}
	empty := Answer{Format: 1, Formats: []int{4}, File: a.File, Result: Accepted, Held: a.Held, LeftOut: []LeftOut{}}
	if b, _ := empty.Marshal(); !strings.HasSuffix(string(b), `"left_out":[]}`) {
		t.Errorf("empty list written as %s", b)
	}

	mut := func(old, new string) []byte { return []byte(strings.Replace(want, old, new, 1)) }
	bad := []struct {
		what string
		in   []byte
		err  error
	}{
		{"leading space", append([]byte(" "), b...), ErrSpelling},
		{"trailing newline", append(append([]byte{}, b...), '\n'), ErrSpelling},
		{"two objects", append(append([]byte{}, b...), b...), ErrSpelling},
		{"unknown field", mut(`"left_out"`, `"extra":1,"left_out"`), ErrSpelling},
		{"capitalised field", mut(`"result"`, `"Result"`), ErrSpelling},
		{"reordered fields", []byte(`{"formats":[4],"format":1,"file":"` + a.File + `","result":"accepted","reason":"","held":"` + a.Held + `","left_out":[]}`), ErrSpelling},
		// Proves SPEC §10: the answer's held statement has one place in the one spelling.
		{"held after the list", []byte(`{"format":1,"formats":[4],"file":"` + a.File + `","result":"accepted","reason":"","left_out":[],"held":"` + a.Held + `"}`), ErrSpelling},
		// Proves SPEC §10: an answer without the held statement is not in the one spelling.
		{"held missing", mut(`"held":"`+a.Held+`",`, ``), ErrInvalid},
		// Proves SPEC §10: an accepted file's answer always names the statement red now holds.
		{"accepted holding none", mut(`"held":"`+a.Held+`"`, `"held":""`), ErrInvalid},
		// Proves SPEC §10: the held statement is a hash of 43 characters, or empty.
		{"held short", mut(a.Held, a.Held[1:]), ErrInvalid},
		// Proves SPEC §10: the held statement is a hash of 43 characters, or empty.
		{"held long", mut(a.Held, a.Held+"A"), ErrInvalid},
		// Proves SPEC §10: the held statement is a hash, not a word.
		{"held a word", mut(`"held":"`+a.Held+`"`, `"held":"none"`), ErrInvalid},
		// Proves SPEC §10: the held statement is a string.
		{"held null", mut(`"held":"`+a.Held+`"`, `"held":null`), ErrInvalid},
		{"null list", mut(`[{"index":2,"reason":"signature"}]`, `null`), ErrInvalid},
		{"missing list", []byte(`{"format":1,"formats":[4],"file":"` + a.File + `","result":"accepted","reason":"","held":"` + a.Held + `"}`), ErrInvalid},
		{"format 2", mut(`"format":1,`, `"format":2,`), ErrFormat},
		// Proves SPEC §6 ("Proposed for phase N"): an answer states exactly the formats [4]; an old red's [1,2] is not read.
		{"formats of phase M", mut(`"formats":[4]`, `"formats":[1,2]`), ErrInvalid},
		{"formats 3 and 4", mut(`"formats":[4]`, `"formats":[3,4]`), ErrInvalid},
		{"formats 4 and 5", mut(`"formats":[4]`, `"formats":[4,5]`), ErrInvalid},
		{"formats 1", mut(`"formats":[4]`, `"formats":[1]`), ErrInvalid},
		{"formats 5", mut(`"formats":[4]`, `"formats":[5]`), ErrInvalid},
		{"formats of phase N", mut(`"formats":[4]`, `"formats":[3]`), ErrInvalid},
		{"formats empty", mut(`"formats":[4]`, `"formats":[]`), ErrInvalid},
		{"short hash", mut(a.File, a.File[1:]), ErrInvalid},
		{"padded hash", mut(a.File, a.File+"="), ErrInvalid},
		{"result unknown", mut(`"accepted"`, `"maybe"`), ErrInvalid},
		{"accepted with a reason", mut(`"reason":""`, `"reason":"size"`), ErrInvalid},
		{"grant reason unknown", mut(`"signature"`, `"bad"`), ErrInvalid},
		{"negative index", mut(`"index":2`, `"index":-1`), ErrInvalid},
		{"refused with no reason", mut(`"accepted"`, `"refused"`), ErrInvalid},
		{"refused with a list", mut(`"accepted","reason":""`, `"refused","reason":"size"`), ErrInvalid},
		{"file reason in a grant", mut(`"signature"`, `"size"`), ErrInvalid},
		{"not JSON", []byte("garbage"), ErrSpelling},
		{"empty", nil, ErrSpelling},
		{"too long", bytes.Repeat([]byte{' '}, MaxAnswer+1), ErrSize},
	}
	for _, c := range bad {
		_, err := ParseAnswer(c.in)
		if !errors.Is(err, c.err) {
			t.Errorf("%s: error %v, want %v", c.what, err, c.err)
		}
	}
	dup := goodAnswer()
	dup.LeftOut = []LeftOut{{2, GrantForm}, {2, GrantForm}}
	if _, err := dup.Marshal(); !errors.Is(err, ErrInvalid) {
		t.Errorf("duplicate index: %v", err)
	}
	dup.LeftOut = []LeftOut{{3, GrantForm}, {2, GrantForm}}
	if _, err := dup.Marshal(); !errors.Is(err, ErrInvalid) {
		t.Errorf("descending index: %v", err)
	}
}

// Proves SPEC §10: the answer has a size limit, MaxAnswer, and a refusal's
// text never repeats the input.
func TestAnswerLimitAndErrors(t *testing.T) {
	a := goodAnswer()
	a.LeftOut = a.LeftOut[:0]
	for i := 0; i < 5000; i++ {
		a.LeftOut = append(a.LeftOut, LeftOut{i, GrantSignature})
	}
	if _, err := a.Marshal(); !errors.Is(err, ErrSize) {
		t.Errorf("an answer over the limit: %v", err)
	}
	a.LeftOut = a.LeftOut[:1000]
	b, err := a.Marshal()
	if err != nil || len(b) > MaxAnswer {
		t.Fatalf("1000 grants left out: %v, %d bytes", err, len(b))
	}
	secret := "SECRET-TEXT"
	for _, in := range []string{secret, `{"format":1,"formats":[4],"file":"` + secret + `"}`, `{"` + secret + `":1}`} {
		_, err := ParseAnswer([]byte(in))
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("error %v repeats the input or is missing", err)
		}
	}
}

func FuzzParseAnswer(f *testing.F) {
	a := goodAnswer()
	b, _ := a.Marshal()
	f.Add(b)
	r := NewRefused([]byte("x"), ReasonState, "")
	b, _ = r.Marshal()
	f.Add(b)
	f.Add([]byte(`{"format":1,"formats":[4],"file":"` + a.File + `","result":"accepted","reason":"","held":"` + a.Held + `","left_out":[]}`))
	f.Add([]byte(`{"format":1,"formats":[4],"file":"` + a.File + `","result":"refused","reason":"held-differs","held":"","left_out":[]}`))
	f.Add([]byte(`{"format":1,"formats":[4],"file":"` + a.File + `","result":"accepted","reason":"","left_out":[]}`))
	for _, reason := range []string{ReasonExpired, ReasonFuture, ReasonOlder, ReasonLifetime, ReasonHeldDiffers} {
		r := NewRefused([]byte("x"), reason, FileHash([]byte("held")))
		b, _ = r.Marshal()
		f.Add(b)
	}
	o := goodAnswer()
	o.LeftOut = []LeftOut{{0, GrantNameHeld}, {4, GrantOtherPush}}
	b, _ = o.Marshal()
	f.Add(b)
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := ParseAnswer(in)
		if err != nil {
			if got != nil {
				t.Fatal("an error with an answer")
			}
			return
		}
		again, err := got.Marshal()
		if err != nil || !bytes.Equal(again, in) {
			t.Fatalf("accepted bytes do not re-marshal to themselves")
		}
	})
}
