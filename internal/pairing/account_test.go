package pairing

import (
	"errors"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/signed"
)

func goodAccount(t testing.TB) WildcardAccount {
	return WildcardAccount{
		PortalKey: portalKey(t),
		Authority: "ca2.example.test",
		Account:   "https://ca2.example.test/acme/acct/99",
	}
}

// Proves SPEC §6 ("The consumer's certificate"): the line that carries a
// machine's second account is one line, a fixed word and the base64url of
// its content in the order format, portal_key, authority, account, and
// reads back as what was written.
func TestWildcardAccountRoundTrip(t *testing.T) {
	in := goodAccount(t)
	text, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(text, "portalgun-account.") || strings.ContainsAny(text, " \n\t") {
		t.Fatal("not one line with its prefix")
	}
	raw, ok := signed.DecodeText(strings.TrimPrefix(text, accountPrefix))
	if !ok || !strings.HasPrefix(string(raw), `{"format":1,"portal_key":"`) ||
		!strings.Contains(string(raw), `","authority":"ca2.example.test","account":"https://`) {
		t.Fatalf("field order: %s", raw)
	}
	out, err := ParseWildcardAccount("  " + text + "\n")
	if err != nil {
		t.Fatal(err)
	}
	in.Format = Format
	if out != in {
		t.Fatal("line changed on the way")
	}
}

func TestWildcardAccountRefusals(t *testing.T) {
	good := goodAccount(t)
	text, err := good.Encode()
	if err != nil {
		t.Fatal(err)
	}
	body := strings.TrimPrefix(text, accountPrefix)
	raw, _ := signed.DecodeText(body)
	respell := func(json string) string { return accountPrefix + signed.EncodeText([]byte(json)) }
	pairText, _ := goodPair(t).Encode()
	rows := []struct {
		name string
		text string
		want error
	}{
		// Proves SPEC §6 ("The consumer's certificate"): the line is taken only with its own prefix.
		{"no prefix", body, ErrSpelling},
		{"the pairing string's prefix", pairPrefix + body, ErrSpelling},
		{"the invite's prefix", invitePrefix + body, ErrSpelling},
		{"a pairing string", pairText, ErrSpelling},
		{"prefix in capitals", "Portalgun-account." + body, ErrSpelling},
		{"empty", "", ErrSpelling},
		// Proves SPEC §6 ("The consumer's certificate"): the line is one spelling only.
		{"not base64url", accountPrefix + "!!!", ErrSpelling},
		{"padded", text + "=", ErrSpelling},
		{"space inside", text[:30] + " " + text[30:], ErrSpelling},
		{"spare space in the object", respell(strings.Replace(string(raw), ":", ": ", 1)), ErrSpelling},
		{"unknown field", respell(strings.Replace(string(raw), "{", `{"x":1,`, 1)), ErrSpelling},
		{"fields in another order", respell(`{"format":1,"authority":"ca2.example.test","portal_key":"` + good.PortalKey + `","account":"` + good.Account + `"}`), ErrSpelling},
		{"trailing bytes", respell(string(raw) + "{}"), ErrSpelling},
		{"format written as 0", respell(strings.Replace(string(raw), `"format":1`, `"format":0`, 1)), ErrSpelling},
		// Proves SPEC §6 ("The consumer's certificate"): the line is at most 2 kB.
		{"too long", accountPrefix + strings.Repeat("A", MaxLength), ErrSpelling},
		// Proves SPEC §10: a format a program does not support is refused.
		{"format 2", respell(strings.Replace(string(raw), `"format":1`, `"format":2`, 1)), ErrFormat},
		// Proves SPEC §6 ("The consumer's certificate"): the machine's key is Ed25519, in one form.
		{"machine key of another kind", respell(strings.Replace(string(raw), good.PortalKey, adminKey(t), 1)), ErrInvalid},
		{"machine key empty", respell(strings.Replace(string(raw), good.PortalKey, "", 1)), ErrInvalid},
		// Proves SPEC §6 ("The consumer's certificate"): the authority is a name of two labels or more.
		{"authority one label", respell(strings.Replace(string(raw), "ca2.example.test\"", "ca2\"", 1)), ErrInvalid},
		{"authority with a semicolon", respell(strings.Replace(string(raw), "ca2.example.test\"", "ca2.example.test;x\"", 1)), ErrInvalid},
		// Proves SPEC §6 ("The consumer's certificate"): the account is an address a CAA record takes unquoted.
		{"account not https", respell(strings.Replace(string(raw), "https://", "http://", 1)), ErrInvalid},
		{"account with a space", respell(strings.Replace(string(raw), "acct/99", "acct/9 9", 1)), ErrInvalid},
		{"account with a semicolon", respell(strings.Replace(string(raw), "acct/99", "acct/9;9", 1)), ErrInvalid},
		{"account empty", respell(strings.Replace(string(raw), good.Account, "https://", 1)), ErrInvalid},
	}
	for _, r := range rows {
		_, err := ParseWildcardAccount(r.text)
		if !errors.Is(err, r.want) {
			t.Errorf("%s: got %v, want %v", r.name, err, r.want)
		}
		if err != nil && len(r.text) > 8 && strings.Contains(err.Error(), r.text[len(r.text)/2:]) {
			t.Errorf("%s: error repeats the input", r.name)
		}
	}
	// The pairing string's parser refuses this line.
	if _, err := ParsePair(text); !errors.Is(err, ErrSpelling) {
		t.Errorf("ParsePair took an account line: %v", err)
	}
	// Proves SPEC §6 ("The consumer's certificate"): an over-long line is not written.
	long := goodAccount(t)
	long.Account = "https://" + strings.Repeat("a", 500)
	long.Authority = strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + ".test"
	if s, err := long.Encode(); err == nil && len(s) > MaxLength {
		t.Errorf("Encode wrote %d bytes", len(s))
	}
}

// Proves SPEC §6 ("The consumer's certificate"): reading the line never
// panics, and whatever is accepted is spelled the one accepted way.
func FuzzParseWildcardAccount(f *testing.F) {
	acct, _ := goodAccount(f).Encode()
	pair, _ := goodPair(f).Encode()
	inv, _ := goodInvite(f).Encode()
	for _, s := range []string{acct, pair, inv, "", accountPrefix, accountPrefix + "e30", accountPrefix + "bnVsbA", acct + acct, " " + acct + "\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if w, err := ParseWildcardAccount(text); err == nil {
			again, err := w.Encode()
			if err != nil || again != strings.TrimSpace(text) {
				t.Fatal("an accepted line is not in its one spelling")
			}
		}
	})
}
