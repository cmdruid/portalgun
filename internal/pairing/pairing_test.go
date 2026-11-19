package pairing

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/signed"
)

func adminKey(t testing.TB) string {
	t.Helper()
	pemBytes, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.ECDSASignerFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return s.Public().String()
}

func portalKey(t testing.TB) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.Ed25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s.Public().String()
}

func goodInvite(t testing.TB) *Invite {
	return &Invite{Format: Format, Tunnel: "tunnel.example.test", AdminKey: adminKey(t)}
}

func goodPair(t testing.TB) *Pair {
	return &Pair{
		Format:         PairFormat,
		PortalKey:      portalKey(t),
		CertificateKey: signed.EncodeText(make([]byte, 32)),
		Authority:      "ca.example.test",
		Account:        "https://ca.example.test/acme/acct/17",
		HostConfines:   true,
	}
}

// Proves SPEC §9: an invite is one line, a fixed word and the base64url of
// its content, and reads back as what was written.
func TestInviteRoundTrip(t *testing.T) {
	in := goodInvite(t)
	text, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(text, "portalgun-invite.") || strings.ContainsAny(text, " \n\t") {
		t.Fatalf("not one line with its prefix")
	}
	out, err := ParseInvite("  " + text + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if *out != *in {
		t.Fatal("invite changed on the way")
	}
}

// Proves SPEC §9 ("Proposed for phase P"): a pairing string carries the
// machine's key, the certificate key's fingerprint, the authority's name, the
// account's address and the machine's two choices (D-2), and reads back as
// what was written, for each of the four combinations of the choices.
func TestPairRoundTrip(t *testing.T) {
	for _, ports := range []bool{false, true} {
		for _, confines := range []bool{false, true} {
			in := goodPair(t)
			in.AllowPorts, in.HostConfines = ports, confines
			text, err := in.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(text, "portalgun-pair.") || strings.ContainsAny(text, " \n\t") {
				t.Fatal("not one line with its prefix")
			}
			out, err := ParsePair("\n" + text + "\n")
			if err != nil {
				t.Fatal(err)
			}
			if *out != *in {
				t.Fatalf("pairing string changed on the way (ports %v, confines %v)", ports, confines)
			}
			again, err := out.Encode()
			if err != nil || again != text {
				t.Fatal("parse, format is not the identity")
			}
		}
	}
}

// Proves SPEC §9 ("Proposed for phase P"): a pairing string has one spelling
// and one format, 2; a string of format 1, or with a choice missing, doubled,
// reordered, not a boolean or spelled another way, is refused (D-2).
func TestPairSpellings(t *testing.T) {
	good := goodPair(t)
	text, err := good.Encode()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := signed.DecodeText(strings.TrimPrefix(text, pairPrefix))
	js := string(raw)
	respell := func(s string) string { return pairPrefix + signed.EncodeText([]byte(s)) }
	tail := `,"allow_ports":false,"host_confines":true}`
	if !strings.HasSuffix(js, tail) {
		t.Fatalf("unexpected encoding %q", js[len(js)-60:])
	}
	head := strings.TrimSuffix(js, tail)
	rows := []struct {
		name string
		text string
		want error
	}{
		{"format 1", respell(strings.Replace(head, `"format":2`, `"format":1`, 1) + `}`), ErrFormat},
		{"format 1 with the fields", respell(strings.Replace(js, `"format":2`, `"format":1`, 1)), ErrFormat},
		{"format 3", respell(strings.Replace(js, `"format":2`, `"format":3`, 1)), ErrFormat},
		{"allow_ports missing", respell(head + `,"host_confines":true}`), ErrSpelling},
		{"host_confines missing", respell(head + `,"allow_ports":false}`), ErrSpelling},
		{"both missing", respell(head + `}`), ErrSpelling},
		{"order swapped", respell(head + `,"host_confines":true,"allow_ports":false}`), ErrSpelling},
		{"allow_ports twice", respell(head + `,"allow_ports":false,"allow_ports":false,"host_confines":true}`), ErrSpelling},
		{"allow_ports a string", respell(head + `,"allow_ports":"false","host_confines":true}`), ErrSpelling},
		{"allow_ports a number", respell(head + `,"allow_ports":0,"host_confines":true}`), ErrSpelling},
		{"host_confines null", respell(head + `,"allow_ports":false,"host_confines":null}`), ErrSpelling},
		{"host_confines in capitals", respell(head + `,"allow_ports":false,"Host_Confines":true}`), ErrSpelling},
		{"unknown field", respell(head + tail[:len(tail)-1] + `,"x":1}`), ErrSpelling},
		{"space after a colon", respell(strings.Replace(js, `"allow_ports":`, `"allow_ports": `, 1)), ErrSpelling},
		{"padded", text + "=", ErrSpelling},
	}
	for _, r := range rows {
		_, err := ParsePair(r.text)
		if !errors.Is(err, r.want) {
			t.Errorf("%s: got %v, want %v", r.name, err, r.want)
		}
		if err != nil && strings.Contains(err.Error(), r.text[len(r.text)/2:]) {
			t.Errorf("%s: error repeats the input", r.name)
		}
	}
	// The good string itself reads.
	if _, err := ParsePair(text); err != nil {
		t.Fatal(err)
	}
	// Encode refuses a Pair of format 1.
	old := *good
	old.Format = 1
	if _, err := old.Encode(); !errors.Is(err, ErrFormat) {
		t.Errorf("Encode of format 1 gave %v", err)
	}
}

func TestInviteRefusals(t *testing.T) {
	good := goodInvite(t)
	text, err := good.Encode()
	if err != nil {
		t.Fatal(err)
	}
	body := strings.TrimPrefix(text, invitePrefix)
	raw, _ := signed.DecodeText(body)
	respell := func(json string) string { return invitePrefix + signed.EncodeText([]byte(json)) }
	rows := []struct {
		name string
		text string
		want error
	}{
		// Proves SPEC §9: a program that reads an invite refuses any other spelling.
		{"no prefix", body, ErrSpelling},
		{"the other string's prefix", pairPrefix + body, ErrSpelling},
		{"prefix in capitals", "Portalgun-invite." + body, ErrSpelling},
		{"not base64url", invitePrefix + "!!!", ErrSpelling},
		{"padded", text + "=", ErrSpelling},
		{"space inside", text[:30] + " " + text[30:], ErrSpelling},
		{"spare space in the object", respell(strings.Replace(string(raw), ":", ": ", 1)), ErrSpelling},
		{"unknown field", respell(strings.Replace(string(raw), "{", `{"x":1,`, 1)), ErrSpelling},
		{"fields in another order", respell(`{"tunnel":"tunnel.example.test","format":1,"admin_key":"` + good.AdminKey + `"}`), ErrSpelling},
		{"trailing bytes", respell(string(raw) + "{}"), ErrSpelling},
		{"empty", "", ErrSpelling},
		// Proves SPEC §9: an invite is at most 2 kB.
		{"too long", invitePrefix + strings.Repeat("A", MaxLength), ErrSpelling},
		// Proves SPEC §10: a format a program does not support is refused.
		{"format 2", respell(strings.Replace(string(raw), `"format":1`, `"format":2`, 1)), ErrFormat},
		// Proves SPEC §10: the tunnel address is tunnel.<zone>.
		{"tunnel is not tunnel.<zone>", respell(strings.Replace(string(raw), "tunnel.example.test", "app.example.test", 1)), ErrInvalid},
		{"tunnel in capitals", respell(strings.Replace(string(raw), "tunnel.example.test", "tunnel.Example.test", 1)), ErrInvalid},
		// Proves SPEC §10: the admin's key is written in one form only.
		{"admin key of another kind", respell(strings.Replace(string(raw), good.AdminKey, portalKey(t), 1)), ErrInvalid},
	}
	for _, r := range rows {
		_, err := ParseInvite(r.text)
		if !errors.Is(err, r.want) {
			t.Errorf("%s: got %v, want %v", r.name, err, r.want)
		}
		if err != nil && len(r.text) > 8 && strings.Contains(err.Error(), r.text[len(r.text)/2:]) {
			t.Errorf("%s: error repeats the input", r.name)
		}
	}
}

func TestPairRefusals(t *testing.T) {
	rows := []struct {
		name string
		edit func(*Pair)
		want error
	}{
		// Proves SPEC §10: a format a program does not support is refused.
		{"format 0", func(p *Pair) { p.Format = 0 }, ErrFormat},
		{"format 1", func(p *Pair) { p.Format = 1 }, ErrFormat},
		// Proves SPEC §10: a blue's key is Ed25519, in one form.
		{"machine key empty", func(p *Pair) { p.PortalKey = "" }, ErrInvalid},
		{"machine key is an admin key", func(p *Pair) { p.PortalKey = adminKey(t) }, ErrInvalid},
		// Proves SPEC §9: the certificate key's fingerprint is 32 bytes in base64url.
		{"fingerprint short", func(p *Pair) { p.CertificateKey = signed.EncodeText(make([]byte, 31)) }, ErrInvalid},
		{"fingerprint not base64url", func(p *Pair) { p.CertificateKey = strings.Repeat("=", 43) }, ErrInvalid},
		// Proves SPEC §9: the authority's name is a name.
		{"authority one label", func(p *Pair) { p.Authority = "ca" }, ErrInvalid},
		{"authority with a space", func(p *Pair) { p.Authority = "ca.example.test x" }, ErrInvalid},
		{"authority with a semicolon", func(p *Pair) { p.Authority = "ca.example.test;issue" }, ErrInvalid},
		// Proves SPEC §9: the account's address can stand in a CAA record as it is.
		{"account not https", func(p *Pair) { p.Account = "http://ca.example.test/acct/1" }, ErrInvalid},
		{"account with a semicolon", func(p *Pair) { p.Account = "https://ca.example.test/acct/1;validationmethods=dns-01" }, ErrInvalid},
		{"account with a space", func(p *Pair) { p.Account = "https://ca.example.test/acct/1 x" }, ErrInvalid},
		{"account with a quote", func(p *Pair) { p.Account = `https://ca.example.test/acct/1"` }, ErrInvalid},
		{"account with a line break", func(p *Pair) { p.Account = "https://ca.example.test/acct/1\n" }, ErrInvalid},
		{"account too long", func(p *Pair) { p.Account = "https://" + strings.Repeat("a", 501) }, ErrInvalid},
		{"account empty", func(p *Pair) { p.Account = "https://" }, ErrInvalid},
	}
	for _, r := range rows {
		p := goodPair(t)
		r.edit(p)
		if _, err := p.Encode(); !errors.Is(err, r.want) {
			t.Errorf("%s: Encode gave %v, want %v", r.name, err, r.want)
		}
		// The same content, spelled by hand, is refused when read.
		text, err := encode(pairPrefix, p)
		if err != nil {
			continue
		}
		if _, err := ParsePair(text); !errors.Is(err, r.want) {
			t.Errorf("%s: ParsePair gave %v, want %v", r.name, err, r.want)
		}
	}
}

// Proves SPEC §9: reading an invite or a pairing string never panics, and
// whatever is accepted is spelled the one accepted way.
func FuzzParse(f *testing.F) {
	inv, _ := goodInvite(f).Encode()
	pair, _ := goodPair(f).Encode()
	both := goodPair(f)
	both.AllowPorts, both.HostConfines = true, false
	pairBoth, _ := both.Encode()
	for _, s := range []string{inv, pair, pairBoth, "", invitePrefix, pairPrefix, invitePrefix + "e30", pairPrefix + "bnVsbA", inv + inv} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if i, err := ParseInvite(text); err == nil {
			again, err := i.Encode()
			if err != nil || again != strings.TrimSpace(text) {
				t.Fatal("an accepted invite is not in its one spelling")
			}
		}
		if p, err := ParsePair(text); err == nil {
			again, err := p.Encode()
			if err != nil || again != strings.TrimSpace(text) {
				t.Fatal("an accepted pairing string is not in its one spelling")
			}
			if p.Format != PairFormat {
				t.Fatal("an accepted pairing string is not of format 2")
			}
			if q, err := ParsePair(again); err != nil || *q != *p {
				t.Fatal("parse, format, parse is not the identity")
			}
		}
	})
}
