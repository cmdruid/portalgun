package key

import (
	"strings"
	"testing"
)

// tok43 is a key of 43 bytes, as NewSecret makes them.
const tok43 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"

type bearerRow struct {
	name   string
	values []string
	token  string // "" for no key
}

func bearerRows() []bearerRow {
	t32, t512 := strings.Repeat("k", 32), strings.Repeat("k", 512)
	one := func(v string) []string { return []string{v} }
	return []bearerRow{
		// Proves SPEC §6 ("Proposed for phase O"): a bearer token is the scheme Bearer, one space and the key.
		{"plain", one("Bearer " + tok43), tok43},
		// Proves SPEC §6 ("Proposed for phase O"): the scheme is matched in any letter case.
		{"lower case scheme", one("bearer " + tok43), tok43},
		{"upper case scheme", one("BEARER " + tok43), tok43},
		{"mixed case scheme", one("bEaReR " + tok43), tok43},
		// Proves SPEC §6 ("Proposed for phase O"): one or more spaces separate the scheme and the token.
		{"two spaces", one("Bearer  " + tok43), tok43},
		{"many spaces", one("Bearer" + strings.Repeat(" ", 40) + tok43), tok43},
		// Proves SPEC §6 ("Proposed for phase O"): the separator is spaces only; a tab is refused (RFC 7235: 1*SP).
		{"tab", one("Bearer\t" + tok43), ""},
		{"space then tab", one("Bearer \t" + tok43), ""},
		// Proves SPEC §6 ("Proposed for phase O"): a token is 32 to 512 bytes.
		{"31 bytes", one("Bearer " + t32[1:]), ""},
		{"32 bytes", one("Bearer " + t32), t32},
		{"512 bytes", one("Bearer " + t512), t512},
		{"513 bytes", one("Bearer " + t512 + "k"), ""},
		// Proves SPEC §6 ("Proposed for phase O"): any visible ASCII is a token, whatever its form.
		{"token68 with padding", one("Bearer " + tok43 + "+/=="), tok43 + "+/=="},
		{"token with a comma", one("Bearer " + tok43 + ",x"), tok43 + ",x"},
		// Proves SPEC §6 ("Proposed for phase O"): nothing follows the token.
		{"trailing space", one("Bearer " + tok43 + " "), ""},
		{"trailing tab", one("Bearer " + tok43 + "\t"), ""},
		{"trailing garbage", one("Bearer " + tok43 + " x"), ""},
		{"comma-joined", one("Bearer " + tok43 + ", Bearer " + tok43), ""},
		{"comma-joined with Basic", one("Bearer " + tok43 + ", Basic dXNlcjpwYXNz"), ""},
		// Proves SPEC §6 ("Proposed for phase O"): a token with a space or a byte outside 0x21 to 0x7E is no key.
		{"space inside", one("Bearer " + tok43[:20] + " " + tok43[20:]), ""},
		{"nul inside", one("Bearer " + tok43 + "\x00"), ""},
		{"DEL inside", one("Bearer " + tok43 + "\x7f"), ""},
		{"non-ASCII inside", one("Bearer " + tok43 + "é"), ""},
		{"newline inside", one("Bearer " + tok43 + "\n"), ""},
		// Proves SPEC §6 ("Proposed for phase O"): an empty token is no key.
		{"empty token", one("Bearer "), ""},
		{"spaces only", one("Bearer    "), ""},
		{"scheme alone", one("Bearer"), ""},
		{"empty value", one(""), ""},
		// Proves SPEC §6 ("Proposed for phase O"): exactly one Authorization line.
		{"no header", nil, ""},
		{"no header, empty list", []string{}, ""},
		{"two lines", []string{"Bearer " + tok43, "Bearer " + tok43}, ""},
		{"two lines, one empty", []string{"Bearer " + tok43, ""}, ""},
		// Proves SPEC §6 ("Proposed for phase O"): only Bearer ever counts.
		{"Basic", one("Basic " + tok43), ""},
		{"Digest", one("Digest " + tok43), ""},
		{"scheme without its space", one("Bearer" + tok43), ""},
		{"scheme prefix", one("Bearerx " + tok43), ""},
		{"scheme short", one("Beare " + tok43), ""},
		{"leading space", one(" Bearer " + tok43), ""},
		{"scheme with a colon", one("Bearer: " + tok43), ""},
		// Proves SPEC §6 ("Proposed for phase O"): the scheme's letters fold in ASCII only.
		{"Unicode lookalike scheme", one("BearerK " + tok43), ""},
		{"fullwidth scheme", one("Ｂearer " + tok43), ""},
	}
}

// TestBearer is the table of Bearer (SPEC §6, "Proposed for phase O", O-3).
func TestBearer(t *testing.T) {
	for _, c := range bearerRows() {
		t.Run(c.name, func(t *testing.T) {
			token, ok := Bearer(c.values)
			if ok != (c.token != "") || token != c.token {
				t.Fatalf("Bearer(%.80q) = %.60q, %v; want %.60q", c.values, token, ok, c.token)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase O"): whatever Bearer takes is one
// header line holding "bearer" in some letter case, spaces and a token that
// ValidKey takes, which ends the line; whatever it refuses yields nothing;
// and it never panics.
func FuzzBearer(f *testing.F) {
	for _, c := range bearerRows() {
		switch len(c.values) {
		case 1:
			f.Add(c.values[0], "", false)
		case 2:
			f.Add(c.values[0], c.values[1], true)
		}
	}
	f.Fuzz(func(t *testing.T, a, b string, two bool) {
		values := []string{a}
		if two {
			values = append(values, b)
		}
		token, ok := Bearer(values)
		if !ok {
			if token != "" {
				t.Fatal("a token with false")
			}
			return
		}
		if two {
			t.Fatal("took two lines")
		}
		if !ValidKey(token) {
			t.Fatalf("token %q is not a key", token)
		}
		if !strings.HasSuffix(a, " "+token) {
			t.Fatal("the token does not end the line")
		}
		head := a[:len(a)-len(token)]
		if !strings.EqualFold(head[:6], "bearer") || strings.Trim(head[6:], " ") != "" || len(head) < 7 {
			t.Fatalf("head %q", head)
		}
		for i := 0; i < 6; i++ {
			if head[i] >= 0x80 {
				t.Fatal("non-ASCII scheme")
			}
		}
	})
}
