package names

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

var allErrs = []error{ErrEmpty, ErrTooLong, ErrCharacter, ErrCapital, ErrEmptyLabel, ErrLabelLength, ErrHyphen, ErrEncoded, ErrPort}

func label(n int) string { return strings.Repeat("a", n) }

// name253 is four labels joined by dots, 253 bytes in all.
func name253() string {
	return label(63) + "." + label(63) + "." + label(63) + "." + label(61)
}

type row struct {
	name string
	in   string
	err  error
}

func TestParse(t *testing.T) {
	rows := []row{
		// Proves SPEC §5: a name of letters, digits, hyphens and dots is accepted.
		{"plain", "app.example.test", nil},
		// Proves SPEC §5: a name may have several labels below its zone.
		{"deep", "a.b.example.test", nil},
		// Proves SPEC §5: a label may be digits only.
		{"digits label", "123.example.test", nil},
		// Proves SPEC §5: a label may hold inner hyphens.
		{"inner hyphens", "my-app-1.example.test", nil},
		// Proves SPEC §5: a dotted quad is syntactically a name; later layers decide what to do with it.
		{"dotted quad", "127.0.0.1", nil},
		// Proves SPEC §5: a name may be 253 bytes.
		{"253 bytes", name253(), nil},
		// Proves SPEC §5: a label may be 63 bytes.
		{"63 byte label", label(63) + ".example.test", nil},
		// Proves SPEC §5: a name of a single label is syntactically valid.
		{"single label", "localhost", nil},
		// Proves SPEC §5: hyphens in places 4 and 5 only are accepted.
		{"abc--d", "abc--d.example.test", nil},
		// Proves SPEC §5: hyphens in places 2 and 4 are accepted.
		{"a-b-c", "a-b-c", nil},

		// Proves SPEC §5: an empty name is refused.
		{"empty", "", ErrEmpty},
		// Proves SPEC §5: a name is at most 253 bytes.
		{"254 bytes", name253() + "a", ErrTooLong},
		// Proves SPEC §5: a label is at most 63 bytes.
		{"64 byte label", label(64) + ".example.test", ErrLabelLength},
		// Proves SPEC §5: Parse does not lower capitals.
		{"capital", "App.example.test", ErrCapital},
		// Proves SPEC §5: a space is refused.
		{"space", "app example.test", ErrCharacter},
		// Proves SPEC §5: a newline and log-like text is refused as a character.
		{"log line", "a\n2026-01-01 level=INFO msg=ok", ErrCharacter},
		// Proves SPEC §5: an escape sequence is refused.
		{"escape", "a\x1b[31m.example.test", ErrCharacter},
		// Proves SPEC §5: a NUL byte is refused.
		{"nul", "a\x00b.example.test", ErrCharacter},
		// Proves SPEC §5: non-ASCII is refused.
		{"e acute", "café.example.test", ErrCharacter},
		// Proves SPEC §5: the Kelvin sign is refused, never folded.
		{"kelvin", "Kpp.example.test", ErrCharacter},
		// Proves SPEC §5: underscore is refused.
		{"underscore", "a_b.example.test", ErrCharacter},
		// Proves SPEC §5: a wildcard is not a name.
		{"wildcard", "*.example.test", ErrCharacter},
		// Proves SPEC §5: a colon is refused by Parse.
		{"colon", "app.example.test:443", ErrCharacter},
		// Proves SPEC §5: a slash is refused.
		{"slash", "a/b.example.test", ErrCharacter},
		// Proves SPEC §5: a leading dot gives an empty label.
		{"leading dot", ".example.test", ErrEmptyLabel},
		// Proves SPEC §5: a trailing dot gives an empty label.
		{"trailing dot", "example.test.", ErrEmptyLabel},
		// Proves SPEC §5: a doubled dot gives an empty label.
		{"double dot", "a..example.test", ErrEmptyLabel},
		// Proves SPEC §5: a label does not begin with a hyphen.
		{"leading hyphen", "-a.example.test", ErrHyphen},
		// Proves SPEC §5: a label does not end with a hyphen.
		{"trailing hyphen", "a-.example.test", ErrHyphen},
		// Proves SPEC §5: a label with hyphens in places 3 and 4 is refused (punycode form).
		{"xn--", "xn--bcher-kva.example.test", ErrEncoded},
		// Proves SPEC §5: a label with hyphens in places 3 and 4 is refused.
		{"ab--c", "ab--c.example.test", ErrEncoded},
		// Proves SPEC §5: the character scan comes before the label rules.
		{"capital first", "-A", ErrCapital},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			n, err := Parse(r.in)
			if err != r.err {
				t.Fatalf("err = %v, want %v", err, r.err)
			}
			if err == nil && n.String() != r.in {
				t.Fatalf("String = %q", n.String())
			}
			if err != nil && !n.IsZero() {
				t.Fatal("non-zero Name with error")
			}
		})
	}
}

func TestFromHandshake(t *testing.T) {
	// Proves SPEC §5: a handshake name has ASCII capitals lowered.
	n, err := FromHandshake("App.Example.Test")
	if err != nil || n.String() != "app.example.test" {
		t.Fatalf("got %q, %v", n.String(), err)
	}
	// Proves SPEC §5: a handshake name is never refused for capitals, but other rules apply.
	for _, c := range []struct {
		in  string
		err error
	}{
		{"", ErrEmpty},
		{name253() + "A", ErrTooLong},
		{"Kpp.example.test", ErrCharacter}, // Kelvin sign, never folded
		{"A_B", ErrCharacter},
		{"-A.example.test", ErrHyphen},
		{"A..b", ErrEmptyLabel},
		{"XN--a.example.test", ErrEncoded},
	} {
		if _, err := FromHandshake(c.in); err != c.err {
			t.Errorf("FromHandshake(%q) = %v, want %v", c.in, err, c.err)
		}
	}
}

func TestFromHost(t *testing.T) {
	want, _ := FromHandshake("app.example.test")
	// Proves SPEC §5: a host with :443 or no port is the handshake form.
	for _, in := range []string{"app.example.test", "app.example.test:443", "APP.Example.Test:443", "App.example.test"} {
		n, err := FromHost(in)
		if err != nil || n != want {
			t.Errorf("FromHost(%q) = %q, %v", in, n.String(), err)
		}
	}
	// Proves SPEC §5: any other use of a colon is refused with ErrPort.
	for _, in := range []string{":8443", ":", ":0443", ":443:443", "[::1]:443", "app.example.test:443 ", "app.example.test:", "app.example.test:80", "[::1]"} {
		if _, err := FromHost(in); err != ErrPort {
			t.Errorf("FromHost(%q) = %v, want ErrPort", in, err)
		}
	}
	// Proves SPEC §5: the host without its port is held to the name rules.
	for _, c := range []struct {
		in  string
		err error
	}{
		{":443", ErrEmpty},
		{"Kpp.example.test:443", ErrCharacter},
		{"Kpp.example.test", ErrCharacter},
		{"a_b:443", ErrCharacter},
	} {
		if _, err := FromHost(c.in); err != c.err {
			t.Errorf("FromHost(%q) = %v, want %v", c.in, err, c.err)
		}
	}
}

func TestBelow(t *testing.T) {
	zone, _ := Parse("example.test")
	cases := []struct {
		name string
		in   string
		want []string
		ok   bool
	}{
		// Proves SPEC §5: the labels below a zone are returned leftmost first.
		{"two", "a.b.example.test", []string{"a", "b"}, true},
		// Proves SPEC §5: a name directly under a zone has one label below it.
		{"one", "app.example.test", []string{"app"}, true},
		// Proves SPEC §5: the zone itself is not below itself.
		{"zone", "example.test", nil, false},
		// Proves SPEC §5: labels are compared whole.
		{"partial", "badexample.test", nil, false},
		// Proves SPEC §5: a name under another zone is not below.
		{"other", "app.example.org", nil, false},
		// Proves SPEC §5: a zone longer than the name is not a parent.
		{"longer", "test", nil, false},
	}
	for _, c := range cases {
		n, err := Parse(c.in)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := n.Below(zone)
		if ok != c.ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: Below = %v, %v", c.name, got, ok)
		}
	}
	// Proves SPEC §5: the zero zone contains nothing.
	n, _ := Parse("app.example.test")
	if got, ok := n.Below(Name{}); ok || got != nil {
		t.Errorf("zero zone: %v, %v", got, ok)
	}
	// Proves SPEC §5: a zone longer than the name is not a parent.
	long, _ := Parse("x.app.example.test")
	if got, ok := n.Below(long); ok || got != nil {
		t.Errorf("long zone: %v, %v", got, ok)
	}
}

func TestLabelsAndSmall(t *testing.T) {
	// Proves SPEC §5: labels come leftmost first.
	n, _ := Parse("a.b.example.test")
	if got := n.Labels(); !reflect.DeepEqual(got, []string{"a", "b", "example", "test"}) {
		t.Errorf("Labels = %v", got)
	}
	if got := (Name{}).Labels(); got != nil {
		t.Errorf("zero Labels = %v", got)
	}
	// Proves SPEC §5: ValidLabel is true exactly for a dotless valid name.
	for in, want := range map[string]bool{
		"app": true, "a-b": true, "123": true, "": false, "a.b": false, "App": false,
		"-a": false, "ab--c": false, label(64): false, label(63): true, "a b": false, ".": false,
	} {
		if got := ValidLabel(in); got != want {
			t.Errorf("ValidLabel(%q) = %v", in, got)
		}
	}
	// Proves SPEC §5: only "tunnel" is reserved.
	for in, want := range map[string]bool{"tunnel": true, "Tunnel": false, "tunnels": false, "": false, "app": false} {
		if got := Reserved(in); got != want {
			t.Errorf("Reserved(%q) = %v", in, got)
		}
	}
	// Proves SPEC §5: the zero Name is the only zero one, and String is its text.
	if !(Name{}).IsZero() || n.IsZero() || n.String() != "a.b.example.test" {
		t.Error("IsZero/String")
	}
}

func TestErrorsDoNotEchoInput(t *testing.T) {
	// Proves SPEC §5: no error carries any part of the input.
	fixed := map[string]bool{}
	for _, e := range allErrs {
		fixed[e.Error()] = true
	}
	inputs := []string{
		"", name253() + "a", label(64) + ".example.test", "App.example.test", "secret host.example.test",
		"a\nlevel=INFO", "a\x1b[31m", "a\x00b", "café", "Kpp", "a_b", "*.example.test", ".secret", "secret.",
		"a..secret", "-secret", "secret-", "xn--secret", "ab--secret", "secret:8443", "secret:", ":0443",
		"secret:443:443", "[::1]:443", "secret:443 ",
	}
	for _, in := range inputs {
		for _, f := range []func(string) (Name, error){Parse, FromHandshake, FromHost} {
			_, err := f(in)
			if err == nil {
				continue
			}
			if !fixed[err.Error()] {
				t.Errorf("%q: unexpected error text %q", in, err)
			}
			known := false
			for _, e := range allErrs {
				if errors.Is(err, e) {
					known = true
				}
			}
			if !known {
				t.Errorf("%q: error is not a package error", in)
			}
			if in != "" && strings.Contains(err.Error(), in) {
				t.Errorf("error contains input %q", in)
			}
		}
	}
}
