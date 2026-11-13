package link

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

func withoutSessionRows() []struct {
	name string
	in   []string
	want []string
} {
	v, w := secret('v'), secret('w')
	c := CookieName + "=" + v
	return []struct {
		name string
		in   []string
		want []string
	}{
		// Proves SPEC §6: the session cookie alone on its line is removed, and the line with it.
		{"alone", []string{c}, nil},
		// Proves SPEC §6: every other cookie passes as it came, in order, beside the removed one.
		{"between", []string{"a=1; " + c + "; b=2"}, []string{"a=1; b=2"}},
		{"first", []string{c + "; a=1; b=2"}, []string{"a=1; b=2"}},
		{"last", []string{"a=1; b=2; " + c}, []string{"a=1; b=2"}},
		// Proves SPEC §6: a line without blue's cookie passes byte for byte, whatever its form.
		{"untouched", []string{"a=1;b=2", "  c=3 ;; d", ""}, []string{"a=1;b=2", "  c=3 ;; d", ""}},
		// Proves SPEC §6: lines keep their order, and only the one holding blue's cookie changes.
		{"lines", []string{"a=1", c, "b=2"}, []string{"a=1", "b=2"}},
		// Proves SPEC §6: every cookie of blue's exact name is removed, two in a line or on several.
		{"two in a line", []string{c + "; x=1; " + CookieName + "=" + w}, []string{"x=1"}},
		{"two lines", []string{c, CookieName + "=" + w}, nil},
		// Proves SPEC §6: the name is matched exactly: a near name is another cookie and passes.
		{"lower case", []string{"__host-portalgun.session=" + w + "; " + c}, []string{"__host-portalgun.session=" + w}},
		{"longer", []string{CookieName + "x=" + w + "; " + c}, []string{CookieName + "x=" + w}},
		{"no equals", []string{CookieName + "; " + c}, []string{CookieName}},
		// Proves SPEC §6: blue's cookie with an empty or odd value is still removed.
		{"empty value", []string{CookieName + "=; a=1"}, []string{"a=1"}},
		{"spaces and tabs", []string{"a=1;\t " + c + " \t;b=2"}, []string{"a=1; b=2"}},
		// Proves SPEC §6: a line left with only empty pieces is dropped.
		{"left empty", []string{"; " + c + " ;;"}, nil},
		// Proves SPEC §6: odd cookies beside it pass as they came.
		{"odd beside", []string{"garbage; x=\"a\\\"b\"; " + c + "; y=\xc3\xa9; =z"}, []string{"garbage; x=\"a\\\"b\"; y=\xc3\xa9; =z"}},
		// Proves SPEC §6: no lines, no lines.
		{"none", nil, nil},
	}
}

func TestWithoutSession(t *testing.T) {
	for _, tc := range withoutSessionRows() {
		got := WithoutSession(tc.in)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if _, ok := SessionCookie(got); ok {
			t.Errorf("%s: the session cookie is still there", tc.name)
		}
	}
}

// Proves SPEC §6: WithoutSession never panics; what it returns holds no
// cookie of blue's name, every piece of it came from the input in order,
// and input without the cookie comes back unchanged.
func FuzzWithoutSession(f *testing.F) {
	for _, r := range withoutSessionRows() {
		a, b := "", ""
		if len(r.in) > 0 {
			a = r.in[0]
		}
		if len(r.in) > 1 {
			b = r.in[1]
		}
		f.Add(a, b)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		in := []string{a, b}
		got := WithoutSession(in)
		for _, line := range got {
			for part := range strings.SplitSeq(line, ";") {
				if isSessionPair(strings.Trim(part, " \t")) {
					t.Fatal("blue's cookie passed")
				}
			}
		}
		if !holdsSession(a) && !holdsSession(b) && !slices.Equal(got, in) {
			t.Fatalf("lines without the cookie changed: %q", got)
		}
		// Every piece kept is a piece of the input, in order.
		var src []string
		for _, line := range in {
			for part := range strings.SplitSeq(line, ";") {
				src = append(src, strings.Trim(part, " \t"))
			}
		}
		i := 0
		for _, line := range got {
			for part := range strings.SplitSeq(line, ";") {
				p := strings.Trim(part, " \t")
				for i < len(src) && src[i] != p {
					i++
				}
				if i == len(src) {
					t.Fatalf("a piece not from the input, or out of order: %q", p)
				}
				i++
			}
		}
	})
}

func setsBlueCookieRows() []struct {
	name string
	line string
	want bool
} {
	return []struct {
		name string
		line string
		want bool
	}{
		// Proves SPEC §6: a service's Set-Cookie of blue's exact name is removed.
		{"exact", "__Host-portalgun.session=evil; Path=/; Secure", true},
		// Proves SPEC §6: the name is compared without regard to case.
		{"lower", "__host-portalgun.session=evil", true},
		{"upper", "__HOST-PORTALGUN.SESSION=evil", true},
		// Proves SPEC §6: the name is trimmed of spaces and tabs.
		{"spaces", "  __Host-portalgun.session  =evil", true},
		{"tabs", "\t__Host-portalgun.session\t=evil", true},
		// Proves SPEC §6: any name that begins __host-portalgun. is blue's, not only the session's.
		{"other", "__Host-portalgun.other=x", true},
		{"prefix alone", "__Host-portalgun.=x", true},
		// Proves SPEC §6: a name that only resembles blue's passes.
		{"no dot", "__Host-portalgunx=1", false},
		{"before", "x__Host-portalgun.session=1", false},
		{"short", "__Host-portalgun=1", false},
		{"ordinary", "sid=abc; Path=/; HttpOnly", false},
		// Proves SPEC §6: the name is read from the pair before the first semicolon.
		{"in an attribute", "sid=1; __Host-portalgun.session=evil", false},
		{"value holds it", "sid=__Host-portalgun.session=evil", false},
		// Proves SPEC §6: a pair with no equals sign is read as a value with an empty name, as some browsers do.
		{"no equals, blue's", "__Host-portalgun.session; Path=/", true},
		{"no equals, other", "sid; Path=/", false},
		// Proves SPEC §6: an empty name whose value begins blue's prefix is removed, as some browsers would read it as blue's cookie.
		{"empty name", "=__Host-portalgun.session=x", true},
		{"empty name, spaced", " = __host-portalgun.session=x; Secure", true},
		{"empty name, other", "=sid=x", false},
		// Proves SPEC §6: an empty line passes (it sets nothing).
		{"empty", "", false},
	}
}

func TestSetsBlueCookie(t *testing.T) {
	for _, tc := range setsBlueCookieRows() {
		if got := SetsBlueCookie(tc.line); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Proves SPEC §6: SetsBlueCookie never panics, and removes every line whose
// trimmed name, or for an empty name its trimmed value, begins blue's
// prefix in any case, and no other.
func FuzzSetsBlueCookie(f *testing.F) {
	for _, r := range setsBlueCookieRows() {
		f.Add(r.line)
	}
	f.Fuzz(func(t *testing.T, line string) {
		got := SetsBlueCookie(line)
		pair, _, _ := strings.Cut(line, ";")
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			name, value = "", pair
		}
		look := strings.Trim(name, " \t")
		if look == "" {
			look = strings.Trim(value, " \t")
		}
		want := len(look) >= len(blueCookiePrefix) && strings.EqualFold(look[:len(blueCookiePrefix)], blueCookiePrefix) &&
			asciiOnly(look[:len(blueCookiePrefix)])
		if got != want {
			t.Fatalf("SetsBlueCookie(%q) = %v", line, got)
		}
	})
}

// asciiOnly reports whether s is ASCII; EqualFold also folds some
// non-ASCII letters, which the rule does not.
func asciiOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// Proves SPEC §6: the store lists every name that has a link or a session,
// live or not, once, in order; a session that outlived its link still
// names it.
func TestNames(t *testing.T) {
	a, b, c := mustName(t, "a.example.test"), mustName(t, "b.example.test"), mustName(t, "c.example.test")
	s := NewStore()
	if got := s.Names(); len(got) != 0 {
		t.Fatalf("an empty store names %v", got)
	}
	r := newRand()
	o := Options{TTL: time.Hour, Uses: 1, Session: 2 * time.Hour, Idle: time.Hour}
	tc, _, _ := s.NewLink(c, testEntry, o, t0, r)
	s.NewLink(a, testEntry, o, t0, r)
	s.NewLink(a, testEntry, o, t0, r)
	if _, _, _, err := s.Confirm(c, tc, t0, r); err != nil {
		t.Fatal(err)
	}
	// c's link is spent and pruned; its session lives on.
	s.Prune(t0.Add(time.Minute))
	tb, _, _ := s.NewLink(b, testEntry, o, t0.Add(time.Minute), r)
	_ = tb
	want := []names.Name{a, b, c}
	if got := s.Names(); !slices.Equal(got, want) {
		t.Fatalf("Names = %v, want %v", got, want)
	}
	s.RevokeAll(b)
	if got := s.Names(); !slices.Equal(got, []names.Name{a, c}) {
		t.Fatalf("after RevokeAll: %v", got)
	}
}
