package admin

import (
	"errors"
	"strings"
	"testing"
)

const (
	cAuth = "ca.example.test"
	cAcct = "https://ca.example.test/acct/1"
)

// Proves SPEC §9: a CAA record is the right one only if it is flag 0, issue, the authority and exactly the two parameters, in either order.
func TestCAAMatches(t *testing.T) {
	good := "ca.example.test; accounturi=" + cAcct + "; validationmethods=tls-alpn-01"
	rows := []struct {
		name string
		rec  CAARecord
		want bool
	}{
		// Proves SPEC §9: the record as printed matches.
		{"exact", CAARecord{0, "issue", good}, true},
		// Proves SPEC §9: the parameters may come in either order.
		{"swapped", CAARecord{0, "issue", "ca.example.test; validationmethods=tls-alpn-01; accounturi=" + cAcct}, true},
		// Proves SPEC §9: spaces and tabs around each part are allowed.
		{"spaces", CAARecord{0, "issue", " \tca.example.test\t;accounturi = " + cAcct + " ;\tvalidationmethods=tls-alpn-01 "}, true},
		// Proves SPEC §9: the authority's case does not matter.
		{"case", CAARecord{0, "issue", "CA.Example.Test; accounturi=" + cAcct + "; validationmethods=tls-alpn-01"}, true},
		// Proves SPEC §9: the critical flag is refused.
		{"flag", CAARecord{128, "issue", good}, false},
		// Proves SPEC §9: another tag is refused.
		{"tag", CAARecord{0, "issuewild", good}, false},
		// Proves SPEC §9: another issuer is refused.
		{"issuer", CAARecord{0, "issue", "other.example.test; accounturi=" + cAcct + "; validationmethods=tls-alpn-01"}, false},
		// Proves SPEC §9: another account is refused.
		{"account", CAARecord{0, "issue", "ca.example.test; accounturi=https://ca.example.test/acct/2; validationmethods=tls-alpn-01"}, false},
		// Proves SPEC §9: another validation method is refused.
		{"method", CAARecord{0, "issue", "ca.example.test; accounturi=" + cAcct + "; validationmethods=dns-01"}, false},
		// Proves SPEC §9: a missing parameter is refused.
		{"one parameter", CAARecord{0, "issue", "ca.example.test; accounturi=" + cAcct}, false},
		// Proves SPEC §9: an extra parameter is refused.
		{"three parameters", CAARecord{0, "issue", good + "; extra=1"}, false},
		// Proves SPEC §9: a repeated parameter is refused.
		{"repeated", CAARecord{0, "issue", "ca.example.test; accounturi=" + cAcct + "; accounturi=" + cAcct}, false},
		// Proves SPEC §9: no issuer is refused.
		{"no issuer", CAARecord{0, "issue", "; accounturi=" + cAcct + "; validationmethods=tls-alpn-01"}, false},
		// Proves SPEC §9: a value that does not parse is refused.
		{"unparsable", CAARecord{0, "issue", "ca.example.test; accounturi"}, false},
		// Proves SPEC §9: the deny-all record is not a static name's record.
		{"deny all", CAARecord{0, "issue", ";"}, false},
	}
	for _, row := range rows {
		if got := caaMatches(row.rec, cAuth, cAcct); got != row.want {
			t.Errorf("%s: got %v", row.name, got)
		}
	}
}

// Proves SPEC §9: a CAA value is read by RFC 8659 §4.2.
func TestParseCAAValue(t *testing.T) {
	rows := []struct {
		in      string
		issuer  string
		params  int
		wantErr bool
	}{
		// Proves SPEC §9: ";" alone is an empty issuer and no parameters.
		{";", "", 0, false},
		// Proves SPEC §9: an issuer alone is valid.
		{"ca.example.test", "ca.example.test", 0, false},
		// Proves SPEC §9: an empty value is valid.
		{"", "", 0, false},
		// Proves SPEC §9: an issuer then a bare semicolon is valid.
		{"ca.example.test ;  ", "ca.example.test", 0, false},
		// Proves SPEC §9: one parameter.
		{"ca.example.test;a=b", "ca.example.test", 1, false},
		// Proves SPEC §9: a parameter value may be empty.
		{"ca.example.test;a=", "ca.example.test", 1, false},
		// Proves SPEC §9: an issuer with a leading hyphen label is refused.
		{"-bad.example.test", "", 0, true},
		// Proves SPEC §9: a trailing semicolon after a parameter is refused.
		{"ca.example.test;a=b;", "", 0, true},
		// Proves SPEC §9: an empty issuer label is refused.
		{"a..b", "", 0, true},
		// Proves SPEC §9: a parameter without = is refused.
		{"ca.example.test;ab", "", 0, true},
		// Proves SPEC §9: a tag with a bad character is refused.
		{"ca.example.test;a_b=c", "", 0, true},
		// Proves SPEC §9: a value with a space inside is refused.
		{"ca.example.test;a=b c", "", 0, true},
		// Proves SPEC §9: a value with a control byte is refused.
		{"ca.example.test;a=b\x01", "", 0, true},
		// Proves SPEC §9: a value longer than the limit is refused.
		{"ca.example.test;a=" + strings.Repeat("x", MaxCAAValue), "", 0, true},
	}
	for _, row := range rows {
		v, err := ParseCAAValue(row.in)
		if (err != nil) != row.wantErr {
			t.Errorf("%q: err %v", row.in, err)
			continue
		}
		if err == nil && (v.Issuer != row.issuer || len(v.Params) != row.params) {
			t.Errorf("%q: %+v", row.in, v)
		}
		if err != nil && (!errors.Is(err, ErrCAAValue) || strings.Contains(err.Error(), "bad")) {
			t.Errorf("%q: error %v", row.in, err)
		}
	}
}

// Proves SPEC §9: ParseCAAValue never panics, and its errors hold no input.
func FuzzParseCAAValue(f *testing.F) {
	for _, s := range []string{"", ";", "ca.example.test; accounturi=https://x/1; validationmethods=tls-alpn-01", "a;b=c;d=e", "\t;\t=\t"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseCAAValue(s)
		if err != nil {
			if err.Error() != ErrCAAValue.Error() {
				t.Fatalf("error text differs")
			}
			return
		}
		if len(s) > MaxCAAValue {
			t.Fatal("long value accepted")
		}
		for _, p := range v.Params {
			if p.Tag == "" || strings.ContainsAny(p.Value, "; \t") {
				t.Fatalf("bad parameter %+v", p)
			}
		}
	})
}
