package admin

import (
	"errors"
	"strings"
)

// MaxCAAValue is the longest CAA value this program reads, in bytes.
const MaxCAAValue = 2048

// ErrCAAValue is returned for a CAA value that is not in the form RFC 8659
// §4.2 gives for the issue property. Its text is fixed and holds no input.
var ErrCAAValue = errors.New("admin: not a CAA issue value")

// CAAParam is one tag=value parameter of a CAA issue value.
type CAAParam struct{ Tag, Value string }

// CAAValue is a CAA issue value read by RFC 8659 §4.2: an issuer domain name,
// which may be empty, and parameters.
type CAAValue struct {
	Issuer string
	Params []CAAParam
}

func isWSP(c byte) bool { return c == ' ' || c == '\t' }

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// validLDHWord reports whether s is alphanumeric with hyphens only between
// alphanumeric characters: RFC 8659's label and tag.
func validLDHWord(s string) bool {
	if s == "" || !isAlnum(s[0]) || !isAlnum(s[len(s)-1]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlnum(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}

func validIssuerName(s string) bool {
	if s == "" {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !validLDHWord(l) {
			return false
		}
	}
	return true
}

func validParamValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == ';' {
			return false
		}
	}
	return true
}

func trimWSP(s string) string {
	i, j := 0, len(s)
	for i < j && isWSP(s[i]) {
		i++
	}
	for j > i && isWSP(s[j-1]) {
		j--
	}
	return s[i:j]
}

// ParseCAAValue reads the value of an issue property by RFC 8659 §4.2: an
// optional issuer domain name, then, after a semicolon, parameters separated
// by semicolons, each tag=value, with spaces and tabs allowed around each
// part. It is a pure function; the error holds no part of the input.
func ParseCAAValue(v string) (CAAValue, error) {
	var out CAAValue
	if len(v) > MaxCAAValue {
		return out, ErrCAAValue
	}
	semi := strings.IndexByte(v, ';')
	head := v
	rest := ""
	if semi >= 0 {
		head, rest = v[:semi], v[semi+1:]
	}
	head = trimWSP(head)
	if head != "" {
		if !validIssuerName(head) {
			return CAAValue{}, ErrCAAValue
		}
		out.Issuer = head
	}
	if semi < 0 {
		return out, nil
	}
	rest = trimWSP(rest)
	if rest == "" {
		return out, nil
	}
	for _, part := range strings.Split(rest, ";") {
		part = trimWSP(part)
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			return CAAValue{}, ErrCAAValue
		}
		tag, val := trimWSP(part[:eq]), trimWSP(part[eq+1:])
		if !validLDHWord(tag) || !validParamValue(val) {
			return CAAValue{}, ErrCAAValue
		}
		out.Params = append(out.Params, CAAParam{Tag: tag, Value: val})
	}
	return out, nil
}

// caaMatches reports whether rec is exactly the record a static name must
// carry (SPEC §9): flag 0, tag issue, the authority as issuer, and exactly
// the parameters accounturi=<account> and validationmethods=tls-alpn-01, in
// either order.
func caaMatches(rec CAARecord, authority, account string) bool {
	return caaMatchesMethod(rec, authority, account, "tls-alpn-01")
}

// caaMatchesMethod is caaMatches for a record that allows the one challenge
// method named: a wildcard's allows "dns-01".
func caaMatchesMethod(rec CAARecord, authority, account, method string) bool {
	if rec.Flag != 0 || rec.Tag != "issue" {
		return false
	}
	v, err := ParseCAAValue(rec.Value)
	if err != nil || !strings.EqualFold(v.Issuer, authority) || len(v.Params) != 2 {
		return false
	}
	var gotAccount, gotMethods bool
	for _, p := range v.Params {
		switch {
		case p.Tag == "accounturi" && p.Value == account && !gotAccount:
			gotAccount = true
		case p.Tag == "validationmethods" && p.Value == method && !gotMethods:
			gotMethods = true
		default:
			return false
		}
	}
	return gotAccount && gotMethods
}
