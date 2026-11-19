package grant

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// Proves SPEC §10: a valid statement is accepted and round-trips to the same bytes.
func TestStatementRoundTrip(t *testing.T) {
	s := validStatement(t)
	p, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseStatement(p)
	if err != nil {
		t.Fatal(err)
	}
	if *back != *s {
		t.Fatalf("content changed: %+v", back)
	}
	again, _ := back.Marshal()
	equalBytes(t, p, again)
}

func TestStatementValidateRefusals(t *testing.T) {
	rows := []struct {
		name   string
		mutate func(s *Statement)
		format bool
		rule   string
	}{
		// Proves SPEC §10: statement format 0 is refused.
		{"format 0", func(s *Statement) { s.Format = 0 }, true, ""},
		// Proves SPEC §6 ("Proposed for phase N"): a statement in a format other than 3 is refused.
		{"format 2", func(s *Statement) { s.Format = 2 }, true, ""},
		{"format 6", func(s *Statement) { s.Format = 6 }, true, ""},
		// Proves SPEC §6 ("Proposed for phase P"): format 4, which the build before was written in, is another version and is refused.
		{"format 4", func(s *Statement) { s.Format = 4 }, true, ""},
		// Proves SPEC §6 ("Proposed for phase O"): format 3, which the build before was written in, is another version and is refused.
		{"format 3", func(s *Statement) { s.Format = 3 }, true, ""},
		// Proves SPEC §10: the statement's tunnel starts with "tunnel".
		{"tunnel not tunnel", func(s *Statement) { s.Tunnel = "www.example.test" }, false, ruleTunnel},
		// Proves SPEC §10: the statement's tunnel has a zone after the first label.
		{"tunnel one label", func(s *Statement) { s.Tunnel = "tunnel" }, false, ruleTunnel},
		// Proves SPEC §10: the statement's tunnel has no capital letter.
		{"tunnel capital", func(s *Statement) { s.Tunnel = "Tunnel.example.test" }, false, ruleTunnel},
		// Proves SPEC §10: the tunnel key is Ed25519, not P-256.
		{"key p256", func(s *Statement) { s.TunnelKey = newAdmin(t).Public().String() }, false, ruleKey},
		// Proves SPEC §10: the tunnel key is in its accepted form.
		{"key empty", func(s *Statement) { s.TunnelKey = "" }, false, ruleKey},
		// Proves SPEC §10: the statement's serial is at least 1.
		{"serial 0", func(s *Statement) { s.Serial = 0 }, false, ruleSerial},
		// Proves SPEC §10: the statement's signed time is at least 1.
		{"signed 0", func(s *Statement) { s.Signed = 0; s.Expires = 3 }, false, ruleSigned},
		// Proves SPEC §10: the statement expires after it is signed, not at the same time.
		{"expires equal signed", func(s *Statement) { s.Expires = s.Signed }, false, ruleExpires},
		// Proves SPEC §10: the statement expires after it is signed, not before.
		{"expires before signed", func(s *Statement) { s.Expires = 1 }, false, ruleExpires},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			s := validStatement(t)
			r.mutate(s)
			wantRefusal(t, s.Validate(), r.format, r.rule)
			if p, err := s.Marshal(); err == nil || p != nil {
				t.Fatal("Marshal wrote an invalid statement")
			}
		})
	}
}

// Proves SPEC §10: validating a missing statement does not panic.
func TestStatementNil(t *testing.T) {
	var s *Statement
	wantRefusal(t, s.Validate(), false, ruleNil)
}

func TestStatementSpelling(t *testing.T) {
	p, err := validStatement(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range spellingVariants(p, "tunnel", nil) {
		t.Run(name, func(t *testing.T) {
			// Proves SPEC §10: a statement not in the one spelling is refused.
			_, err := ParseStatement(in)
			checkRefused(t, name, err, variantWant(name, in, MaxStatement), in)
		})
	}
	// Proves SPEC §10: a string value written with a unicode escape is refused.
	esc := strings.Replace(string(p), `"tunnel.example.test"`, `"tunnel.exampl`+backslashU("0065")+`.test"`, 1)
	_, err = ParseStatement([]byte(esc))
	checkRefused(t, "escape in value", err, ErrSpelling, []byte(esc))
	// Proves SPEC §10: a statement that breaks a rule reports the rule.
	bad := validStatement(t)
	bad.Serial = 0
	_, err = ParseStatement(canonical(bad))
	wantRefusal(t, err, false, ruleSerial)
}

// Proves SPEC §10: a statement over MaxStatement is refused as too large before anything else.
func TestStatementSize(t *testing.T) {
	in := bytes.Repeat([]byte("x"), MaxStatement+1)
	_, err := ParseStatement(in)
	checkRefused(t, "size", err, ErrSize, in)
	_, err = ParseStatement(in[:MaxStatement])
	checkRefused(t, "at limit", err, ErrSpelling, in)
	if _, err := (&Statement{}).Marshal(); errors.Is(err, ErrSize) {
		t.Fatal("empty statement reported size")
	}
}
