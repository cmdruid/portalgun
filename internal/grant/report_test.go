package grant

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

// Proves SPEC §10: a valid report is accepted and round-trips to the same bytes.
func TestReportRoundTrip(t *testing.T) {
	r := validReport(t)
	p, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseReport(p)
	if err != nil {
		t.Fatal(err)
	}
	if back.Grant.Serial != 7 || len(back.Served) != 4 || !back.Certificates[1].Wildcard || back.Counts.Alarms != 3 {
		t.Fatalf("content changed: %+v", back)
	}
	again, _ := back.Marshal()
	equalBytes(t, p, again)
}

// Proves SPEC §10: a report with nothing held and empty lists is valid and writes them as [].
func TestReportEmpty(t *testing.T) {
	r := &Report{Format: Format, PortalKey: newKeyText(t), Time: 5, StateCreated: 4,
		Certificates: []Certificate{}, Links: []LinkUse{}, Served: []Served{}}
	p, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"certificates":[]`, `"links":[]`, `"served":[]`} {
		if !strings.Contains(string(p), s) {
			t.Fatalf("%s missing from %s", s, p)
		}
	}
	back, err := ParseReport(p)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.Marshal()
	equalBytes(t, p, again)
}

// Proves SPEC §10: the limits of each field are inclusive.
func TestReportBoundariesAccepted(t *testing.T) {
	r := validReport(t)
	r.Certificates[0].LastError = strings.Repeat("e", 200)
	r.Certificates[0].Failures = 1_000_000
	r.LastRefusal.Reason = strings.Repeat("r", 100)
	r.Links[0].Used, r.Links[0].Sessions = MaxLinkUses, MaxSessionsPerName
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	r.Certificates = []Certificate{{Name: "x.example.test"}, {Name: "x.example.test", Wildcard: true}}
	if err := r.Validate(); err != nil {
		t.Fatalf("plain then wildcard of one name: %v", err)
	}
	r.Grant, r.Statement, r.LastRefusal = nil, nil, nil
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestReportValidateRefusals(t *testing.T) {
	padded := base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	rows := []struct {
		name   string
		mutate func(r *Report)
		format bool
		rule   string
	}{
		// Proves SPEC §10: report format 0 is refused.
		{"format 0", func(r *Report) { r.Format = 0 }, true, ""},
		// Proves SPEC §6 ("Proposed for phase N"): a report in a format other than 3 is refused.
		{"format 1", func(r *Report) { r.Format = 1 }, true, ""},
		{"format 2", func(r *Report) { r.Format = 2 }, true, ""},
		{"format 6", func(r *Report) { r.Format = 6 }, true, ""},
		// Proves SPEC §6 ("Proposed for phase P"): format 4, which the build before was written in, is another version and is refused.
		{"format 4", func(r *Report) { r.Format = 4 }, true, ""},
		// Proves SPEC §6 ("Proposed for phase O"): format 3, which the build before was written in, is another version and is refused.
		{"format 3", func(r *Report) { r.Format = 3 }, true, ""},
		// Proves SPEC §10: the machine key is Ed25519, not P-256.
		{"key p256", func(r *Report) { r.PortalKey = newAdmin(t).Public().String() }, false, ruleKey},
		// Proves SPEC §10: time is at least 1.
		{"time 0", func(r *Report) { r.Time = 0 }, false, ruleReportTime},
		// Proves SPEC §10: state_created is at least 1.
		{"state created 0", func(r *Report) { r.StateCreated = 0 }, false, ruleReportTime},
		// Proves SPEC §10: a held grant's serial is at least 1.
		{"grant serial 0", func(r *Report) { r.Grant.Serial = 0 }, false, ruleHeldSerial},
		// Proves SPEC §10: a held statement's serial is at least 1.
		{"statement serial 0", func(r *Report) { r.Statement.Serial = 0 }, false, ruleHeldSerial},
		// Proves SPEC §10: a held hash is 32 bytes, not 31.
		{"hash 31 bytes", func(r *Report) { r.Grant.Hash = base64.RawURLEncoding.EncodeToString(make([]byte, 31)) }, false, ruleHeldHash},
		// Proves SPEC §10: a held hash is 32 bytes, not 33.
		{"hash 33 bytes", func(r *Report) { r.Statement.Hash = base64.RawURLEncoding.EncodeToString(make([]byte, 33)) }, false, ruleHeldHash},
		// Proves SPEC §10: a held hash has no padding.
		{"hash padded", func(r *Report) { r.Grant.Hash = padded }, false, ruleHeldHash},
		// Proves SPEC §10: a held hash is not empty.
		{"hash empty", func(r *Report) { r.Statement.Hash = "" }, false, ruleHeldHash},
		// Proves SPEC §10: certificates is not nil.
		{"certificates nil", func(r *Report) { r.Certificates = nil }, false, ruleCertsNil},
		// Proves SPEC §10: certificates are in order of name.
		{"certificates out of order", func(r *Report) {
			r.Certificates[0], r.Certificates[1] = r.Certificates[1], r.Certificates[0]
		}, false, ruleCertOrder},
		// Proves SPEC §10: for one name, the plain certificate comes before the wildcard.
		{"wildcard before plain", func(r *Report) {
			r.Certificates = []Certificate{{Name: "x.example.test", Wildcard: true}, {Name: "x.example.test"}}
		}, false, ruleCertOrder},
		// Proves SPEC §10: no two certificates are alike in name and wildcard.
		{"certificate duplicate", func(r *Report) { r.Certificates[1] = r.Certificates[0] }, false, ruleCertDup},
		// Proves SPEC §10: a certificate's name is a valid name.
		{"certificate name capital", func(r *Report) { r.Certificates[0].Name = "A.example.test" }, false, ruleCertName},
		// Proves SPEC §10: not_after is not negative.
		{"not_after negative", func(r *Report) { r.Certificates[0].NotAfter = -1 }, false, ruleCertNumber},
		// Proves SPEC §10: last_attempt is not negative.
		{"last_attempt negative", func(r *Report) { r.Certificates[0].LastAttempt = -1 }, false, ruleCertNumber},
		// Proves SPEC §10: failures is not negative.
		{"failures negative", func(r *Report) { r.Certificates[0].Failures = -1 }, false, ruleCertNumber},
		// Proves SPEC §10: failures is at most 1,000,000.
		{"failures too many", func(r *Report) { r.Certificates[0].Failures = 1_000_001 }, false, ruleCertNumber},
		// Proves SPEC §10: last_error is at most 200 bytes.
		{"last_error 201 bytes", func(r *Report) { r.Certificates[0].LastError = strings.Repeat("e", 201) }, false, ruleCertError},
		// Proves SPEC §10: last_error holds only printable ASCII, no control character.
		{"last_error control", func(r *Report) { r.Certificates[0].LastError = "bad" + string(rune(1)) }, false, ruleCertError},
		// Proves SPEC §10: last_error holds only printable ASCII, no newline.
		{"last_error newline", func(r *Report) { r.Certificates[0].LastError = "a\nb" }, false, ruleCertError},
		// Proves SPEC §10: last_error holds only printable ASCII, no delete character.
		{"last_error delete", func(r *Report) { r.Certificates[0].LastError = "a" + string(rune(0x7f)) }, false, ruleCertError},
		// Proves SPEC §10: last_error holds only printable ASCII, no other character.
		{"last_error non-ascii", func(r *Report) { r.Certificates[0].LastError = "café" }, false, ruleCertError},
		// Proves SPEC §10: a refusal's what is grant or statement.
		{"refusal what report", func(r *Report) { r.LastRefusal.What = "report" }, false, ruleRefusalWhat},
		// Proves SPEC §10: a refusal's what is not empty.
		{"refusal what empty", func(r *Report) { r.LastRefusal.What = "" }, false, ruleRefusalWhat},
		// Proves SPEC §10: a refusal's serial is not negative.
		{"refusal serial negative", func(r *Report) { r.LastRefusal.Serial = -1 }, false, ruleRefusalSerial},
		// Proves SPEC §10: a refusal's reason is at least 1 byte.
		{"refusal reason empty", func(r *Report) { r.LastRefusal.Reason = "" }, false, ruleRefusalReason},
		// Proves SPEC §10: a refusal's reason is at most 100 bytes.
		{"refusal reason 101 bytes", func(r *Report) { r.LastRefusal.Reason = strings.Repeat("r", 101) }, false, ruleRefusalReason},
		// Proves SPEC §10: a refusal's reason is printable ASCII.
		{"refusal reason control", func(r *Report) { r.LastRefusal.Reason = "x\ty" }, false, ruleRefusalReason},
		// Proves SPEC §10: a refusal's time is at least 1.
		{"refusal time 0", func(r *Report) { r.LastRefusal.Time = 0 }, false, ruleRefusalTime},
		// Proves SPEC §10: links is not nil.
		{"links nil", func(r *Report) { r.Links = nil }, false, ruleLinksNil},
		// Proves SPEC §6 ("Proposed for phase N"): a reported link's identifier is 32 lower-case hex digits.
		{"link id capital", func(r *Report) { r.Links[0].ID = strings.Repeat("A", 32) }, false, ruleLinkRowID},
		// Proves SPEC §6 ("Proposed for phase N"): a reported link's identifier has 32 digits, not 31.
		{"link id 31", func(r *Report) { r.Links[0].ID = strings.Repeat("a", 31) }, false, ruleLinkRowID},
		// Proves SPEC §6 ("Proposed for phase N"): a reported link's uses are at least 0.
		{"used negative", func(r *Report) { r.Links[0].Used = -1 }, false, ruleLinkCount},
		// Proves SPEC §6 ("Proposed for phase N"): a reported link's uses are at most 10.
		{"used 11", func(r *Report) { r.Links[0].Used = 11 }, false, ruleLinkCount},
		// Proves SPEC §6 ("Proposed for phase N"): a reported link's sessions are at least 0.
		{"sessions negative", func(r *Report) { r.Links[0].Sessions = -1 }, false, ruleLinkCount},
		// Proves SPEC §6 ("Proposed for phase N"): a reported link's sessions are at most 1024.
		{"sessions 1025", func(r *Report) { r.Links[0].Sessions = 1025 }, false, ruleLinkCount},
		// Proves SPEC §6 ("Proposed for phase N"): no reported link appears twice.
		{"link id twice", func(r *Report) { r.Links[1].ID = r.Links[0].ID }, false, ruleLinkDup},
		// Proves SPEC §6 ("Proposed for phase N"): reported links are in ascending order of identifier.
		{"links out of order", func(r *Report) { r.Links[0], r.Links[1] = r.Links[1], r.Links[0] }, false, ruleLinkOrder},
		// Proves SPEC §6 ("Proposed for phase N"): a report holds at most 300 links.
		{"301 links", func(r *Report) {
			r.Links = nil
			for i := range MaxLinks + 1 {
				r.Links = append(r.Links, LinkUse{ID: hexID(i)})
			}
		}, false, ruleLinksReported},
		// Proves SPEC §6 ("Proposed for phase N"): links_from is not negative.
		{"links_from negative", func(r *Report) { r.LinksFrom = -1 }, false, ruleLinksFrom},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r := validReport(t)
			row.mutate(r)
			wantRefusal(t, r.Validate(), row.format, row.rule)
			if p, err := r.Marshal(); err == nil || p != nil {
				t.Fatal("Marshal wrote an invalid report")
			}
		})
	}
}

// Proves SPEC §10: validating a missing report does not panic.
func TestReportNil(t *testing.T) {
	var r *Report
	wantRefusal(t, r.Validate(), false, ruleNil)
}

func TestReportSpelling(t *testing.T) {
	r := validReport(t)
	p, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	nilCerts := validReport(t)
	nilCerts.Certificates = nil
	null := canonical(nilCerts)
	for name, in := range spellingVariants(p, "grant", null) {
		t.Run(name, func(t *testing.T) {
			// Proves SPEC §10: a report not in the one spelling is refused.
			_, err := ParseReport(in)
			checkRefused(t, name, err, variantWant(name, in, MaxReport), in)
		})
	}
	// Proves SPEC §10: an empty list written as null is refused as a spelling.
	nilLinks := validReport(t)
	nilLinks.Links = nil
	for _, in := range [][]byte{canonical(nilLinks), []byte(strings.Replace(string(p), `"what":"grant"`, `"what":"gr`+backslashU("0061")+`nt"`, 1))} {
		if _, err := ParseReport(in); err == nil {
			t.Fatal("accepted")
		}
	}
	// Proves SPEC §10: a report that breaks a rule reports the rule.
	bad := validReport(t)
	bad.Time = 0
	_, err = ParseReport(canonical(bad))
	wantRefusal(t, err, false, ruleReportTime)
	// Proves SPEC §10: a number that overflows its field is a spelling error.
	big := strings.Replace(string(p), `"time":1500`, `"time":99999999999999999999`, 1)
	_, err = ParseReport([]byte(big))
	checkRefused(t, "overflow", err, ErrSpelling, []byte(big))
	// Proves SPEC §10: a negative number for an unsigned count is a spelling error.
	neg := strings.Replace(string(p), `"alarms":3`, `"alarms":-3`, 1)
	_, err = ParseReport([]byte(neg))
	checkRefused(t, "negative unsigned", err, ErrSpelling, []byte(neg))
}

// Proves SPEC §10: a report over MaxReport is refused as too large before anything else.
func TestReportSize(t *testing.T) {
	in := bytes.Repeat([]byte("x"), MaxReport+1)
	_, err := ParseReport(in)
	checkRefused(t, "size", err, ErrSize, in)
	_, err = ParseReport(in[:MaxReport])
	checkRefused(t, "at limit", err, ErrSpelling, in)

	// Proves SPEC §11 ("Sizes"): a report that would only reach MaxReport by
	// listing more certificates than a machine holds names is refused for
	// their number first; no valid report comes near MaxReport
	// (TestWorstReportFitsAtMaxNames).
	r := validReport(t)
	r.Certificates = nil
	for i := 0; i < 9000; i++ {
		r.Certificates = append(r.Certificates, Certificate{Name: fmt.Sprintf("c%05d.example.test", i), LastAttempt: 1000000000, NotAfter: 1000000000})
	}
	_, err = r.Marshal()
	wantRefusal(t, err, false, ruleCertsMany)
}
