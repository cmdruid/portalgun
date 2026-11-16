package grant

import (
	"bytes"
	"encoding/base64"
	"errors"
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
	if back.Grant.Serial != 7 || len(back.Requests) != 3 || !back.Certificates[1].Wildcard || back.Counts.Alarms != 3 {
		t.Fatalf("content changed: %+v", back)
	}
	again, _ := back.Marshal()
	equalBytes(t, p, again)
}

// Proves SPEC §10: a report with nothing held and empty lists is valid and writes them as [].
func TestReportEmpty(t *testing.T) {
	r := &Report{Format: 1, PortalKey: newKeyText(t), Time: 5, StateCreated: 4,
		Certificates: []Certificate{}, Links: []LinkUse{}, Requests: []Request{}, Served: []Served{}}
	p, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"certificates":[]`, `"links":[]`, `"requests":[]`, `"served":[]`} {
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
	r.Requests = nil
	for i := 0; i < 16; i++ {
		r.Requests = append(r.Requests, Request{ID: hexID(i + 1), Name: "x.example.test", Port: 1024, Mode: ModeOpen,
			Account: Account{Name: "u", UID: uint32(1000 + i/4)}, Made: 1})
	}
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
	manyRequests := func(n int, uid func(i int) uint32) []Request {
		var out []Request
		for i := 0; i < n; i++ {
			out = append(out, Request{ID: hexID(i + 1), Name: "x.example.test", Port: 2000, Mode: ModeOpen,
				Account: Account{Name: "u", UID: uid(i)}, Made: 1})
		}
		return out
	}
	padded := base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	rows := []struct {
		name   string
		mutate func(r *Report)
		format bool
		rule   string
	}{
		// Proves SPEC §10: report format 0 is refused.
		{"format 0", func(r *Report) { r.Format = 0 }, true, ""},
		// Proves SPEC §10: a report format newer than this program reads is refused.
		{"format 3", func(r *Report) { r.Format = NewestFormat + 1 }, true, ""},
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
			for i := range MaxCredentials + 1 {
				r.Links = append(r.Links, LinkUse{ID: hexID(i)})
			}
		}, false, ruleLinksReported},
		// Proves SPEC §6 ("Proposed for phase N"): links_from is not negative.
		{"links_from negative", func(r *Report) { r.LinksFrom = -1 }, false, ruleLinksFrom},
		// Proves SPEC §10: requests is not nil.
		{"requests nil", func(r *Report) { r.Requests = nil }, false, ruleRequestsNil},
		// Proves SPEC §10: at most 16 requests.
		{"17 requests", func(r *Report) {
			r.Requests = manyRequests(17, func(i int) uint32 { return uint32(1000 + i/4) })
		}, false, ruleRequestsMany},
		// Proves SPEC §10: no more than four requests from one UID.
		{"five requests one uid", func(r *Report) {
			r.Requests = manyRequests(5, func(i int) uint32 { return 1000 })
		}, false, ruleRequestUID},
		// Proves SPEC §10: no request ID appears twice.
		{"request id twice", func(r *Report) { r.Requests[1].ID = r.Requests[0].ID }, false, ruleRequestDup},
		// Proves SPEC §10: requests are in ascending order of ID.
		{"requests out of order", func(r *Report) { r.Requests[0], r.Requests[1] = r.Requests[1], r.Requests[0] }, false, ruleRequestOrder},
		// Proves SPEC §10: a request ID is lower-case hex, no capital digit.
		{"id capital hex", func(r *Report) { r.Requests[0].ID = strings.Repeat("A", 32) }, false, ruleRequestID},
		// Proves SPEC §10: a request ID has 32 digits, not 31.
		{"id 31 digits", func(r *Report) { r.Requests[0].ID = strings.Repeat("a", 31) }, false, ruleRequestID},
		// Proves SPEC §10: a request ID has 32 digits, not 33.
		{"id 33 digits", func(r *Report) { r.Requests[0].ID = strings.Repeat("a", 33) }, false, ruleRequestID},
		// Proves SPEC §10: a request ID is hex, not another letter.
		{"id not hex", func(r *Report) { r.Requests[0].ID = strings.Repeat("g", 32) }, false, ruleRequestID},
		// Proves SPEC §10: a request's name is a valid name.
		{"request name capital", func(r *Report) { r.Requests[0].Name = "X.example.test" }, false, ruleRequestName},
		// Proves SPEC §10: a request's port is at least 1024.
		{"request port 1023", func(r *Report) { r.Requests[0].Port = 1023 }, false, ruleRequestPort},
		// Proves SPEC §10: a request's port is at most 65535.
		{"request port 65536", func(r *Report) { r.Requests[0].Port = 65536 }, false, ruleRequestPort},
		// Proves SPEC §10: a request's mode is open or link.
		{"request mode login", func(r *Report) { r.Requests[0].Mode = "login" }, false, ruleRequestMode},
		// Proves SPEC §10: a request's account name follows the grant's pattern.
		{"request account capital", func(r *Report) { r.Requests[0].Account.Name = "Alice" }, false, ruleAccountName},
		// Proves SPEC §10: a request's account UID is not 0.
		{"request uid 0", func(r *Report) { r.Requests[0].Account.UID = 0 }, false, ruleAccountUID},
		// Proves SPEC §10: a request's account UID is not 65534.
		{"request uid 65534", func(r *Report) { r.Requests[0].Account.UID = 65534 }, false, ruleAccountUID},
		// Proves SPEC §10: a request's made time is at least 1.
		{"request made 0", func(r *Report) { r.Requests[0].Made = 0 }, false, ruleRequestMade},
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

	r := validReport(t)
	r.Certificates = nil
	for i := 0; i < 9000; i++ {
		r.Certificates = append(r.Certificates, Certificate{Name: fmt.Sprintf("c%05d.example.test", i), LastAttempt: 1000000000, NotAfter: 1000000000})
	}
	if _, err := r.Marshal(); !errors.Is(err, ErrSize) {
		t.Fatalf("Marshal: %v", err)
	}
}
