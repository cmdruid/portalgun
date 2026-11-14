package grant

import (
	"fmt"
	"strings"
	"testing"
)

// Proves SPEC §8: a report with no names served and none mapped is valid and
// writes both lists as [].
func TestReportServedEmpty(t *testing.T) {
	r := validReport(t)
	r.Served, r.Mapped = []Served{}, []Mapped{}
	p, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"served":[]`, `"mapped":[]`} {
		if !strings.Contains(string(p), s) {
			t.Fatalf("%s missing from %s", s, p)
		}
	}
	if _, err := ParseReport(p); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §8: a report's served and mapped lists read back whole, in the
// one spelling, with an absent owner left absent.
func TestReportServedRoundTrip(t *testing.T) {
	r := validReport(t)
	p, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseReport(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Served) != 3 || back.Served[0].To.Port != 8080 || back.Served[0].To.Kind != "port" ||
		*back.Served[0].Owner != 1002 || back.Served[2].Owner != nil ||
		len(back.Mapped) != 2 || back.Mapped[1].Owner.Name != "carol" || back.Mapped[1].Port != 20001 {
		t.Fatalf("content changed: %+v %+v", back.Served, back.Mapped)
	}
	again, _ := back.Marshal()
	equalBytes(t, p, again)
}

func servedN(n int) []Served {
	out := make([]Served, n)
	for i := range out {
		out[i] = Served{Name: fmt.Sprintf("s%05d.example.test", i), To: Destination{Kind: DestPort, Port: 80}}
	}
	return out
}

func mappedN(n int) []Mapped {
	out := make([]Mapped, n)
	for i := range out {
		out[i] = Mapped{Name: fmt.Sprintf("%s%c%c.w.example.test", "aaaaaaaaaaaaaa", 'a'+byte(i/26), 'a'+byte(i%26)),
			Port: 20000, Owner: Account{Name: "carol", UID: 1002}}
	}
	return out
}

func TestReportServedRefusals(t *testing.T) {
	rows := []struct {
		name   string
		mutate func(r *Report)
		rule   string
	}{
		// Proves SPEC §8: the served list is present, never null.
		{"served null", func(r *Report) { r.Served = nil }, ruleServedNil},
		// Proves SPEC §8: the mapped list is present, never null.
		{"mapped null", func(r *Report) { r.Mapped = nil }, ruleMappedNil},
		// Proves SPEC §8: the served list is in ascending order of name.
		{"served unsorted", func(r *Report) { r.Served[0], r.Served[1] = r.Served[1], r.Served[0] }, ruleServedOrder},
		// Proves SPEC §8: no name is served twice.
		{"served twice", func(r *Report) { r.Served[1].Name = r.Served[0].Name }, ruleServedDup},
		// Proves SPEC §8: a served name is a valid name.
		{"served name capital", func(r *Report) { r.Served[2].Name = "Web.example.test" }, ruleServedName},
		// Proves SPEC §8: a served name is not empty.
		{"served name empty", func(r *Report) { r.Served[0].Name = "" }, ruleServedName},
		// Proves SPEC §8: only a destination of kind port is valid for now.
		{"destination socket", func(r *Report) { r.Served[0].To.Kind = "socket" }, ruleDestKind},
		// Proves SPEC §8: a destination has a kind.
		{"destination no kind", func(r *Report) { r.Served[0].To.Kind = "" }, ruleDestKind},
		// Proves SPEC §8: a destination's port is at least 1.
		{"destination port 0", func(r *Report) { r.Served[0].To.Port = 0 }, ruleDestPort},
		// Proves SPEC §8: a destination's port is at most 65535.
		{"destination port 65536", func(r *Report) { r.Served[0].To.Port = 65536 }, ruleDestPort},
		// Proves SPEC §8: an owner's number is not 0.
		{"owner 0", func(r *Report) { r.Served[0].Owner = uidp(0) }, ruleOwnerUID},
		// Proves SPEC §8: an owner's number is not 65534.
		{"owner 65534", func(r *Report) { r.Served[0].Owner = uidp(65534) }, ruleOwnerUID},
		// Proves SPEC §8: a report serves at most MaxServed names (one too many).
		{"too many served", func(r *Report) { r.Served = servedN(MaxServed + 1) }, ruleServedMany},
		// Proves SPEC §8: the mapped list is in ascending order of name.
		{"mapped unsorted", func(r *Report) { r.Mapped[0], r.Mapped[1] = r.Mapped[1], r.Mapped[0] }, ruleMappedOrder},
		// Proves SPEC §8: no name is mapped twice.
		{"mapped twice", func(r *Report) { r.Mapped[1].Name = r.Mapped[0].Name }, ruleMappedDup},
		// Proves SPEC §8: a mapped name is a valid name.
		{"mapped name capital", func(r *Report) { r.Mapped[1].Name = "Bbbbbbbbbbbbbbb3.w.example.test" }, ruleMappedName},
		// Proves SPEC §8: a mapped port is at least 1024.
		{"mapped port 1023", func(r *Report) { r.Mapped[0].Port = 1023 }, ruleMappedPort},
		// Proves SPEC §8: a mapped port is at most 65535.
		{"mapped port 65536", func(r *Report) { r.Mapped[0].Port = 65536 }, ruleMappedPort},
		// Proves SPEC §8: a mapping's owner is an account as in a grant (name).
		{"mapped owner name", func(r *Report) { r.Mapped[0].Owner.Name = "Carol" }, ruleAccountName},
		// Proves SPEC §8: a mapping's owner is an account as in a grant (number).
		{"mapped owner uid 0", func(r *Report) { r.Mapped[0].Owner.UID = 0 }, ruleAccountUID},
		// Proves SPEC §8: a report has at most 256 mappings (257 refused).
		{"257 mapped", func(r *Report) { r.Mapped = mappedN(MaxMapped + 1) }, ruleMappedMany},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r := validReport(t)
			row.mutate(r)
			wantRefusal(t, r.Validate(), false, row.rule)
			if p, err := r.Marshal(); err == nil || p != nil {
				t.Fatal("Marshal wrote an invalid report")
			}
		})
	}
}

// Proves SPEC §8: the lists of a report are accepted at their edge: 2048
// served names and 256 mappings, a served name with no owner, a mapped port
// at either end of the allowed range, and a destination at either end.
func TestReportServedEdgesAccepted(t *testing.T) {
	r := validReport(t)
	r.Served = servedN(MaxServed)
	r.Served[0].To.Port = 65535
	r.Served[1].To.Port = 1
	r.Mapped = mappedN(MaxMapped)
	r.Mapped[0].Port, r.Mapped[1].Port = 1024, 65535
	p, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(p); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §8: a list written as null is refused by ParseReport, whatever
// the rest of the payload.
func TestReportServedNullSpelling(t *testing.T) {
	p, err := validReport(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	s := string(p)
	i := strings.Index(s, `"served":[`)
	j := strings.Index(s, `,"mapped":`)
	if i < 0 || j < i {
		t.Fatalf("payload: %s", s)
	}
	nullServed := s[:i] + `"served":null` + s[j:]
	k := strings.Index(s, `"mapped":[`)
	nullMapped := s[:k] + `"mapped":null}`
	for name, in := range map[string]string{"served": nullServed, "mapped": nullMapped} {
		if _, err := ParseReport([]byte(in)); err == nil {
			t.Fatalf("%s: null accepted", name)
		}
	}
}
