package grant

import (
	"fmt"
	"strings"
	"testing"
)

// Proves SPEC §8: a report with no names served is valid and writes the list
// as [].
func TestReportServedEmpty(t *testing.T) {
	r := validReport(t)
	r.Served = []Served{}
	p, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"served":[]`} {
		if !strings.Contains(string(p), s) {
			t.Fatalf("%s missing from %s", s, p)
		}
	}
	if _, err := ParseReport(p); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §8: a report's served list reads back whole, in the one
// spelling, with an absent owner left absent.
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
		*back.Served[0].Owner != 1002 || back.Served[2].Owner != nil {
		t.Fatalf("content changed: %+v", back.Served)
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

func TestReportServedRefusals(t *testing.T) {
	rows := []struct {
		name   string
		mutate func(r *Report)
		rule   string
	}{
		// Proves SPEC §8: the served list is present, never null.
		{"served null", func(r *Report) { r.Served = nil }, ruleServedNil},
		// Proves SPEC §8: the served list is in ascending order of name.
		{"served unsorted", func(r *Report) { r.Served[0], r.Served[1] = r.Served[1], r.Served[0] }, ruleServedOrder},
		// Proves SPEC §8: no name is served twice.
		{"served twice", func(r *Report) { r.Served[1].Name = r.Served[0].Name }, ruleServedDup},
		// Proves SPEC §8: a served name is a valid name.
		{"served name capital", func(r *Report) { r.Served[2].Name = "Web.example.test" }, ruleServedName},
		// Proves SPEC §8: a served name is not empty.
		{"served name empty", func(r *Report) { r.Served[0].Name = "" }, ruleServedName},
		// Proves SPEC §8: a destination's kind is port or socket, no other.
		{"destination pipe", func(r *Report) { r.Served[0].To.Kind = "pipe" }, ruleDestKind},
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
// served names, a served name with no owner, and a destination at either end.
func TestReportServedEdgesAccepted(t *testing.T) {
	r := validReport(t)
	r.Served = servedN(MaxServed)
	r.Served[0].To.Port = 65535
	r.Served[1].To.Port = 1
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
	if i < 0 {
		t.Fatalf("payload: %s", s)
	}
	if _, err := ParseReport([]byte(s[:i] + `"served":null}`)); err == nil {
		t.Fatal("null served accepted")
	}
}

// The words of a served socket or port (SPEC §6, "Proposed for phase N",
// N-11): a socket's path word and the last connection's word are from the
// fixed lists, a port has no path word, and its connection words are a
// port's.
func TestReportServedWords(t *testing.T) {
	sock := func(r *Report) { r.Served[0].To = Destination{Kind: DestSocket, Socket: "/run/s/s.sock"} }
	rows := []struct {
		name   string
		mutate func(r *Report)
		rule   string // "" when the report is valid
	}{
		// Proves SPEC §6 ("Proposed for phase N"): a socket carries its walk's word.
		{"socket path ok", func(r *Report) { sock(r); r.Served[0].Path = WordOK }, ""},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's walk word may be a refusal's.
		{"socket path owned by blue", func(r *Report) { sock(r); r.Served[0].Path = WordOwnedByBlue }, ""},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's last connection is a connection's word.
		{"socket connect nothing listening", func(r *Report) { sock(r); r.Served[0].Connect = WordNothingListening }, ""},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's last connection may be a walk's word.
		{"socket connect symbolic link", func(r *Report) { sock(r); r.Served[0].Connect = WordSymlink }, ""},
		// Proves SPEC §6 ("Proposed for phase N"): a port's last connection is a port's word.
		{"port connect timed out", func(r *Report) { r.Served[0].Connect = WordTimedOut }, ""},
		// Proves SPEC §6 ("Proposed for phase N"): a state word is not one of the fixed words.
		{"socket path free text", func(r *Report) { sock(r); r.Served[0].Path = "fine" }, ruleStateWord},
		// Proves SPEC §6 ("Proposed for phase N"): a connection's own word is not a walk's.
		{"socket path nothing listening", func(r *Report) { sock(r); r.Served[0].Path = WordNothingListening }, ruleStateWord},
		// Proves SPEC §6 ("Proposed for phase N"): a connection word is one of the fixed words.
		{"socket connect free text", func(r *Report) { sock(r); r.Served[0].Connect = "OK" }, ruleStateWord},
		// Proves SPEC §6 ("Proposed for phase N"): a port has no path word.
		{"port with path", func(r *Report) { r.Served[0].Path = WordOK }, ruleServedPath},
		// Proves SPEC §6 ("Proposed for phase N"): a port's connection word is not a walk's.
		{"port connect symbolic link", func(r *Report) { r.Served[0].Connect = WordSymlink }, ruleStateWord},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r := validReport(t)
			row.mutate(r)
			if row.rule == "" {
				p, err := r.Marshal()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ParseReport(p); err != nil {
					t.Fatal(err)
				}
				return
			}
			wantRefusal(t, r.Validate(), false, row.rule)
		})
	}
}
