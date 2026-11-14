package dnsanswer

import (
	"slices"
	"testing"

	"github.com/miekg/dns"
)

const (
	nameW = "_acme-challenge.w.example.test."
	nameX = "_acme-challenge.x.example.test."
)

func txts(rrs []dns.RR) []string {
	var out []string
	for _, rr := range rrs {
		out = append(out, rr.(*dns.TXT).Txt...)
	}
	return out
}

func TestAnswer(t *testing.T) {
	held := Held{
		nameW: {"one", "two"},
		nameX: nil,
	}
	for _, tc := range []struct {
		name  string
		q     string
		qtype uint16
		class uint16
		held  Held
		rcode int
		want  []string
	}{
		// Proves SPEC §8: a TXT question at a challenge name gets every value held.
		{"txt, two values", nameW, dns.TypeTXT, dns.ClassINET, held, dns.RcodeSuccess, []string{"one", "two"}},
		// Proves SPEC §8: a TXT question at a challenge name with no value gets an empty answer.
		{"txt, none held", nameX, dns.TypeTXT, dns.ClassINET, held, dns.RcodeSuccess, nil},
		// Proves SPEC §8: a challenge name with no entry in the set is not a challenge name.
		{"txt, unknown label", "_acme-challenge.y.example.test.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: names are compared without regard to letter case.
		{"txt, mixed case", "_ACME-Challenge.W.Example.TEST.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeSuccess, []string{"one", "two"}},
		// Proves SPEC §8: names are compared without regard to letter case, whichever side is capitalised.
		{"txt, mixed case held", nameW, dns.TypeTXT, dns.ClassINET, Held{"_Acme-CHALLENGE.w.Example.test": {"v"}}, dns.RcodeSuccess, []string{"v"}},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer.
		{"a at challenge name", nameW, dns.TypeA, dns.ClassINET, held, dns.RcodeSuccess, nil},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer.
		{"aaaa at challenge name", nameW, dns.TypeAAAA, dns.ClassINET, held, dns.RcodeSuccess, nil},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer.
		{"ns at challenge name", nameW, dns.TypeNS, dns.ClassINET, held, dns.RcodeSuccess, nil},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer.
		{"soa at challenge name", nameW, dns.TypeSOA, dns.ClassINET, held, dns.RcodeSuccess, nil},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer.
		{"cname at challenge name", nameW, dns.TypeCNAME, dns.ClassINET, held, dns.RcodeSuccess, nil},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer.
		{"caa at challenge name", nameW, dns.TypeCAA, dns.ClassINET, held, dns.RcodeSuccess, nil},
		// Proves SPEC §8: a question for ANY is refused, even at a challenge name.
		{"any at challenge name", nameW, dns.TypeANY, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: a question for a zone transfer is refused, even at a challenge name.
		{"axfr at challenge name", nameW, dns.TypeAXFR, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: a question for a zone transfer is refused, even at a challenge name.
		{"ixfr at challenge name", nameW, dns.TypeIXFR, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: a question for a meta type is refused, even at a challenge name.
		{"maila at challenge name", nameW, dns.TypeMAILA, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: a question for a meta type is refused, even at a challenge name.
		{"tsig at challenge name", nameW, dns.TypeTSIG, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: a question for a meta type is refused, even at a challenge name.
		{"opt at challenge name", nameW, dns.TypeOPT, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: a type above the meta range is an ordinary kind of record: an empty answer.
		{"type 256 at challenge name", nameW, 256, dns.ClassINET, held, dns.RcodeSuccess, nil},
		// Proves SPEC §8: a type below the meta range is an ordinary kind of record: an empty answer.
		{"type 127 at challenge name", nameW, 127, dns.ClassINET, held, dns.RcodeSuccess, nil},
		// Proves SPEC §8: every name below a challenge name is refused.
		{"txt below", "a." + nameW, dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: every name below a challenge name is refused.
		{"a below", "a.b." + nameW, dns.TypeA, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: every name below a challenge name is refused, whatever its case.
		{"txt below, mixed case", "A." + "_ACME-challenge.w.example.test.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: every other name is refused.
		{"the wildcard's own name", "w.example.test.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: every other name is refused.
		{"a name under the wildcard", "a.w.example.test.", dns.TypeA, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: every other name is refused.
		{"the zone", "example.test.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: every other name is refused.
		{"another zone", "_acme-challenge.w.example.org.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: every other name is refused.
		{"the root", ".", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: every other name is refused, and a name that ends the same way is not a challenge name.
		{"longer first label", "x_acme-challenge.w.example.test.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: every other name is refused, nothing is held for it.
		{"nothing held anywhere", nameW, dns.TypeTXT, dns.ClassINET, nil, dns.RcodeRefused, nil},
		// Proves SPEC §8: a question outside class IN is refused.
		{"chaos class", nameW, dns.TypeTXT, dns.ClassCHAOS, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: a question outside class IN is refused.
		{"any class", nameW, dns.TypeTXT, dns.ClassANY, held, dns.RcodeRefused, nil},
		// Proves SPEC §8: a name without its final dot is read as the same name.
		{"no final dot", "_acme-challenge.w.example.test", dns.TypeTXT, dns.ClassINET, held, dns.RcodeSuccess, []string{"one", "two"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rcode, rrs := Answer(dns.Question{Name: tc.q, Qtype: tc.qtype, Qclass: tc.class}, tc.held)
			if rcode != tc.rcode {
				t.Fatalf("code %s, want %s", dns.RcodeToString[rcode], dns.RcodeToString[tc.rcode])
			}
			got := txts(rrs)
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("values %q, want %q", got, tc.want)
			}
			for _, rr := range rrs {
				h := rr.Header()
				// Proves SPEC §8: each value has a lifetime of one second.
				if h.Ttl != 1 || h.Rrtype != dns.TypeTXT || h.Class != dns.ClassINET {
					t.Fatalf("header %v", h)
				}
				// Proves SPEC §8: the question's own spelling of the name is returned.
				if h.Name != tc.q {
					t.Fatalf("name %q, want %q", h.Name, tc.q)
				}
			}
		})
	}
}

// Proves SPEC §8: the challenge name of a wildcard is "_acme-challenge." before its label and zone.
func TestName(t *testing.T) {
	if got := Name("W", "Example.test"); got != nameW {
		t.Fatal(got)
	}
}
