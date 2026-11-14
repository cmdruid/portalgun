package dnsanswer

import (
	"slices"
	"testing"

	"github.com/miekg/dns"
)

const (
	nameW  = "_acme-challenge.w.example.test."
	nameX  = "_acme-challenge.x.example.test."
	server = "tunnel.example.test."
)

func txts(rrs []dns.RR) []string {
	var out []string
	for _, rr := range rrs {
		if t, ok := rr.(*dns.TXT); ok {
			out = append(out, t.Txt...)
		}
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
		// apex is what an answer at a challenge name with no value carries:
		// "ns" or "soa" in the answer section, or "empty" for the SOA in the
		// authority section.
		apex string
	}{
		// Proves SPEC §8: a TXT question at a challenge name gets every value held.
		{"txt, two values", nameW, dns.TypeTXT, dns.ClassINET, held, dns.RcodeSuccess, []string{"one", "two"}, ""},
		// Proves SPEC §8: a TXT question at a challenge name with no value gets an empty answer, with the SOA in the authority section.
		{"txt, none held", nameX, dns.TypeTXT, dns.ClassINET, held, dns.RcodeSuccess, nil, "empty"},
		// Proves SPEC §8: a challenge name with no entry in the set is not a challenge name.
		{"txt, unknown label", "_acme-challenge.y.example.test.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: names are compared without regard to letter case.
		{"txt, mixed case", "_ACME-Challenge.W.Example.TEST.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeSuccess, []string{"one", "two"}, ""},
		// Proves SPEC §8: names are compared without regard to letter case, whichever side is capitalised.
		{"txt, mixed case held", nameW, dns.TypeTXT, dns.ClassINET, Held{"_Acme-CHALLENGE.w.Example.test": {"v"}}, dns.RcodeSuccess, []string{"v"}, ""},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer, with the SOA in the authority section.
		{"a at challenge name", nameW, dns.TypeA, dns.ClassINET, held, dns.RcodeSuccess, nil, "empty"},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer, with the SOA in the authority section.
		{"aaaa at challenge name", nameW, dns.TypeAAAA, dns.ClassINET, held, dns.RcodeSuccess, nil, "empty"},
		// Proves SPEC §8: an NS question at a challenge name gets the one name server, tunnel.<zone>.
		{"ns at challenge name", nameW, dns.TypeNS, dns.ClassINET, held, dns.RcodeSuccess, nil, "ns"},
		// Proves SPEC §8: an SOA question at a challenge name gets the zone's SOA.
		{"soa at challenge name", nameW, dns.TypeSOA, dns.ClassINET, held, dns.RcodeSuccess, nil, "soa"},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer, with the SOA in the authority section.
		{"cname at challenge name", nameW, dns.TypeCNAME, dns.ClassINET, held, dns.RcodeSuccess, nil, "empty"},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer, with the SOA in the authority section.
		{"caa at challenge name", nameW, dns.TypeCAA, dns.ClassINET, held, dns.RcodeSuccess, nil, "empty"},
		// Proves SPEC §8: a question for ANY is refused, even at a challenge name.
		{"any at challenge name", nameW, dns.TypeANY, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a question for a zone transfer is refused, even at a challenge name.
		{"axfr at challenge name", nameW, dns.TypeAXFR, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a question for a zone transfer is refused, even at a challenge name.
		{"ixfr at challenge name", nameW, dns.TypeIXFR, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a question for a meta type is refused, even at a challenge name.
		{"maila at challenge name", nameW, dns.TypeMAILA, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a question for a meta type is refused, even at a challenge name.
		{"tsig at challenge name", nameW, dns.TypeTSIG, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a question for a meta type is refused, even at a challenge name.
		{"opt at challenge name", nameW, dns.TypeOPT, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a type above the meta range is an ordinary kind of record: an empty answer with the SOA.
		{"type 256 at challenge name", nameW, 256, dns.ClassINET, held, dns.RcodeSuccess, nil, "empty"},
		// Proves SPEC §8: a type below the meta range is an ordinary kind of record: an empty answer with the SOA.
		{"type 127 at challenge name", nameW, 127, dns.ClassINET, held, dns.RcodeSuccess, nil, "empty"},
		// Proves SPEC §8: every name below a challenge name is refused.
		{"txt below", "a." + nameW, dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: every name below a challenge name is refused.
		{"a below", "a.b." + nameW, dns.TypeA, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: every name below a challenge name is refused, whatever its case.
		{"txt below, mixed case", "A." + "_ACME-challenge.w.example.test.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: every other name is refused.
		{"the wildcard's own name", "w.example.test.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: every other name is refused.
		{"a name under the wildcard", "a.w.example.test.", dns.TypeA, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: every other name is refused.
		{"the zone", "example.test.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: every other name is refused.
		{"another zone", "_acme-challenge.w.example.org.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: every other name is refused.
		{"the root", ".", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: every other name is refused, and a name that ends the same way is not a challenge name.
		{"longer first label", "x_acme-challenge.w.example.test.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: every other name is refused, nothing is held for it.
		{"nothing held anywhere", nameW, dns.TypeTXT, dns.ClassINET, nil, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a question outside class IN is refused.
		{"chaos class", nameW, dns.TypeTXT, dns.ClassCHAOS, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a question outside class IN is refused.
		{"any class", nameW, dns.TypeTXT, dns.ClassANY, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a name without its final dot is read as the same name.
		{"no final dot", "_acme-challenge.w.example.test", dns.TypeTXT, dns.ClassINET, held, dns.RcodeSuccess, []string{"one", "two"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Answer(dns.Question{Name: tc.q, Qtype: tc.qtype, Qclass: tc.class}, tc.held, server)
			if r.Rcode != tc.rcode {
				t.Fatalf("code %s, want %s", dns.RcodeToString[r.Rcode], dns.RcodeToString[tc.rcode])
			}
			got := txts(r.Answer)
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("values %q, want %q", got, tc.want)
			}
			// Proves SPEC §8: a refusal carries no records.
			if tc.rcode == dns.RcodeRefused && (len(r.Answer) != 0 || len(r.Authority) != 0) {
				t.Fatalf("a refusal with records: %v %v", r.Answer, r.Authority)
			}
			switch tc.apex {
			case "ns":
				if len(r.Answer) != 1 || len(r.Authority) != 0 {
					t.Fatalf("answer %v authority %v", r.Answer, r.Authority)
				}
				if ns, ok := r.Answer[0].(*dns.NS); !ok || ns.Ns != server {
					t.Fatalf("answer %v", r.Answer[0])
				}
			case "soa":
				if len(r.Answer) != 1 || len(r.Authority) != 0 {
					t.Fatalf("answer %v authority %v", r.Answer, r.Authority)
				}
				checkSOA(t, r.Answer[0], tc.q)
			case "empty":
				if len(r.Answer) != 0 || len(r.Authority) != 1 {
					t.Fatalf("answer %v authority %v", r.Answer, r.Authority)
				}
				checkSOA(t, r.Authority[0], tc.q)
			default:
				if len(r.Authority) != 0 {
					t.Fatalf("authority %v", r.Authority)
				}
			}
			for _, rr := range append(slices.Clone(r.Answer), r.Authority...) {
				h := rr.Header()
				// Proves SPEC §8: each record has a lifetime of one second.
				if h.Ttl != 1 || h.Class != dns.ClassINET {
					t.Fatalf("header %v", h)
				}
				// Proves SPEC §8: the question's own spelling of the name is every record's owner.
				if h.Name != tc.q {
					t.Fatalf("name %q, want %q", h.Name, tc.q)
				}
			}
		})
	}
}

// checkSOA checks that rr is the SOA of the zone at owner served by server.
func checkSOA(t *testing.T, rr dns.RR, owner string) {
	t.Helper()
	soa, ok := rr.(*dns.SOA)
	// Proves SPEC §8: the SOA names tunnel.<zone> as its server, a mailbox under it, a fixed serial and the spike's timers, with a negative lifetime of one second.
	if !ok || soa.Hdr.Name != owner || soa.Ns != server || soa.Mbox != "hostmaster."+server ||
		soa.Serial != 1 || soa.Refresh != 3600 || soa.Retry != 600 || soa.Expire != 86400 || soa.Minttl != 1 {
		t.Fatalf("SOA %v", rr)
	}
}

// Proves SPEC §8: a mixed-case question at a challenge name gets its own spelling as the owner of the NS, the SOA and the authority SOA, while the name server's name is the server's own.
func TestAnswerMixedCaseApex(t *testing.T) {
	q := "_ACME-Challenge.W.Example.TEST."
	held := Held{nameW: nil}
	for _, qt := range []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeA, dns.TypeTXT} {
		r := Answer(dns.Question{Name: q, Qtype: qt, Qclass: dns.ClassINET}, held, server)
		if len(r.Answer)+len(r.Authority) != 1 {
			t.Fatalf("%s: %v %v", dns.TypeToString[qt], r.Answer, r.Authority)
		}
		for _, rr := range append(slices.Clone(r.Answer), r.Authority...) {
			if rr.Header().Name != q {
				t.Fatalf("%s: owner %q", dns.TypeToString[qt], rr.Header().Name)
			}
		}
	}
}

// Proves SPEC §8: an answer at a challenge name with no value is never longer than its question plus ApexGain, packed with compression, whatever the letter case of the question; ApexGain is 46 bytes and the name server's name, and an answer carrying the SOA reaches it exactly when the question's spelling gives the server's name nothing to point to.
func TestApexGain(t *testing.T) {
	if g := ApexGain(server); g != 46+20 {
		t.Fatalf("gain %d", g)
	}
	for _, q := range []string{nameW, "_ACME-CHALLENGE.W.EXAMPLE.TEST.", "_acme-challenge.W.Example.test."} {
		for _, qt := range []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeA, dns.TypeTXT} {
			m := new(dns.Msg)
			m.SetQuestion(q, qt)
			qb, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			r := Answer(m.Question[0], Held{nameW: nil}, server)
			a := new(dns.Msg)
			a.SetReply(m)
			a.Compress = true
			a.Answer, a.Ns = r.Answer, r.Authority
			b, err := a.Pack()
			if err != nil {
				t.Fatal(err)
			}
			if len(b) > len(qb)+ApexGain(server) {
				t.Errorf("%s %s: %d bytes to a question of %d", q, dns.TypeToString[qt], len(b), len(qb))
			}
			if qt != dns.TypeNS && q == "_ACME-CHALLENGE.W.EXAMPLE.TEST." && len(b) != len(qb)+ApexGain(server) {
				t.Errorf("%s %s: %d bytes, want the bound %d", q, dns.TypeToString[qt], len(b), len(qb)+ApexGain(server))
			}
		}
	}
}

// Proves SPEC §8: the challenge name of a wildcard is "_acme-challenge." before its label and zone.
func TestName(t *testing.T) {
	if got := Name("W", "Example.test"); got != nameW {
		t.Fatal(got)
	}
}
