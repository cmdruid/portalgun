package dnsanswer

import (
	"slices"
	"strings"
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

// answerHeld asks AnswerValues the way red does: with the values held for the
// name Asked returns, found among held's names without regard to letter case.
func answerHeld(q dns.Question, held map[string][]string) Reply {
	var values []string
	if name, ok := Asked(q, server); ok {
		for n, vs := range held {
			if strings.EqualFold(dns.Fqdn(n), name) {
				values = append(values, vs...)
			}
		}
	}
	return AnswerValues(q, values, server)
}

func TestAnswer(t *testing.T) {
	held := map[string][]string{
		nameW: {"one", "two"},
		nameX: nil,
	}
	for _, tc := range []struct {
		name  string
		q     string
		qtype uint16
		class uint16
		held  map[string][]string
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
		// Proves SPEC §8: a TXT question at the challenge name of a label nobody holds gets an empty answer, with the SOA in the authority section.
		{"txt, unknown label", "_acme-challenge.y.example.test.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeSuccess, nil, "empty"},
		// Proves SPEC §8: an NS question at the challenge name of a label nobody holds gets the one name server, so that the delegation can be verified before the wildcard is granted.
		{"ns, unknown label", "_acme-challenge.y.example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeSuccess, nil, "ns"},
		// Proves SPEC §8: an SOA question at the challenge name of a label nobody holds gets the zone's SOA.
		{"soa, unknown label", "_acme-challenge.y.example.test.", dns.TypeSOA, dns.ClassINET, held, dns.RcodeSuccess, nil, "soa"},
		// Proves SPEC §8: any other kind of question at the challenge name of a label nobody holds gets an empty answer, with the SOA in the authority section.
		{"a, unknown label", "_acme-challenge.y.example.test.", dns.TypeA, dns.ClassINET, held, dns.RcodeSuccess, nil, "empty"},
		// Proves SPEC §8: the challenge name of a label nobody holds is answered under the question's own letter case.
		{"ns, unknown label, mixed case", "_ACME-challenge.New-Label.Example.TEST.", dns.TypeNS, dns.ClassINET, held, dns.RcodeSuccess, nil, "ns"},
		// Proves SPEC §8: a label of 63 bytes, the longest a name may have, has a challenge name that is answered.
		{"ns, 63-byte label", "_acme-challenge." + strings.Repeat("a", 63) + ".example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeSuccess, nil, "ns"},
		// Proves SPEC §8: a label of 64 bytes is not a label, and its challenge name is refused.
		{"ns, 64-byte label", "_acme-challenge." + strings.Repeat("a", 64) + ".example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a challenge name with no label between the prefix and the zone is refused.
		{"no label", "_acme-challenge.example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a challenge name with two labels between the prefix and the zone is refused.
		{"two labels", "_acme-challenge.a.w.example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: the name server's own name is refused.
		{"tunnel name", "tunnel.example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: the zone is refused, for its NS too.
		{"the zone's ns", "example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a challenge name under another zone is refused, even one whose last labels spell the zone's end.
		{"zone as a suffix", "_acme-challenge.w.badexample.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a challenge name under a name below the zone is refused.
		{"below a name in the zone", "_acme-challenge.w.sub.example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a label beginning with a hyphen is not a label, and its challenge name is refused.
		{"leading hyphen", "_acme-challenge.-a.example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a label ending with a hyphen is not a label, and its challenge name is refused.
		{"trailing hyphen", "_acme-challenge.a-.example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a label with hyphens in its third and fourth places is not a label, and its challenge name is refused.
		{"encoded label", "_acme-challenge.xn--a.example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a label with a character other than a letter, digit or hyphen is not a label, and its challenge name is refused.
		{"underscore label", "_acme-challenge.a_b.example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a label holding an escaped dot is not a label, and its challenge name is refused.
		{"escaped dot", `_acme-challenge.a\.b.example.test.`, dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a label holding bytes outside ASCII, as the library spells them, is not a label, and its challenge name is refused.
		{"escaped bytes", `_acme-challenge.\226\132\170.example.test.`, dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a label holding a character outside ASCII that Unicode lowers to a letter is not a label, and its challenge name is refused.
		{"kelvin sign", "_acme-challenge.K.example.test.", dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a prefix and label run together by an escaped dot are one label, and refused.
		{"escaped prefix dot", `_acme-challenge\.w.example.test.`, dns.TypeNS, dns.ClassINET, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: names are compared without regard to letter case.
		{"txt, mixed case", "_ACME-Challenge.W.Example.TEST.", dns.TypeTXT, dns.ClassINET, held, dns.RcodeSuccess, []string{"one", "two"}, ""},
		// Proves SPEC §8: names are compared without regard to letter case, whichever side is capitalised.
		{"txt, mixed case held", nameW, dns.TypeTXT, dns.ClassINET, map[string][]string{"_Acme-CHALLENGE.w.Example.test": {"v"}}, dns.RcodeSuccess, []string{"v"}, ""},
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
		// Proves SPEC §8: with nothing held anywhere, a TXT question at a challenge name is still answered, with no value.
		{"nothing held anywhere", nameW, dns.TypeTXT, dns.ClassINET, nil, dns.RcodeSuccess, nil, "empty"},
		// Proves SPEC §8: with nothing held anywhere, an NS question at a challenge name gets the name server.
		{"nothing held anywhere, ns", nameW, dns.TypeNS, dns.ClassINET, nil, dns.RcodeSuccess, nil, "ns"},
		// Proves SPEC §8: a question outside class IN is refused.
		{"chaos class", nameW, dns.TypeTXT, dns.ClassCHAOS, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a question outside class IN is refused.
		{"any class", nameW, dns.TypeTXT, dns.ClassANY, held, dns.RcodeRefused, nil, ""},
		// Proves SPEC §8: a name without its final dot is read as the same name.
		{"no final dot", "_acme-challenge.w.example.test", dns.TypeTXT, dns.ClassINET, held, dns.RcodeSuccess, []string{"one", "two"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := dns.Question{Name: tc.q, Qtype: tc.qtype, Qclass: tc.class}
			r := answerHeld(q, tc.held)
			// Proves SPEC §8: whether a question is answered is decided by the question alone, before anything held is read: Asked says so exactly when AnswerValues does not refuse.
			if _, asked := Asked(q, server); asked != (r.Rcode == dns.RcodeSuccess) {
				t.Fatalf("Asked %v, code %s", asked, dns.RcodeToString[r.Rcode])
			}
			if _, asked := Asked(q, server); !asked && len(AnswerValues(q, []string{"one"}, server).Answer) != 0 {
				t.Fatal("AnswerValues answered a question Asked refuses")
			}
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
	held := map[string][]string{nameW: nil}
	for _, qt := range []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeA, dns.TypeTXT} {
		r := answerHeld(dns.Question{Name: q, Qtype: qt, Qclass: dns.ClassINET}, held)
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
			r := answerHeld(m.Question[0], map[string][]string{nameW: nil})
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

// Proves SPEC §8: the bytes an answer with no value adds to its question do not depend on the label asked for, held or not, from one byte to 63; the worst case, a 63-byte label in capitals under example.test, is a question of 110 bytes answered in 176, its question and ApexGain (66) exactly.
func TestApexGainWorstCase(t *testing.T) {
	pack := func(m *dns.Msg) int {
		t.Helper()
		m.Compress = true
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	for _, qt := range []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeA, dns.TypeTXT} {
		gain := -1
		for _, label := range []string{"w", "Y", "new-label", strings.Repeat("a", 63), strings.Repeat("Z", 63)} {
			for _, upper := range []bool{false, true} {
				name := "_acme-challenge." + label + ".example.test."
				if upper {
					name = strings.ToUpper(name)
				}
				m := new(dns.Msg)
				m.SetQuestion(name, qt)
				ql := pack(m)
				r := answerHeld(m.Question[0], map[string][]string{nameW: nil})
				if r.Rcode != dns.RcodeSuccess {
					t.Fatalf("%s %s: %s", name, dns.TypeToString[qt], dns.RcodeToString[r.Rcode])
				}
				a := new(dns.Msg)
				a.SetReply(m)
				a.Answer, a.Ns = r.Answer, r.Authority
				al := pack(a)
				if al > ql+ApexGain(server) {
					t.Fatalf("%s %s: %d bytes to %d", name, dns.TypeToString[qt], al, ql)
				}
				if !upper {
					continue
				}
				if gain == -1 {
					gain = al - ql
				} else if al-ql != gain {
					t.Fatalf("%s %s: gain %d, another label's %d", name, dns.TypeToString[qt], al-ql, gain)
				}
				if len(label) == 63 && qt == dns.TypeSOA && (ql != 110 || al != 176) {
					t.Fatalf("worst case: %d bytes to a question of %d", al, ql)
				}
			}
		}
	}
	if ApexGain(server) != 66 {
		t.Fatalf("gain %d", ApexGain(server))
	}
}

// Proves SPEC §8: the challenge name of a wildcard is "_acme-challenge." before its label and zone.
func TestName(t *testing.T) {
	if got := Name("W", "Example.test"); got != nameW {
		t.Fatal(got)
	}
}
