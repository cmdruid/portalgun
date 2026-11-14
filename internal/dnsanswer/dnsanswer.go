// Package dnsanswer is the rule by which the public host answers DNS
// questions for a wildcard's challenge name (SPEC §8, "The responder's
// answers"). It is a pure function from a question and the challenge values
// now held to an answer: no network, no disk, no clock.
//
// It is a package of its own, not part of internal/red, so that the rule is
// tested by a table and nothing else, and so that a test double of the
// responder can use the same rule.
package dnsanswer

import (
	"strings"

	"github.com/miekg/dns"
)

// Prefix is the label that begins every challenge name.
const Prefix = "_acme-challenge"

// TTL is the lifetime, in seconds, of a value in an answer.
const TTL = 1

// Held maps each challenge name to the values now held for it: a fully qualified name,
// "_acme-challenge.<label>.<zone>.", in any letter case, with each value held
// for it.
type Held map[string][]string

// Answer returns the response code and the answer records for q, given what
// is held.
//
//   - A TXT question in class IN at a challenge name gets one TXT record, with
//     a lifetime of TTL, for each value held for it, or none if none is held,
//     with the code NOERROR.
//   - Any other type at a challenge name gets no records and NOERROR.
//   - Every other name, every name below a challenge name, every class but
//     IN, and every type that is not a kind of record (Meta: ANY, the zone
//     transfers AXFR and IXFR, and the rest) is REFUSED, with no records.
//
// Names are compared without regard to letter case; the records carry q's own
// spelling of the name.
func Answer(q dns.Question, held Held) (rcode int, answer []dns.RR) {
	if q.Qclass != dns.ClassINET || Meta(q.Qtype) {
		return dns.RcodeRefused, nil
	}
	name := fqdn(q.Name)
	var values []string
	found := false
	for challenge, vs := range held {
		if fqdn(challenge) == name {
			found = true
			values = append(values, vs...)
		}
	}
	if !found {
		return dns.RcodeRefused, nil
	}
	if q.Qtype != dns.TypeTXT {
		return dns.RcodeSuccess, nil
	}
	for _, v := range values {
		answer = append(answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: TTL},
			Txt: []string{v},
		})
	}
	return dns.RcodeSuccess, answer
}

// Meta reports whether a question's type asks for something other than one
// kind of record, and is refused wherever it is asked: OPT (41), and every
// type from 128 to 255, the range RFC 6895 keeps for questions and meta
// types, which holds TKEY, TSIG, the zone transfers IXFR and AXFR, MAILB,
// MAILA and ANY.
func Meta(qtype uint16) bool {
	return qtype == dns.TypeOPT || (qtype >= 128 && qtype <= 255)
}

// Name returns the challenge name for a wildcard's label in a zone, fully
// qualified and in lower case.
func Name(label, zone string) string {
	return fqdn(Prefix + "." + label + "." + zone)
}

// fqdn returns s in lower case with one trailing dot.
func fqdn(s string) string {
	s = strings.ToLower(s)
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}
