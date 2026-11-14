// Package dnsanswer is the rule by which the public host answers DNS
// questions for the challenge names directly under its zone (SPEC §8, "The
// responder's answers"). It is a pure function from a question and the
// challenge values now held to an answer: no network, no disk, no clock, and
// nothing kept of the names asked.
//
// It is a package of its own, not part of internal/red, so that the rule is
// tested by a table and nothing else, and so that a test double of the
// responder can use the same rule.
package dnsanswer

import (
	"strings"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/names"
)

// Prefix is the label that begins every challenge name.
const Prefix = "_acme-challenge"

// TTL is the lifetime, in seconds, of a value in an answer.
const TTL = 1

// Held maps each challenge name to the values now held for it: a fully qualified name,
// "_acme-challenge.<label>.<zone>.", in any letter case, with each value held
// for it.
type Held map[string][]string

// The SOA red gives at a challenge name, the apex of a zone of one name
// delegated to it (SPEC §8, "The responder's answers"). Its serial is fixed
// and needs no clock: the zone has no secondary servers to keep in step, and
// nothing reads the serial to learn that a value changed, since every record
// lives one second. The timers are those of the spike that a real authority
// and public resolvers accepted, with a negative lifetime of one second.
const (
	SOASerial  = 1
	SOARefresh = 3600
	SOARetry   = 600
	SOAExpire  = 86400
	SOAMinTTL  = 1
	// SOAMailbox is the first label of the SOA's mailbox, under the name
	// server's name.
	SOAMailbox = "hostmaster"
)

// Reply is the rule's answer to one question: its code and the records of
// its answer and authority sections.
type Reply struct {
	Rcode     int
	Answer    []dns.RR
	Authority []dns.RR
}

// Answer returns the reply to q, given what is held, from the server whose
// name is nameServer ("tunnel.<zone>.", fully qualified, in lower case), as
// the authoritative server of the zone of one name each challenge name is.
// The zone is nameServer without its first label.
//
// A challenge name is any name "_acme-challenge.<label>.<zone>." whose
// <label> is one label by the rules of package names, whether or not
// anything is held for it: the delegation of each is answered before its
// wildcard is granted, so that it can be verified.
//
//   - A TXT question in class IN at a challenge name gets one TXT record, with
//     a lifetime of TTL, for each value held for it, with the code NOERROR.
//   - An NS question at a challenge name gets one NS record, nameServer; an
//     SOA question gets the zone's SOA (SOARecord).
//   - Any other type at a challenge name, and TXT while nothing is held for
//     it, gets no answer and NOERROR, with the SOA in the authority section,
//     so that a resolver may keep the empty answer for the SOA's minimum.
//   - Every other name, every name below a challenge name, every class but
//     IN, and every type that is not a kind of record (Meta: ANY, the zone
//     transfers AXFR and IXFR, and the rest) is REFUSED, with no records.
//
// Names are compared without regard to letter case; every record's owner is
// q's own spelling of the name.
func Answer(q dns.Question, held Held, nameServer string) Reply {
	name, ok := Asked(q, nameServer)
	if !ok {
		return Reply{Rcode: dns.RcodeRefused}
	}
	var values []string
	for challenge, vs := range held {
		if fqdn(challenge) == name {
			values = append(values, vs...)
		}
	}
	return AnswerValues(q, values, nameServer)
}

// Asked returns the challenge name q asks about, fully qualified and in
// lower case, and true, if Answer answers q rather than refusing it: q is in
// class IN, of a type that is a kind of record, at a challenge name. It
// returns false for every question Answer refuses. It reads nothing held, so
// that a caller learns from the question alone whether what is held need be
// read at all.
func Asked(q dns.Question, nameServer string) (string, bool) {
	if q.Qclass != dns.ClassINET || Meta(q.Qtype) {
		return "", false
	}
	name := fqdn(q.Name)
	if !isChallengeName(name, fqdn(nameServer)) {
		return "", false
	}
	return name, true
}

// AnswerValues is Answer given only the values held for q's own challenge
// name: AnswerValues(q, held[name], ns), with name the one Asked returns, is
// Answer(q, held, ns). A question Asked refuses is refused here too, whatever
// values are given.
func AnswerValues(q dns.Question, values []string, nameServer string) Reply {
	if _, ok := Asked(q, nameServer); !ok {
		return Reply{Rcode: dns.RcodeRefused}
	}
	r := Reply{Rcode: dns.RcodeSuccess}
	switch q.Qtype {
	case dns.TypeTXT:
		for _, v := range values {
			r.Answer = append(r.Answer, &dns.TXT{Hdr: header(q.Name, dns.TypeTXT), Txt: []string{v}})
		}
	case dns.TypeNS:
		r.Answer = []dns.RR{&dns.NS{Hdr: header(q.Name, dns.TypeNS), Ns: nameServer}}
	case dns.TypeSOA:
		r.Answer = []dns.RR{SOARecord(q.Name, nameServer)}
	}
	if len(r.Answer) == 0 {
		r.Authority = []dns.RR{SOARecord(q.Name, nameServer)}
	}
	return r
}

// SOARecord is the SOA of the zone whose apex is owner, served by
// nameServer.
func SOARecord(owner, nameServer string) *dns.SOA {
	return &dns.SOA{
		Hdr: header(owner, dns.TypeSOA), Ns: nameServer, Mbox: SOAMailbox + "." + nameServer,
		Serial: SOASerial, Refresh: SOARefresh, Retry: SOARetry, Expire: SOAExpire, Minttl: SOAMinTTL,
	}
}

func header(owner string, t uint16) dns.RR_Header {
	return dns.RR_Header{Name: owner, Rrtype: t, Class: dns.ClassINET, Ttl: TTL}
}

// ApexGain is the most bytes an answer at a challenge name that carries no
// value adds to its question, packed with name compression, for the name
// server nameServer: the SOA in the authority section, the larger of the two
// records such an answer may carry. Its owner is a pointer to the question's
// name (2 bytes); type, class, lifetime and length 10; the name server's name
// in full (its wire length), since a question that spells the zone in
// another letter case gives it nothing to point to; the mailbox's own label
// and a pointer to the name server's name (len(SOAMailbox)+1+2); and five
// timers (20). An NS answer is the same less the mailbox and timers.
func ApexGain(nameServer string) int {
	return 2 + 10 + wireLen(nameServer) + len(SOAMailbox) + 1 + 2 + 20
}

// wireLen is the length of a fully qualified name on the wire.
func wireLen(name string) int {
	name = fqdn(name)
	if name == "." {
		return 1
	}
	return len(name) + 1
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

// isChallengeName reports whether name, fully qualified and in lower case,
// is "_acme-challenge.<label>.<zone>." for one valid label, where zone is
// nameServer without its first label. A name in the library's spelling holds
// a backslash wherever a label holds a dot or a byte that is not printable
// ASCII; no valid label, prefix or zone holds one, so a name that matches
// here as text is these labels on the wire.
func isChallengeName(name, nameServer string) bool {
	_, zone, ok := strings.Cut(nameServer, ".")
	if !ok || zone == "" {
		return false
	}
	rest, ok := strings.CutPrefix(name, Prefix+".")
	if !ok {
		return false
	}
	label, ok := strings.CutSuffix(rest, "."+zone)
	return ok && names.ValidLabel(label)
}

// fqdn returns s with its ASCII letters in lower case and one trailing dot.
// No other byte is changed: a character outside ASCII that Unicode would
// lower to a letter stays what it is.
func fqdn(s string) string {
	s = asciiLower(s)
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// asciiLower returns s with A to Z lowered, and every other byte as it is.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
