package grant

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// worstZone is a zone as long as a zone may be while a static name, one
// label of 63 bytes under it, is still a name of 253 bytes.
func worstZone() string {
	return strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 56) + ".test"
}

// worstWildcard is the longest wildcard label that leaves a random name (16
// bytes, a dot, the label, a dot, the zone) at 253 bytes.
func worstWildcard() string { return strings.Repeat("w", 253-16-1-1-len(worstZone())) }

// worstStatic returns n static names, ascending, each of 253 bytes.
func worstStatic(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%06d.%s", strings.Repeat("s", 57), i, worstZone())
	}
	return out
}

// worstRandom returns the 256 random names of the worst wildcard, ascending.
func worstRandom() []string {
	const digits = "234567abcdefghijklmnopqrstuvwxyz"
	out := make([]string, MaxRandomNames)
	for i := range out {
		out[i] = strings.Repeat("a", 14) + string(digits[i/32]) + string(digits[i%32]) + "." + worstWildcard() + "." + worstZone()
	}
	return out
}

// worstGrant is a grant holding n static entries, each link-mode with an
// account, and the wildcard's 256 random names.
func worstGrant(t testing.TB, n int) *Grant {
	t.Helper()
	g := &Grant{
		Format: 1, OldestFormat: 1, Portal: "alpha", PortalKey: newKeyText(t),
		Tunnel: "tunnel." + worstZone(), Serial: 7, Signed: 1000, Expires: 2000,
		Wildcard: worstWildcard(), WildcardAccount: &Account{Name: "carol", UID: 1002},
		Entries: []Entry{},
	}
	for _, name := range worstStatic(n) {
		g.Entries = append(g.Entries, Entry{Kind: KindStatic, Name: name, Mode: ModeLink, Port: 65535,
			Generation: 18446744073709551615, Account: &Account{Name: strings.Repeat("a", 32), UID: 4294967294}})
	}
	g.Entries = append(g.Entries, Entry{Kind: KindRandom, Names: worstRandom(), FirstPort: 1024, LastPort: 1024 + MaxRandomNames - 1})
	return g
}

// worstReport is the largest valid report for a grant of n static names and
// the wildcard's 256 random names: every name 253 bytes, a served entry, a
// link count and a certificate for each static name, the wildcard's
// certificate, every random name served and mapped, every other list and
// number at its largest.
func worstReport(t testing.TB, n int) *Report {
	t.Helper()
	const big = int64(9223372036854775807)
	acct := Account{Name: strings.Repeat("a", 32), UID: 4294967294}
	r := &Report{
		Format: 1, PortalKey: newKeyText(t), Time: big, StateCreated: big,
		Grant:       &Held{Serial: big, Hash: Hash([]byte("a grant"))},
		Statement:   &Held{Serial: big, Hash: Hash([]byte("a statement"))},
		LastRefusal: &Refusal{What: "statement", Serial: big, Reason: strings.Repeat("r", 100), Time: big},
		Counts:      Counts{GrantsRefused: 1<<64 - 1, Displacements: 1<<64 - 1, Alarms: 1<<64 - 1},
		Links:       []LinkCount{}, Certificates: []Certificate{}, Requests: []Request{},
		Served: []Served{}, Mapped: []Mapped{},
	}
	cert := func(name string, wild bool) Certificate {
		return Certificate{Name: name, Wildcard: wild, NotAfter: big, LastAttempt: big, Failures: 1_000_000, LastError: strings.Repeat("e", 200)}
	}
	owner := uint32(4294967294)
	for _, name := range worstStatic(n) {
		r.Certificates = append(r.Certificates, cert(name, false))
		r.Links = append(r.Links, LinkCount{Name: name, Links: 256, Sessions: 1024, Keys: MaxKeysPerName})
		r.Served = append(r.Served, Served{Name: name, To: Destination{Kind: DestSocket, Socket: strings.Repeat("s", 63)}, Owner: &owner})
	}
	r.Certificates = append(r.Certificates, cert(worstWildcard()+"."+worstZone(), true))
	for _, name := range worstRandom() {
		r.Served = append(r.Served, Served{Name: name, To: Destination{Kind: DestPort, Port: 65535}, Owner: &owner})
		r.Mapped = append(r.Mapped, Mapped{Name: name, Port: 65535, Owner: acct})
	}
	for i := 0; i < 16; i++ {
		r.Requests = append(r.Requests, Request{ID: hexID(i + 1), Name: worstStatic(1)[0], Port: 65535, Mode: ModeLink,
			Account: Account{Name: strings.Repeat("a", 32), UID: uint32(4294967290 - i/4)}, Made: big})
	}
	slices.SortFunc(r.Certificates, func(a, b Certificate) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		if a.Wildcard == b.Wildcard {
			return 0
		}
		if b.Wildcard {
			return -1
		}
		return 1
	})
	slices.SortFunc(r.Served, func(a, b Served) int { return strings.Compare(a.Name, b.Name) })
	return r
}

func worstSize(t testing.TB, n int) int {
	t.Helper()
	r := worstReport(t, n)
	if err := r.Validate(); err != nil {
		t.Fatalf("worst report for %d names is not valid: %v", n, err)
	}
	return len(canonical(r))
}

// Proves SPEC §8 ("The most names a machine holds"): the largest valid report
// for a grant of MaxNames static names and 256 random names, every name and
// field at its largest, fits in nine tenths of MaxReport, and MaxNames is the
// largest round number (a multiple of 10) for which it does.
func TestWorstReportFitsAtMaxNames(t *testing.T) {
	r := worstReport(t, MaxNames)
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := r.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if len(out) > MaxReport*9/10 {
		t.Fatalf("report is %d bytes; more than nine tenths of %d", len(out), MaxReport)
	}
	if worstSize(t, MaxNames+10) <= MaxReport*9/10 {
		t.Fatalf("MaxNames+10 also fits; MaxNames is not the largest multiple of 10")
	}
	if MaxNames+MaxRandomNames > MaxServed {
		t.Fatalf("MaxNames+%d is more than MaxServed", MaxRandomNames)
	}
	if _, err := ParseReport(out); err != nil {
		t.Fatalf("ParseReport: %v", err)
	}
}

// Proves SPEC §8 ("The most names a machine holds"): a grant holds at most
// MaxNames static and fixed entries; one more is refused with a fixed text.
func TestGrantMaxNames(t *testing.T) {
	g := worstGrant(t, MaxNames)
	if err := g.Validate(); err != nil {
		t.Fatalf("MaxNames entries refused: %v", err)
	}
	if _, err := g.Marshal(); err != nil {
		t.Fatalf("MaxNames entries do not marshal: %v", err)
	}
	g = worstGrant(t, MaxNames+1)
	err := g.Validate()
	wantRefusal(t, err, false, ruleTooManyNames)
	if strings.Contains(err.Error(), "sssss") {
		t.Fatal("error repeats the input")
	}
	// Fixed entries count as well as static ones.
	g = worstGrant(t, MaxNames)
	w := worstWildcard() + "." + worstZone()
	g.Entries = append([]Entry{{Kind: KindFixed, Name: "a." + w, Mode: ModeOpen, Port: 80}}, g.Entries...)
	wantRefusal(t, g.Validate(), false, ruleTooManyNames)
}
