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

// worstWildcard is the longest wildcard label that leaves a name of one label
// of 26 bytes (a dot, the label, a dot, the zone) at 253 bytes.
func worstWildcard() string { return strings.Repeat("w", 253-26-1-1-len(worstZone())) }

// worstStatic returns n static names, ascending, each of 253 bytes.
func worstStatic(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%06d.%s", strings.Repeat("s", 57), i, worstZone())
	}
	return out
}

// worstGrant is a grant holding n static entries, each restricted.
func worstGrant(t testing.TB, n int) *Grant {
	t.Helper()
	g := &Grant{
		Format: Format, Portal: "alpha", PortalKey: newKeyText(t),
		Tunnel: "tunnel." + worstZone(), Serial: 7, Signed: 1000, Expires: 2000, CredentialsUntil: 2000,
		Wildcard: worstWildcard(),
		Entries:  []Entry{},
	}
	for _, name := range worstStatic(n) {
		g.Entries = append(g.Entries, Entry{Kind: KindStatic, Name: name, Access: AccessRestricted, Port: 65535})
	}
	return g
}

// worstReport is the largest valid report for a grant of n names and the
// wildcard: every name 253 bytes, a served entry and a certificate for each
// name, the wildcard's certificate, a row for each of the most links a grant
// lists, every other list and number at its largest. Each name is reported
// as a wildcard portal, whose served entry and certificate carry
// "wildcard":true, and the network word is set ("Proposed for phase P",
// P-C12, D-14): the largest spelling of each row.
func worstReport(t testing.TB, n int) *Report {
	t.Helper()
	const big = int64(9223372036854775807)
	r := &Report{
		Format: Format, PortalKey: newKeyText(t), Time: big, StateCreated: big,
		Grant:       &Held{Serial: big, Hash: Hash([]byte("a grant"))},
		Statement:   &Held{Serial: big, Hash: Hash([]byte("a statement"))},
		LastRefusal: &Refusal{What: "statement", Serial: big, Reason: strings.Repeat("r", 100), Time: big},
		Counts:      Counts{GrantsRefused: 1<<64 - 1, Displacements: 1<<64 - 1, Alarms: 1<<64 - 1},
		Links:       []LinkUse{}, LinksFrom: big, Certificates: []Certificate{},
		Served: []Served{}, Network: NetworkUnconfined,
	}
	for i := range MaxLinks {
		r.Links = append(r.Links, LinkUse{ID: hexID(i), Used: MaxLinkUses, Sessions: MaxSessionsPerName})
	}
	cert := func(name string, wild bool) Certificate {
		return Certificate{Name: name, Wildcard: wild, NotAfter: big, LastAttempt: big, Failures: 1_000_000, LastError: strings.Repeat("e", 200)}
	}
	for _, name := range worstStatic(n) {
		r.Certificates = append(r.Certificates, cert(name, true))
		// A socket path of MaxSocketPath bytes, and the longest words.
		sock := "/" + strings.Repeat("s", MaxSocketPath-1)
		sock = sock[:128] + "/" + sock[129:]
		r.Served = append(r.Served, Served{Name: name, Wildcard: true, Socket: sock, Path: WordOwnDirectory, Connect: WordOwnDirectory})
	}
	r.Certificates = append(r.Certificates, cert(worstWildcard()+"."+worstZone(), true))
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

// Proves SPEC §8 ("The most names a machine holds"): the largest valid
// format-5 report for a grant of MaxNames static names, every name and field
// at its largest, fits in nine tenths of MaxReport.
func TestWorstReportFitsAtMaxNames(t *testing.T) {
	r := worstReport(t, MaxNames)
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := r.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	t.Logf("worst report for %d names: %d bytes", MaxNames, len(out))
	if len(out) > MaxReport*9/10 {
		t.Fatalf("report is %d bytes; more than nine tenths of %d", len(out), MaxReport)
	}
	r.Served = append(r.Served, Served{Name: "zz." + worstZone(), Port: 1})
	wantRefusal(t, r.Validate(), false, ruleServedMany)
	// Proves SPEC §11 ("Sizes"): a report lists at most MaxCertificates certificates, one for each name and one for the wildcard; one more is refused.
	// Proves SPEC §11 ("Proposed for phase P"): wildcard portals count in MaxNames, so a grant of MaxNames wildcard portals and a machine wildcard has MaxCertificates certificates, and the cap is unchanged (P-C9).
	r = worstReport(t, MaxNames)
	if len(r.Certificates) != MaxCertificates {
		t.Fatalf("worst report has %d certificates, want %d", len(r.Certificates), MaxCertificates)
	}
	r.Certificates = append(r.Certificates, Certificate{Name: "zz." + worstZone()})
	wantRefusal(t, r.Validate(), false, ruleCertsMany)
	if _, err := ParseReport(out); err != nil {
		t.Fatalf("ParseReport: %v", err)
	}
}

// Proves SPEC §8 ("The most names a machine holds"): a grant holds at most
// MaxNames static, fixed and wildcard entries; one more is refused with a
// fixed text.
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
	g.Entries = append([]Entry{{Kind: KindFixed, Name: "a." + w, Access: AccessOpen, Port: 80}}, g.Entries...)
	wantRefusal(t, g.Validate(), false, ruleTooManyNames)
}
