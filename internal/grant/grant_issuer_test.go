package grant

import (
	"bytes"
	"strings"
	"testing"
)

const (
	doorLabel1 = "aaaaaaaaaaaaaaaaaaaaaaaaa2"
	doorLabel2 = "bbbbbbbbbbbbbbbbbbbbbbbbb3"
	issuerURI  = "https://acme.example.test/acme/acct/42"
)

// issuerGrant is a valid grant whose wildcard has an issuer of its own and
// holds door names only.
func issuerGrant(t testing.TB) *Grant {
	g := validGrant(t)
	g.WildcardIssuer = issuerURI
	g.Entries = []Entry{
		{Kind: KindFixed, Name: doorLabel1 + ".w.example.test", Mode: ModeKey, Port: 8080, KeyGeneration: 1,
			Route: &Route{Path: "/", Methods: []string{"POST"}}, Door: true},
		{Kind: KindStatic, Name: "app.example.test", Mode: ModeOpen, Port: 3000, Account: &Account{Name: "alice", UID: 1000}},
		{Kind: KindFixed, Name: doorLabel2 + ".w.example.test", Mode: ModeKey, Port: 8081, KeyGeneration: 1,
			Route: &Route{Path: "/", Methods: []string{"POST"}}, Door: true},
	}
	return g
}

// Proves SPEC §6 ("The consumer's certificate"): a wildcard issued under an
// account of its own holds door names and may sit beside static entries.
func TestGrantIssuerAccepted(t *testing.T) {
	g := issuerGrant(t)
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p), `"wildcard_issuer":"`+issuerURI+`"`) {
		t.Fatalf("payload: %s", p)
	}
	back, err := ParseGrant(p)
	if err != nil {
		t.Fatal(err)
	}
	again, err := back.Marshal()
	if err != nil || !bytes.Equal(again, p) || back.WildcardIssuer != issuerURI {
		t.Fatalf("round trip changed the grant: %v", err)
	}
	// Without the issuer the field is not written.
	g.WildcardIssuer = ""
	q, _ := g.Marshal()
	if strings.Contains(string(q), "wildcard_issuer") {
		t.Fatalf("empty issuer is written: %s", q)
	}
}

func TestGrantIssuerRefusals(t *testing.T) {
	rows := []grantRow{
		// Proves SPEC §6 ("The consumer's certificate"): a wildcard issuer is present only with a wildcard.
		{"issuer without wildcard", func(g *Grant) {
			g.Wildcard, g.WildcardAccount = "", nil
			g.Entries = g.Entries[1:2]
		}, false, ruleIssuerNoWild},
		// Proves SPEC §6 ("The consumer's certificate"): a wildcard issuer is an account address (http).
		{"issuer http", func(g *Grant) { g.WildcardIssuer = "http://acme.example.test/a" }, false, ruleIssuerForm},
		// Proves SPEC §6 ("The consumer's certificate"): a wildcard issuer is an account address (a space).
		{"issuer space", func(g *Grant) { g.WildcardIssuer = "https://acme.example.test/a b" }, false, ruleIssuerForm},
		// Proves SPEC §6 ("The consumer's certificate"): a wildcard issuer is an account address (a semicolon).
		{"issuer semicolon", func(g *Grant) { g.WildcardIssuer = "https://acme.example.test/a;b" }, false, ruleIssuerForm},
		// Proves SPEC §6 ("The consumer's certificate"): a wildcard issuer is an account address (too long).
		{"issuer too long", func(g *Grant) { g.WildcardIssuer = "https://" + strings.Repeat("a", 501) }, false, ruleIssuerForm},
		// Proves SPEC §6 ("The consumer's certificate"): a wildcard with an issuer of its own holds unlisted portals only (no random entry).
		{"issuer with random entry", func(g *Grant) {
			g.Entries = append(g.Entries, Entry{Kind: KindRandom, Names: []string{rname1 + ".w.example.test"}, FirstPort: 20000, LastPort: 20010})
		}, false, ruleIssuerDoorsOnly},
		// Proves SPEC §6 ("The consumer's certificate"): a wildcard with an issuer of its own holds unlisted portals only (a fixed name that is not a door).
		{"issuer with plain fixed entry", func(g *Grant) {
			g.Entries[0] = Entry{Kind: KindFixed, Name: "a.w.example.test", Mode: ModeOpen, Port: 8082}
		}, false, ruleIssuerDoorsOnly},
		// Proves SPEC §6 ("The consumer's certificate"): a wildcard with an issuer of its own holds unlisted portals only (a door-shaped name without the door flag).
		{"issuer with door name not flagged", func(g *Grant) { g.Entries[2].Door = false }, false, ruleIssuerDoorsOnly},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			g := issuerGrant(t)
			r.mutate(g)
			wantRefusal(t, g.Validate(), r.format, r.rule)
		})
	}
}
