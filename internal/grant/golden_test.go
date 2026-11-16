package grant

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/cmdruid/portalgun/internal/signed"
)

// goldenKey is an Ed25519 public key made from a fixed seed, so that a
// golden payload holds the same key on every run.
func goldenKey(t testing.TB, seed byte) string {
	t.Helper()
	s, err := signed.Ed25519Signer(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return s.Public().String()
}

// goldenGrant is a format-1 grant using every format-1 field: a wildcard
// with its account, static names with and without an account, a key name on
// a socket with its route and key life, a link name, an unlisted portal and
// random names.
func goldenGrant(t testing.TB) *Grant {
	return &Grant{
		Format: 1, OldestFormat: 1, Portal: "alpha", PortalKey: goldenKey(t, 1),
		Tunnel: "tunnel.example.test", Serial: 7, Signed: 1000, Expires: 2000,
		Wildcard: "w", WildcardAccount: &Account{Name: "carol", UID: 1002},
		Entries: []Entry{
			{Kind: KindFixed, Name: "a.w.example.test", Mode: ModeLink, Port: 8080, Generation: 1},
			{Kind: KindFixed, Name: doorLabel1 + ".w.example.test", Mode: ModeLinkKey, Port: 8090, Generation: 2,
				KeyGeneration: 3, Route: &Route{Path: "/hook/", Methods: []string{"GET", "POST"}, MaxBody: 4096}, KeyMaxTTL: 3600, Door: true},
			{Kind: KindStatic, Name: "api.example.test", Mode: ModeKey, Socket: "api", KeyGeneration: 1,
				Route: &Route{Path: "/v1", Methods: []string{"POST"}}, Account: &Account{Name: "dave", UID: 1003}},
			{Kind: KindStatic, Name: "app.example.test", Mode: ModeOpen, Port: 3000, Account: &Account{Name: "alice", UID: 1000}},
			{Kind: KindStatic, Name: "web.example.test", Mode: ModeLink, Port: 3001, Generation: 4},
			{Kind: KindRandom, Names: []string{rname1 + ".w.example.test", rname2 + ".w.example.test"}, FirstPort: 20000, LastPort: 20010},
		},
	}
}

func goldenStatement(t testing.TB) *Statement {
	return &Statement{Format: 1, Tunnel: "tunnel.example.test", TunnelKey: goldenKey(t, 2), Serial: 3, Signed: 1000, Expires: 2000}
}

// The envelopes a golden pushed file carries. MarshalPushed does not open
// them, so any JSON value pins the bytes around them.
const (
	goldenStmtEnvelope = `"statement-envelope"`
	goldenGrantA       = `"grant-envelope-a"`
	goldenGrantB       = `"grant-envelope-b"`
)

// checkGolden compares got with the file testdata/name. With
// GRANT_WRITE_GOLDEN=1 in the environment it writes the file instead.
func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("GRANT_WRITE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s changed:\ngot  %s\nwant %s", name, got, want)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a format-1 grant, tunnel statement
// and pushed file, and a report whose requests are of the old shape, are
// written byte for byte as before format 2 existed.
func TestGoldenFormat1(t *testing.T) {
	g, err := goldenGrant(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "grant-format1.json", g)
	if _, err := ParseGrant(g); err != nil {
		t.Fatalf("golden grant does not parse: %v", err)
	}

	s, err := goldenStatement(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "statement-format1.json", s)
	if _, err := ParseStatement(s); err != nil {
		t.Fatalf("golden statement does not parse: %v", err)
	}

	p, err := MarshalPushed([]byte(goldenStmtEnvelope), [][]byte{[]byte(goldenGrantA), []byte(goldenGrantB)})
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "pushed-format1.json", p)

	rp := validReport(t)
	rp.PortalKey = goldenKey(t, 3)
	r, err := rp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "report-format1.json", r)
	if _, err := ParseReport(r); err != nil {
		t.Fatalf("golden report does not parse: %v", err)
	}
}
