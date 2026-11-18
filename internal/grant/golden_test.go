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

// goldenGrant is a format-4 grant using every field of format 4: a wildcard
// with an issuer of its own, static names, a restricted portal on a socket
// with its route and a key, a restricted portal with links and no route, an
// open portal, and an unlisted portal with a route, a minted key and a link.
func goldenGrant(t testing.TB) *Grant {
	hash := func(b byte) string { return signed.EncodeText(bytes.Repeat([]byte{b}, 32)) }
	return &Grant{
		Format: Format, Portal: "alpha", PortalKey: goldenKey(t, 1),
		Tunnel: "tunnel.example.test", Serial: 7, Signed: 1000, Expires: 2000, CredentialsUntil: 1900,
		Wildcard: "w", WildcardIssuer: "https://acme.example.test/acct/1",
		Entries: []Entry{
			{Kind: KindFixed, Name: unlistedLabel1 + ".w.example.test", Access: AccessRestricted, Port: 8090,
				Route: &Route{Path: "/hook/", Methods: []string{"GET", "POST"}, MaxBody: 4096}, Unlisted: true,
				Keys:  []Key{{ID: hexID(1), Hash: hash(1), Expires: 1500, Minted: true}},
				Links: []Link{{ID: hexID(2), Hash: hash(2), Since: 6, Expires: 1800, Uses: 2, Session: 600, Idle: 60, Payload: "x"}}},
			{Kind: KindStatic, Name: "api.example.test", Access: AccessRestricted, Socket: "/run/api/api.sock",
				Route: &Route{Path: "/v1", Methods: []string{"POST"}},
				Keys:  []Key{{ID: hexID(3), Hash: hash(3)}}},
			{Kind: KindStatic, Name: "app.example.test", Access: AccessOpen, Port: 3000},
			{Kind: KindStatic, Name: "web.example.test", Access: AccessRestricted, Port: 3001,
				Links: []Link{{ID: hexID(4), Hash: hash(4), Since: 7, Expires: 1700, Uses: 1, Session: 3600, Idle: 3600}}},
		},
	}
}

func goldenStatement(t testing.TB) *Statement {
	return &Statement{Format: Format, Tunnel: "tunnel.example.test", TunnelKey: goldenKey(t, 2), Serial: 3, Signed: 1000, Expires: 2000}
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

// Proves SPEC §6 ("Proposed for phase N"): a grant, a tunnel statement, a
// pushed file and a report are written in format 4, byte for byte as these
// files hold them, and read back.
func TestGoldenFormat4(t *testing.T) {
	g, err := goldenGrant(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "grant-format4.json", g)
	if _, err := ParseGrant(g); err != nil {
		t.Fatalf("golden grant does not parse: %v", err)
	}

	s, err := goldenStatement(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "statement-format4.json", s)
	if _, err := ParseStatement(s); err != nil {
		t.Fatalf("golden statement does not parse: %v", err)
	}

	p, err := MarshalPushed([]byte(goldenStmtEnvelope), [][]byte{[]byte(goldenGrantA), []byte(goldenGrantB)})
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "pushed-format4.json", p)

	rp := validReport(t)
	rp.PortalKey = goldenKey(t, 3)
	r, err := rp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "report-format4.json", r)
	if _, err := ParseReport(r); err != nil {
		t.Fatalf("golden report does not parse: %v", err)
	}
}
