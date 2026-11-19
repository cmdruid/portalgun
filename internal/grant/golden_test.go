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

// goldenGrant is a format-5 grant using every field of format 5: a wildcard
// with an issuer of its own, the authorities, static names, a restricted
// portal on a socket with its route and a key, a restricted portal with
// links and no route, an open portal, an unlisted portal with a route, a
// minted key and a link, and a wildcard portal with an issuer.
func goldenGrant(t testing.TB) *Grant {
	hash := func(b byte) string { return signed.EncodeText(bytes.Repeat([]byte{b}, 32)) }
	return &Grant{
		Format: Format, Portal: "alpha", PortalKey: goldenKey(t, 1),
		Tunnel: "tunnel.example.test", Serial: 7, Signed: 1000, Expires: 2000, CredentialsUntil: 1900,
		Wildcard: "w", WildcardIssuer: "https://acme.example.test/acct/1",
		Authorities: []string{"acme.example.test", "ca.example.test"},
		Entries: []Entry{
			{Kind: KindFixed, Name: unlistedLabel1 + ".w.example.test", Access: AccessRestricted, Port: 8090,
				Route: &Route{Path: "/hook/", Methods: []string{"GET", "POST"}, MaxBody: 4096}, Unlisted: true,
				Keys:  []Key{{ID: hexID(1), Hash: hash(1), Expires: 1500, Minted: true}},
				Links: []Link{{ID: hexID(2), Hash: hash(2), Since: 6, Expires: 1800, Uses: 2, Session: 600, Idle: 60, Payload: "x"}}},
			{Kind: KindStatic, Name: "api.example.test", Access: AccessRestricted, Socket: "/run/api/api.sock",
				Route: &Route{Path: "/v1", Methods: []string{"POST"}},
				Keys:  []Key{{ID: hexID(3), Hash: hash(3)}}},
			{Kind: KindStatic, Name: "app.example.test", Access: AccessOpen, Port: 3000},
			{Kind: KindWildcard, Name: "sites.example.test", Access: AccessOpen, Socket: "/run/router/http.sock",
				Issuer: "https://acme.example.test/acct/1"},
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

// Proves SPEC §6 ("Proposed for phase P"): a grant, a tunnel statement, a
// pushed file and a report are written in format 5, byte for byte as these
// files hold them, and read back: a wildcard entry with its issuer and the
// authorities in the grant; a wildcard served name, its certificate, D-3's
// reason and the network word in the report (P-C4, P-C12, D-3, D-12, D-14).
func TestGoldenFormat5(t *testing.T) {
	g, err := goldenGrant(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "grant-format5.json", g)
	if _, err := ParseGrant(g); err != nil {
		t.Fatalf("golden grant does not parse: %v", err)
	}

	s, err := goldenStatement(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "statement-format5.json", s)
	if _, err := ParseStatement(s); err != nil {
		t.Fatalf("golden statement does not parse: %v", err)
	}

	p, err := MarshalPushed([]byte(goldenStmtEnvelope), [][]byte{[]byte(goldenGrantA), []byte(goldenGrantB)})
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "pushed-format5.json", p)

	rp := validReport(t)
	rp.PortalKey = goldenKey(t, 3)
	rp.Served = append(rp.Served[:3:3], append([]Served{{Name: "sites.example.test", Wildcard: true,
		Socket: "/run/router/http.sock", Path: WordOK, Connect: WordOK}}, rp.Served[3:]...)...)
	rp.Certificates = []Certificate{rp.Certificates[0], {Name: "sites.example.test", Wildcard: true, NotAfter: 9000}, rp.Certificates[1]}
	rp.LastRefusal.Reason = ErrSocketsOnly.Error()
	rp.Network = NetworkUnconfined
	r, err := rp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "report-format5.json", r)
	if _, err := ParseReport(r); err != nil {
		t.Fatalf("golden report does not parse: %v", err)
	}
}
