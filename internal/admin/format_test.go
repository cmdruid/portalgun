package admin

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/signed"
)

// addBlueSeeded adds machine name with a machine key made from seed and a
// certificate key of seed's bytes, so that its grant is the same in every run.
func (f *fixture) addBlueSeeded(name string, seed byte, formats []int) signed.Signer {
	f.t.Helper()
	sd := make([]byte, ed25519.SeedSize)
	for i := range sd {
		sd[i] = seed
	}
	s, err := signed.Ed25519Signer(ed25519.NewKeyFromSeed(sd))
	if err != nil {
		f.t.Fatal(err)
	}
	fp := make([]byte, 32)
	for i := range fp {
		fp[i] = seed + 1
	}
	p := pairing.Pair{
		Format: pairing.Format, PortalKey: s.Public().String(), CertificateKey: signed.EncodeText(fp),
		Authority: testAuthority, Account: f.nextAccount(), Formats: formats,
	}
	text, err := p.Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	f.must(0, "machine", "add", name, "--gateway", "r1", "--pair", text)
	return s
}

// liveShape is a registry in the shape of the machines in use: machine b1
// with a wildcard under an issuer account of its own and account svc:1001,
// one unlisted key portal on a socket with a route, of that account, and
// two named portals, all active and pushed. It returns the unlisted
// portal's name.
func liveShape(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.initRed(nil)
	f.addBlueSeeded("b1", 7, []int{1})
	f.rng = newPCG(1)
	f.must(0, "machine", "issuer-account", "b1", f.accountLine("b1", wildAuthority, wildAcct1))
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	f.publishWildcard("apps", "b1")
	f.res.caa["apps.example.test"] = []CAARecord{secondCAA(wildAcct1, "dns-01")}
	f.must(0, "verify", wildName)
	f.must(0, "open", "--on", "b1", "--to", "socket:/run/svc/svc.sock", "--access", "key", "--route", "GET,POST:/api/")
	f.activeName("shop.example.test", "b1")
	f.activeProtected("notes.example.test", "b1", "--access", "link", "--to", "port:8081", "--account", "svc:1001")
	return f
}

// pushedPayload is the payload of machine blue's grant in the file red holds.
func (f *fixture) pushedPayload(blue string) []byte {
	f.t.Helper()
	for _, pg := range f.red.open(f.adminKey).Grants {
		if pg.Grant.Portal != blue {
			continue
		}
		b, err := pg.Grant.Marshal()
		if err != nil || grant.Hash(b) != pg.Hash {
			f.t.Fatalf("the grant does not marshal to its own bytes: %v", err)
		}
		return b
	}
	f.t.Fatal("no grant pushed")
	return nil
}

// Proves SPEC §6 ("Proposed for phase M"): a grant whose unlisted portals all have their wildcard's account, under a wildcard with an account, is written in format 1, byte for byte as the build before phase M signed it for the same registry.
func TestGrantOfTheLiveShapeIsUnchanged(t *testing.T) {
	f := liveShape(t)
	got := f.pushedPayload("b1")
	path := filepath.Join("testdata", "grant-live-shape.golden")
	if os.Getenv("PORTALGUN_WRITE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("the grant differs from %s:\n%s", path, got)
	}
}
