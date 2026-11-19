package admin

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/signed"
)

// addBlueSeeded adds machine name with a machine key made from seed and a
// certificate key of seed's bytes, so that its grant is the same in every run.
func (f *fixture) addBlueSeeded(name string, seed byte) signed.Signer {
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
		Format: pairing.PairFormat, PortalKey: s.Public().String(), CertificateKey: signed.EncodeText(fp),
		Authority: testAuthority, Account: f.nextAccount(), AllowPorts: true, HostConfines: true,
	}
	text, err := p.Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	f.mustMachineAdd(0, name, text)
	return s
}

// liveShape is a registry in the shape of the machines in use: machine b1
// with a wildcard under an issuer account of its own, one unlisted key
// portal on a socket with a route, two named portals, and a wildcard portal
// on a socket, all active and pushed.
func liveShape(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.initRed(nil)
	f.addBlueSeeded("b1", 7)
	f.rng = newPCG(1)
	f.mustIssuerAccount(0, "b1", f.accountLine("b1", wildAuthority, wildAcct1))
	f.must(0, "machine", "wildcard", "b1", "--label", "apps")
	f.publishWildcard("apps", "b1")
	f.res.caa["apps.example.test"] = []CAARecord{secondCAA(wildAcct1, "dns-01")}
	f.must(0, "verify", wildName)
	f.must(0, "open", "b1", "/run/svc/svc.sock", "--route", "GET,POST:/api/")
	f.activeName("shop.example.test", "b1")
	f.activeProtected("notes.example.test", "b1", "8081")
	f.must(0, "open", "b1", "/run/router/http.sock", "--open", "--wildcard", "sites")
	f.publishWildcard("sites", "b1")
	f.res.caa["sites.example.test"] = []CAARecord{secondCAA(wildAcct1, "dns-01")}
	f.must(0, "verify", "*.sites.example.test")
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

// Proves SPEC §6 ("Proposed for phase N", V-10): the grant of the live
// shape is written in format 5, in one fixed spelling for the same registry
// (testdata/grant-live-shape.golden).
// Proves SPEC §6 ("Proposed for phase P"): the grant lists no authority
// for accounts at hosts that are not known authorities' (D-12.4; stage (ii)
// review, finding 8), and its wildcard portal as a wildcard entry issued
// under the machine's wildcard account (P-C4, P-C9).
func TestGrantOfTheLiveShape(t *testing.T) {
	f := liveShape(t)
	got := f.pushedPayload("b1")
	if !strings.HasPrefix(string(got), `{"format":5,"portal":"b1",`) {
		t.Fatalf("not format 5: %s", got)
	}
	if strings.Contains(string(got), `"authorities"`) {
		t.Errorf("the grant lists authorities the machine chose:\n%s", got)
	}
	for _, want := range []string{
		`{"kind":"wildcard","name":"sites.example.test","access":"open","socket":"/run/router/http.sock","issuer":"` + wildAcct1 + `"}`,
	} {
		if !strings.Contains(string(got), want) {
			t.Errorf("the grant does not hold %s:\n%s", want, got)
		}
	}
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
