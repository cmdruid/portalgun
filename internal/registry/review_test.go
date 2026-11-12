package registry

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
)

// Proves SPEC §4: a rebuilt red portal is a new host, so the formats the old one stated are forgotten: they go back to the default.
func TestReplaceRedHostResetsFormats(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	err := r.RecordPush("red1", 10, OutcomeAccepted, "", &Accepted{
		Formats: []int{2, 3}, Statement: grant.Held{Serial: 5, Hash: hash(t)}, StatementSigned: 5})
	if err != nil {
		t.Fatal(err)
	}
	if x, _ := r.GetRed("red1"); !slices.Equal(x.Formats, []int{2, 3}) {
		t.Fatalf("%v", x.Formats)
	}
	if err := r.ReplaceRedHost("red1", "new@host", edKey(t)); err != nil {
		t.Fatal(err)
	}
	if x, _ := r.GetRed("red1"); !slices.Equal(x.Formats, []int{1}) {
		t.Fatalf("formats after a rebuild: %v", x.Formats)
	}
}

// Proves SPEC §10: a red set up again holds nothing, so the registry forgets the statement of the last accepted push and the next push names none; the record of the last attempt stays.
func TestReplaceRedHostForgetsStatement(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	err := r.RecordPush("red1", 10, OutcomeAccepted, "", &Accepted{
		Formats: []int{1}, Statement: grant.Held{Serial: 5, Hash: hash(t)}, StatementSigned: 5})
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := r.GetPush("red1"); p.Statement.Hash == "" {
		t.Fatal("the accepted statement was not recorded")
	}
	if err := r.ReplaceRedHost("red1", "new@host", edKey(t)); err != nil {
		t.Fatal(err)
	}
	p, err := r.GetPush("red1")
	if err != nil || p.Statement != (grant.Held{}) || p.StatementSigned != 0 {
		t.Fatalf("after a rebuild: %v %+v", err, p)
	}
	if !p.Attempted || p.Outcome != OutcomeAccepted || p.At != 10 {
		t.Fatalf("the last attempt was forgotten: %+v", p)
	}
}

func TestReportDatedAhead(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	steps := []struct {
		proof      string
		env        string
		time, seen int64
		kept       bool
		want       string
	}{
		// Proves SPEC §9: a report the admin has seen is kept as the newest.
		{"first", "honest", 1000, 1000, true, "honest"},
		// Proves SPEC §9: a report dated more than two minutes ahead of the admin's clock is not kept as the newest.
		{"ahead", "ahead", 1001 + MaxReportAhead + 1, 1001, false, "honest"},
		// Proves SPEC §9: a report dated exactly two minutes ahead is kept.
		{"two minutes", "edge", 1002 + MaxReportAhead, 1002, true, "edge"},
	}
	for _, s := range steps {
		kept, err := r.SaveReport("blue1", []byte(s.env), s.time, s.seen)
		if err != nil || kept != s.kept {
			t.Fatalf("%s: %v %v", s.proof, kept, err)
		}
		got, ok, err := r.ReportAt("blue1", s.seen)
		if err != nil || !ok || string(got.Envelope) != s.want {
			t.Fatalf("%s: %q %v %v", s.proof, got.Envelope, ok, err)
		}
	}

	// Proves SPEC §9: a stored report dated far ahead (kept before this rule) is treated as absent, and the next good report takes its place.
	if kept, err := r.SaveReport("blue2", []byte("poison"), 50_000, 50_000); err != nil || !kept {
		t.Fatal(kept, err)
	}
	if _, ok, err := r.ReportAt("blue2", 1000); ok || err != nil {
		t.Fatalf("a report dated ahead was read back: %v %v", ok, err)
	}
	if got, ok, _ := r.ReportAt("blue2", 50_000); !ok || string(got.Envelope) != "poison" {
		t.Fatal("a report that is not ahead of the clock is read back")
	}
	if kept, err := r.SaveReport("blue2", []byte("good"), 990, 1000); err != nil || !kept {
		t.Fatalf("the next good report: %v %v", kept, err)
	}
	if got, ok, err := r.ReportAt("blue2", 1000); err != nil || !ok || string(got.Envelope) != "good" || got.Time != 990 {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	if _, _, err := r.ReportAt("ghost", 1000); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestSharedCertificateKeyOrAccount(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addRed(t, r, "red2", "other.test")
	first := addBlue(t, r, "blue1", "red1")
	second := addBlue(t, r, "blue2", "red2")
	rows := []struct {
		proof string
		mut   func(p *pairing.Pair)
	}{
		// Proves SPEC §5: two portals may not share a certificate key: each would be allowed by the other's CAA records.
		{"certificate key", func(p *pairing.Pair) { p.CertificateKey = first.CertificateKey }},
		// Proves SPEC §5: two portals may not share an account with the authority: each would be allowed by the other's CAA records.
		{"account", func(p *pairing.Pair) { p.Account = first.Account }},
	}
	for _, row := range rows {
		p := newPair(t)
		row.mut(&p)
		if err := r.AddBlueAt("blue3", "red2", p, 1); !errors.Is(err, ErrExists) {
			t.Errorf("add, %s: %v", row.proof, err)
		}
		if err := r.RePair("blue2", p, 2); !errors.Is(err, ErrExists) {
			t.Errorf("re-pair, %s: %v", row.proof, err)
		}
	}
	if b, _ := r.GetBlue("blue2"); b.Pair.CertificateKey != second.CertificateKey || b.Pair.Account != second.Account {
		t.Fatal("a refused re-pair changed the portal")
	}
	// Proves SPEC §4: re-pairing a portal with its own certificate key and account is allowed.
	own := newPair(t)
	own.CertificateKey, own.Account = second.CertificateKey, second.Account
	if err := r.RePair("blue2", own, 3); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §7: a registry written before the rule, holding two portals with one certificate key and account, still opens and works, and refuses a third.
func TestSharedKeysFromBeforeStillOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin")
	r, _ := openDir(t, path)
	addRed(t, r, "red1", "example.test")
	first := addBlue(t, r, "blue1", "red1")
	other := newPair(t)
	err := r.do(true, func(tx *tx) error {
		_, err := tx.exec(`INSERT INTO blue(`+blueCols+`) VALUES(?,?,?,?,?,?,?,?)`, "blue2", "red1",
			other.PortalKey, first.CertificateKey, first.Authority, first.Account, "1", 1)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r2, _ := openDir(t, path)
	if all, err := r2.ListBlues(""); err != nil || len(all) != 2 {
		t.Fatalf("%v %v", all, err)
	}
	p := newPair(t)
	p.CertificateKey = first.CertificateKey
	if err := r2.AddBlueAt("blue3", "red1", p, 1); !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	if err := r2.AddBlueAt("blue3", "red1", newPair(t), 1); err != nil {
		t.Fatal(err)
	}
}
