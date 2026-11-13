package registry

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
)

func edKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signed.EncodeText(pub)
}

func ecKey(t *testing.T) string {
	t.Helper()
	pemBytes, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.ECDSASignerFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return s.Public().String()
}

func newPair(t *testing.T) pairing.Pair {
	t.Helper()
	fp := make([]byte, 32)
	if _, err := rand.Read(fp); err != nil {
		t.Fatal(err)
	}
	return pairing.Pair{
		Format: 1, PortalKey: edKey(t), CertificateKey: signed.EncodeText(fp),
		Authority: "ca.example.test", Account: "https://ca.example.test/acct/" + signed.EncodeText(fp[:12]), Formats: []int{1},
	}
}

func openDir(t *testing.T, path string) (*Registry, *state.Dir) {
	t.Helper()
	d, err := state.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, d
}

func newReg(t *testing.T) *Registry {
	t.Helper()
	r, _ := openDir(t, filepath.Join(t.TempDir(), "admin"))
	return r
}

func addRed(t *testing.T, r *Registry, name, zone string) {
	t.Helper()
	if err := r.AddRed(name, zone, "root@red.example.test", edKey(t)); err != nil {
		t.Fatal(err)
	}
}

func addBlue(t *testing.T, r *Registry, name, red string) pairing.Pair {
	t.Helper()
	p := newPair(t)
	if err := r.AddBlueAt(name, red, p, 1); err != nil {
		t.Fatal(err)
	}
	return p
}

func hash(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return signed.EncodeText(b)
}

func pending(t *testing.T, r *Registry, red string) bool {
	t.Helper()
	x, err := r.GetRed(red)
	if err != nil {
		t.Fatal(err)
	}
	return x.Pending
}

func clearPending(t *testing.T, r *Registry, red string) {
	t.Helper()
	err := r.RecordPush(red, 10, OutcomeAccepted, "", &Accepted{
		Formats: []int{1}, Statement: grant.Held{Serial: 5, Hash: hash(t)}, StatementSigned: 5})
	if err != nil {
		t.Fatal(err)
	}
	if pending(t, r, red) {
		t.Fatal("still pending")
	}
}

func TestOpenKeepsEverything(t *testing.T) {
	// Proves SPEC §7: the registry is one file that keeps what it was given across a close and open.
	path := filepath.Join(t.TempDir(), "admin")
	r, d := openDir(t, path)
	addRed(t, r, "red1", "example.test")
	p := addBlue(t, r, "blue1", "red1")
	if err := r.AddName("app.example.test", "blue1", grant.ModeLink, 8080, &grant.Account{Name: "svc", UID: 1000}, 100); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName("app.example.test", 101); err != nil {
		t.Fatal(err)
	}
	if err := r.SetSigner("file", ecKey(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Allocate(200, 2); err != nil {
		t.Fatal(err)
	}
	if err := r.SetGrantLifetime(7200); err != nil {
		t.Fatal(err)
	}
	if err := r.LogAction(300, "added things"); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(d.Path(), FileName))
	if err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §7: the registry file belongs to its account alone.
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	r2, _ := openDir(t, path)
	b, err := r2.GetBlue("blue1")
	if err != nil || b.Pair.PortalKey != p.PortalKey || b.Red != "red1" {
		t.Fatalf("blue lost: %v", err)
	}
	n, err := r2.GetName("app.example.test")
	if err != nil || n.State != StateActive || n.Generation != 100 || n.Account == nil || n.Account.UID != 1000 {
		t.Fatalf("name lost: %+v %v", n, err)
	}
	h, err := r2.History("app.example.test")
	if err != nil || len(h) != 1 || h[0].To != nil {
		t.Fatalf("history lost: %+v %v", h, err)
	}
	s, err := r2.GetSigning()
	if err != nil || s.LastSerial != 201 || s.Newest != 200 || s.SignerKind != "file" {
		t.Fatalf("signing lost: %+v %v", s, err)
	}
	if l, _ := r2.GrantLifetime(); l != 7200 {
		t.Fatal("lifetime lost")
	}
	if a, _ := r2.Actions(5); len(a) != 1 || a[0].At != 300 {
		t.Fatal("actions lost")
	}
}

func TestSchemaVersionRefused(t *testing.T) {
	// Proves SPEC §7: a registry of a schema version this program does not know is refused, not used.
	path := filepath.Join(t.TempDir(), "admin")
	r, d := openDir(t, path)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(d.Path(), FileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE meta SET value = '99' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := Open(d); !errors.Is(err, ErrSchema) {
		t.Fatalf("got %v", err)
	}
	// Proves SPEC §7: a file that is not a registry is refused.
	if err := os.WriteFile(filepath.Join(d.Path(), FileName), []byte("this is not a database, but long enough to be read as a header"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(d); err == nil {
		t.Fatal("opened a junk file")
	}
}

func TestRedRules(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	key := edKey(t)
	rows := []struct {
		proof            string
		name, zone, dest string
		key              string
		want             error
	}{
		// Proves SPEC §4: a red portal's name is one label.
		{"SPEC §4: a red portal's name is one label.", "red.two", "other.test", "h", key, ErrInvalid},
		// Proves SPEC §4: a red portal's name is in canonical form.
		{"SPEC §4: a red portal's name is in canonical form.", "Red2", "other.test", "h", key, ErrInvalid},
		// Proves SPEC §4: a zone has at least two labels.
		{"SPEC §4: a zone has at least two labels.", "red2", "test", "h", key, ErrInvalid},
		// Proves SPEC §4: a zone is a valid name.
		{"SPEC §4: a zone is a valid name.", "red2", "Other.test", "h", key, ErrInvalid},
		// Proves SPEC §4: an SSH destination does not begin with a hyphen.
		{"SPEC §4: an SSH destination does not begin with a hyphen.", "red2", "other.test", "-oProxyCommand=x", key, ErrInvalid},
		// Proves SPEC §4: an SSH destination has no space.
		{"SPEC §4: an SSH destination has no space.", "red2", "other.test", "a b", key, ErrInvalid},
		// Proves SPEC §4: an SSH destination is not empty.
		{"SPEC §4: an SSH destination is not empty.", "red2", "other.test", "", key, ErrInvalid},
		// Proves SPEC §4: an SSH destination is at most 255 bytes.
		{"SPEC §4: an SSH destination is at most 255 bytes.", "red2", "other.test", strings.Repeat("a", 256), key, ErrInvalid},
		// Proves SPEC §4: the tunnel key is an Ed25519 key.
		{"SPEC §4: the tunnel key is an Ed25519 key.", "red2", "other.test", "h", ecKey(t), ErrInvalid},
		// Proves SPEC §4: red portal names are unique.
		{"SPEC §4: red portal names are unique.", "red1", "other.test", "h", key, ErrExists},
		// Proves SPEC §4: tunnel keys are unique.
		{"SPEC §4: tunnel keys are unique.", "red2", "other.test", "h", mustTunnel(t, r), ErrExists},
		// Proves SPEC §4 More than one portal: a zone may not equal another's.
		{"SPEC §4 More than one portal: a zone may not equal another's.", "red2", "example.test", "h", key, ErrExists},
		// Proves SPEC §4 More than one portal: a zone may not lie under another's.
		{"SPEC §4 More than one portal: a zone may not lie under another's.", "red2", "sub.example.test", "h", key, ErrExists},
	}
	// A zone above another needs a deeper zone registered first.
	addRedDeep := newReg(t)
	if err := addRedDeep.AddRed("deep", "a.b.example.test", "h", edKey(t)); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §4 More than one portal: a zone may not lie above another's.
	if err := addRedDeep.AddRed("up", "example.test", "h", edKey(t)); !errors.Is(err, ErrExists) {
		t.Fatalf("above: %v", err)
	}
	for _, c := range rows {
		err := r.AddRed(c.name, c.zone, c.dest, c.key)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v", c.proof, err)
		}
	}
	// Proves SPEC §4: a distinct zone with a valid shape is accepted, and listed ascending by name.
	if err := r.AddRed("aaa", "other.test", "h", edKey(t)); err != nil {
		t.Fatal(err)
	}
	l, err := r.ListReds()
	if err != nil || len(l) != 2 || l[0].Name != "aaa" || l[0].Formats[0] != 1 || !l[0].Pending {
		t.Fatalf("%+v %v", l, err)
	}
	if _, err := r.GetRed("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func mustTunnel(t *testing.T, r *Registry) string {
	t.Helper()
	x, err := r.GetRed("red1")
	if err != nil {
		t.Fatal(err)
	}
	return x.TunnelKey
}

func TestRemoveRedAndReplaceHost(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addRed(t, r, "red2", "other.test")
	addBlue(t, r, "blue1", "red1")
	// Proves SPEC §4: a red portal with blue portals cannot be removed.
	if err := r.RemoveRed("red1"); !errors.Is(err, ErrInUse) {
		t.Fatal(err)
	}
	// Proves SPEC §4: a red portal with none can.
	if err := r.RemoveRed("red2"); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveRed("red2"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	clearPending(t, r, "red1")
	// Proves SPEC §4 "A rebuilt red portal gets a new key": replacing the key makes red pending.
	nk := edKey(t)
	if err := r.ReplaceRedHost("red1", "new@host", nk); err != nil {
		t.Fatal(err)
	}
	x, _ := r.GetRed("red1")
	if !x.Pending || x.TunnelKey != nk || x.Destination != "new@host" {
		t.Fatalf("%+v", x)
	}
	// Proves SPEC §4: the replacement obeys the rules of a new red portal.
	addRed(t, r, "red3", "third.test")
	y, _ := r.GetRed("red3")
	if err := r.ReplaceRedHost("red1", "h", y.TunnelKey); !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	if err := r.ReplaceRedHost("red1", "-h", nk); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := r.ReplaceRedHost("none", "h", edKey(t)); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestBlueRules(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addRed(t, r, "red2", "other.test")
	first := addBlue(t, r, "blue1", "red1")
	mod := func(f func(p *pairing.Pair)) pairing.Pair {
		p := newPair(t)
		f(&p)
		return p
	}
	rows := []struct {
		proof string
		name  string
		red   string
		pair  pairing.Pair
		want  error
	}{
		// Proves SPEC §4: a blue portal's name is one label.
		{"SPEC §4: a blue portal's name is one label.", "a.b", "red1", newPair(t), ErrInvalid},
		// Proves SPEC §4: a blue portal belongs to a registered red.
		{"SPEC §4: a blue portal belongs to a registered red.", "blue2", "nored", newPair(t), ErrNotFound},
		// Proves SPEC §4: a blue portal's name is unique across all reds.
		{"SPEC §4: a blue portal's name is unique across all reds.", "blue1", "red2", newPair(t), ErrExists},
		// Proves SPEC §4: a portal key belongs to one blue portal.
		{"SPEC §4: a portal key belongs to one blue portal.", "blue2", "red2", mod(func(p *pairing.Pair) { p.PortalKey = first.PortalKey }), ErrExists},
		// Proves SPEC §9: the pairing fields must pass Pair.Validate.
		{"SPEC §9: the pairing fields must pass Pair.Validate.", "blue2", "red1", mod(func(p *pairing.Pair) { p.CertificateKey = "x" }), ErrInvalid},
		// Proves SPEC §9: the portal must accept a format this program signs.
		{"SPEC §9: the portal must accept a format this program signs.", "blue2", "red1", mod(func(p *pairing.Pair) { p.Formats = []int{2} }), ErrInvalid},
	}
	for _, c := range rows {
		if err := r.AddBlueAt(c.name, c.red, c.pair, 1); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v", c.proof, err)
		}
	}
	// Proves SPEC §9: a pair that accepts the format this program signs and a newer one is taken.
	if err := r.AddBlueAt("blue3", "red1", mod(func(p *pairing.Pair) { p.Formats = []int{1, 2} }), 1); err != nil {
		t.Fatal(err)
	}
	addBlue(t, r, "aaa", "red2")
	all, _ := r.ListBlues("")
	one, _ := r.ListBlues("red1")
	if len(all) != 3 || all[0].Name != "aaa" || len(one) != 2 || one[0].Name != "blue1" {
		t.Fatalf("%+v %+v", all, one)
	}
	if _, err := r.ListBlues("nored"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// Proves SPEC §4 "Replacing its key is pairing again": re-pair replaces the pairing fields, and may keep the key.
	np := newPair(t)
	np.PortalKey = first.PortalKey
	if err := r.RePair("blue1", np, 50); err != nil {
		t.Fatal(err)
	}
	b, _ := r.GetBlue("blue1")
	if b.Pair.CertificateKey != np.CertificateKey {
		t.Fatal("not replaced")
	}
	// Proves SPEC §4: re-pairing may not take another blue portal's key.
	other, _ := r.GetBlue("blue3")
	np2 := newPair(t)
	np2.PortalKey = other.Pair.PortalKey
	if err := r.RePair("blue1", np2, 50); !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	if err := r.RePair("blue1", mod(func(p *pairing.Pair) { p.Formats = []int{3} }), 50); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := r.RePair("none", newPair(t), 50); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := r.RemoveBlue("none", 50); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestNameRules(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	open, link := grant.ModeOpen, grant.ModeLink
	good := &grant.Account{Name: "svc", UID: 1000}
	rows := []struct {
		proof string
		name  string
		blue  string
		mode  grant.Mode
		port  int
		acct  *grant.Account
		want  error
	}{
		// Proves SPEC §5: a name is valid and in canonical form.
		{"SPEC §5: a name is valid and in canonical form.", "App.example.test", "blue1", open, 80, nil, ErrInvalid},
		// Proves SPEC §5: a name is directly under the zone, not the zone itself.
		{"SPEC §5: a name is directly under the zone, not the zone itself.", "example.test", "blue1", open, 80, nil, ErrInvalid},
		// Proves SPEC §5: a name is exactly one label under the zone, not two.
		{"SPEC §5: a name is exactly one label under the zone, not two.", "a.b.example.test", "blue1", open, 80, nil, ErrInvalid},
		// Proves SPEC §4: a name lies in its red's zone, not another.
		{"SPEC §4: a name lies in its red's zone, not another.", "app.other.test", "blue1", open, 80, nil, ErrInvalid},
		// Proves SPEC §5: the label tunnel is reserved.
		{"SPEC §5: the label tunnel is reserved.", "tunnel.example.test", "blue1", open, 80, nil, ErrInvalid},
		// Proves SPEC §6: the mode is open or link.
		{"SPEC §6: the mode is open or link.", "app.example.test", "blue1", "closed", 80, nil, ErrInvalid},
		// Proves SPEC §6: a port is at least 1.
		{"SPEC §6: a port is at least 1.", "app.example.test", "blue1", open, 0, nil, ErrInvalid},
		// Proves SPEC §6: a port is at most 65535.
		{"SPEC §6: a port is at most 65535.", "app.example.test", "blue1", open, 65536, nil, ErrInvalid},
		// Proves SPEC §6 A name's account: not root.
		{"SPEC §6 A name's account: not root.", "app.example.test", "blue1", link, 80, &grant.Account{Name: "root", UID: 1000}, ErrInvalid},
		// Proves SPEC §6 A name's account: not nobody.
		{"SPEC §6 A name's account: not nobody.", "app.example.test", "blue1", link, 80, &grant.Account{Name: "nobody", UID: 1000}, ErrInvalid},
		// Proves SPEC §6 A name's account: uid not 0.
		{"SPEC §6 A name's account: uid not 0.", "app.example.test", "blue1", link, 80, &grant.Account{Name: "svc", UID: 0}, ErrInvalid},
		// Proves SPEC §6 A name's account: uid not 65534.
		{"SPEC §6 A name's account: uid not 65534.", "app.example.test", "blue1", link, 80, &grant.Account{Name: "svc", UID: 65534}, ErrInvalid},
		// Proves SPEC §6 A name's account: no capital letters.
		{"SPEC §6 A name's account: no capital letters.", "app.example.test", "blue1", link, 80, &grant.Account{Name: "Svc", UID: 1000}, ErrInvalid},
		// Proves SPEC §6 A name's account: no leading digit.
		{"SPEC §6 A name's account: no leading digit.", "app.example.test", "blue1", link, 80, &grant.Account{Name: "1svc", UID: 1000}, ErrInvalid},
		// Proves SPEC §6 A name's account: at most 32 bytes.
		{"SPEC §6 A name's account: at most 32 bytes.", "app.example.test", "blue1", link, 80, &grant.Account{Name: strings.Repeat("a", 33), UID: 1000}, ErrInvalid},
		// Proves SPEC §6 A name's account: empty name.
		{"SPEC §6 A name's account: empty name.", "app.example.test", "blue1", link, 80, &grant.Account{Name: "", UID: 1000}, ErrInvalid},
		// Proves SPEC §6 A name's account: no dot.
		{"SPEC §6 A name's account: no dot.", "app.example.test", "blue1", link, 80, &grant.Account{Name: "a.b", UID: 1000}, ErrInvalid},
		// Proves SPEC §4: a name belongs to a registered blue portal.
		{"SPEC §4: a name belongs to a registered blue portal.", "app.example.test", "nobody", open, 80, nil, ErrNotFound},
	}
	for _, c := range rows {
		if err := r.AddName(c.name, c.blue, c.mode, c.port, c.acct, 10); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v", c.proof, err)
		}
	}
	// Proves SPEC §6: an account with its edge values is accepted.
	if err := r.AddName("app.example.test", "blue1", link, 65535, &grant.Account{Name: "_a-9", UID: 1}, 10); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §5: a name is unique across the whole registry, also for another blue portal.
	if err := r.AddName("app.example.test", "blue2", open, 80, nil, 10); !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	if err := r.AddName("web.example.test", "blue1", open, 80, good, 10); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §10: a link name never seen starts at the generation that is the time it was added, and an open name at 0.
	a, _ := r.GetName("app.example.test")
	w, _ := r.GetName("web.example.test")
	if a.Generation != 10 || w.Generation != 0 || a.State != StatePending || a.Kind != KindStatic || a.Added != 10 {
		t.Fatalf("%+v %+v", a, w)
	}
	// Proves SPEC §10: only active names belong in a grant.
	if x, _ := r.ActiveNames("blue1"); len(x) != 0 {
		t.Fatal("pending name listed as active")
	}
	if err := r.ActivateName("web.example.test", 11); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName("web.example.test", 11); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := r.ActivateName("nope.example.test", 11); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	act, _ := r.ActiveNames("blue1")
	all, _ := r.ListNames("blue1")
	every, _ := r.ListNames("")
	if len(act) != 1 || act[0].Name != "web.example.test" || len(all) != 2 || all[0].Name != "app.example.test" || len(every) != 2 {
		t.Fatalf("%+v %+v", act, all)
	}
	if _, err := r.ActiveNames("nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestHistoryAndHeldBack(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	p1 := addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	const nm = "app.example.test"
	// Proves SPEC §5: a name that was only ever pending leaves no history and is not held back.
	if err := r.AddName(nm, "blue1", grant.ModeOpen, 80, nil, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(nm, 11); err != nil {
		t.Fatal(err)
	}
	if h, _ := r.History(nm); len(h) != 0 {
		t.Fatal("history for pending name")
	}
	if err := r.AddName(nm, "blue2", grant.ModeOpen, 80, nil, 12); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(nm, 13); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §8: activation opens a history row with the blue portal's keys.
	if err := r.AddName(nm, "blue1", grant.ModeOpen, 80, nil, 20); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName(nm, 21); err != nil {
		t.Fatal(err)
	}
	h, _ := r.History(nm)
	if len(h) != 1 || h[0].From != 21 || h[0].To != nil || h[0].PortalKey != p1.PortalKey ||
		h[0].CertificateKey != p1.CertificateKey || h[0].Account != p1.Account || h[0].Blue != "blue1" {
		t.Fatalf("%+v", h)
	}
	// Proves SPEC §8: removing the name closes its history row.
	if err := r.RemoveName(nm, 30); err != nil {
		t.Fatal(err)
	}
	h, _ = r.History(nm)
	if len(h) != 1 || h[0].To == nil || *h[0].To != 30 {
		t.Fatalf("%+v", h)
	}
	if hb, _ := r.HeldBack(nm); !hb {
		t.Fatal("not held back")
	}
	// Proves SPEC §5 Held back: another blue portal cannot take the name until it is released.
	if err := r.AddName(nm, "blue2", grant.ModeOpen, 80, nil, 31); !errors.Is(err, ErrHeldBack) {
		t.Fatal(err)
	}
	// Proves SPEC §5 Held back: the last holder's own key may take it again.
	if err := r.AddName(nm, "blue1", grant.ModeOpen, 80, nil, 32); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(nm, 33); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §5 Held back: Release lets any blue portal have it; there is nothing to release twice.
	if err := r.Release(nm, 40); err != nil {
		t.Fatal(err)
	}
	if err := r.Release(nm, 41); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := r.AddName(nm, "blue2", grant.ModeOpen, 80, nil, 42); err != nil {
		t.Fatal(err)
	}
	if err := r.Release("never.example.test", 41); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := r.ActivateName(nm, 43); err != nil {
		t.Fatal(err)
	}
	h, _ = r.History(nm)
	if len(h) != 2 || h[1].Blue != "blue2" || h[1].To != nil {
		t.Fatalf("%+v", h)
	}
	// Proves SPEC §5 Held back: after the new holder leaves, only that holder is let back without release.
	if err := r.RemoveName(nm, 50); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName(nm, "blue1", grant.ModeOpen, 80, nil, 51); !errors.Is(err, ErrHeldBack) {
		t.Fatal(err)
	}
}

func TestRePairAndRemoveBlueHistory(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	p1 := addBlue(t, r, "blue1", "red1")
	for _, n := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		if err := r.AddName(n, "blue1", grant.ModeOpen, 80, nil, 10); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"a.example.test", "b.example.test"} {
		if err := r.ActivateName(n, 11); err != nil {
			t.Fatal(err)
		}
	}
	np := newPair(t)
	// Proves SPEC §8: re-pairing closes each holding and opens another with the new keys.
	if err := r.RePair("blue1", np, 20); err != nil {
		t.Fatal(err)
	}
	h, _ := r.History("a.example.test")
	if len(h) != 2 || h[0].To == nil || *h[0].To != 20 || h[0].PortalKey != p1.PortalKey ||
		h[1].From != 20 || h[1].To != nil || h[1].PortalKey != np.PortalKey {
		t.Fatalf("%+v", h)
	}
	if hb, _ := r.HeldBack("a.example.test"); hb {
		t.Fatal("re-pair held a name back")
	}
	clearPending(t, r, "red1")
	// Proves SPEC §8: removing a blue portal removes its names and closes their history in one go.
	if err := r.RemoveBlue("blue1", 30); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetBlue("blue1"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if l, _ := r.ListNames(""); len(l) != 0 {
		t.Fatalf("%+v", l)
	}
	h, _ = r.History("b.example.test")
	if len(h) != 2 || h[1].To == nil || *h[1].To != 30 {
		t.Fatalf("%+v", h)
	}
	if h, _ := r.History("c.example.test"); len(h) != 0 {
		t.Fatal("pending name has history")
	}
	// Proves SPEC §5 Held back: a removed blue portal's names are held back from other portals.
	addBlue(t, r, "blue2", "red1")
	if err := r.AddName("b.example.test", "blue2", grant.ModeOpen, 80, nil, 31); !errors.Is(err, ErrHeldBack) {
		t.Fatal(err)
	}
	if err := r.AddName("c.example.test", "blue2", grant.ModeOpen, 80, nil, 31); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §4: a red portal that lost all its blue portals can be removed.
	if err := r.RemoveBlue("blue2", 32); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveRed("red1"); err != nil {
		t.Fatal(err)
	}
}

func TestSignerAndSerials(t *testing.T) {
	r := newReg(t)
	k1, k2 := ecKey(t), ecKey(t)
	// Proves SPEC §12: the signer is checked before it is recorded.
	if err := r.SetSigner("file", edKey(t)); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := r.SetSigner("Bad Kind", k1); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	// Proves SPEC §12: the registry records which kind of key it signs with, and refuses a change.
	if err := r.SetSigner("file", k1); err != nil {
		t.Fatal(err)
	}
	if err := r.SetSigner("file", k1); err != nil {
		t.Fatal(err)
	}
	if err := r.SetSigner("tpm", k1); !errors.Is(err, ErrSignerChanged) {
		t.Fatal(err)
	}
	if err := r.SetSigner("file", k2); !errors.Is(err, ErrSignerChanged) {
		t.Fatal(err)
	}
	if s, _ := r.GetSigning(); s.SignerKind != "file" || s.SignerKey != k1 {
		t.Fatalf("%+v", s)
	}
	// Proves SPEC §4 serial numbers: one more than the last, or the time if that is greater.
	got, err := r.Allocate(1000, 3)
	if err != nil || got[0] != 1000 || got[1] != 1001 || got[2] != 1002 {
		t.Fatalf("%v %v", got, err)
	}
	// Proves SPEC §10: two pushes never share a signing time: a time equal to the newest on record is refused, and nothing is recorded.
	if _, err := r.Allocate(1000, 1); !errors.Is(err, ErrClockBehind) {
		t.Fatal(err)
	}
	if s, _ := r.GetSigning(); s.LastSerial != 1002 || s.Newest != 1000 {
		t.Fatalf("%+v", s)
	}
	got, _ = r.Allocate(1001, 1)
	if got[0] != 1003 {
		t.Fatalf("%v", got)
	}
	got, _ = r.Allocate(2000, 1)
	if got[0] != 2000 {
		t.Fatalf("%v", got)
	}
	// Proves SPEC §4 serial numbers: a clock set back is refused and nothing is recorded.
	if _, err := r.Allocate(1999, 1); !errors.Is(err, grant.ErrClockBehind) || !errors.Is(err, ErrClockBehind) {
		t.Fatal(err)
	}
	if s, _ := r.GetSigning(); s.LastSerial != 2000 || s.Newest != 2000 {
		t.Fatalf("%+v", s)
	}
	if _, err := r.Allocate(2000, 0); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := r.Allocate(2000, MaxAllocate+1); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	// Proves SPEC §4 serial numbers: a confirmed override resets the newest time and the serial to the present.
	if err := r.ResetClock(1500); err != nil {
		t.Fatal(err)
	}
	if s, _ := r.GetSigning(); s.LastSerial != 1500 || s.Newest != 1500 {
		t.Fatalf("%+v", s)
	}
	// Proves SPEC §10: after a reset the next push is signed after the reset's time.
	if _, err := r.Allocate(1500, 1); !errors.Is(err, ErrClockBehind) {
		t.Fatal(err)
	}
	got, err = r.Allocate(1501, 1)
	if err != nil || got[0] != 1501 {
		t.Fatalf("%v %v", got, err)
	}
	if err := r.ResetClock(0); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestPendingFlag(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	clearPending(t, r, "red1")
	steps := []struct {
		proof string
		do    func() error
	}{
		// Proves SPEC §4: adding a blue portal changes red's file.
		{"SPEC §4: adding a blue portal changes red's file.", func() error { _, err := pairAdd(t, r, "blue1"); return err }},
		// Proves SPEC §4: adding a pending name does not change red's file.
		{"SPEC §4: adding a pending name does not change red's file.", nil},
		// Proves SPEC §4: activating a name changes red's file.
		{"SPEC §4: activating a name changes red's file.", func() error { return r.ActivateName("a.example.test", 5) }},
		// Proves SPEC §4: re-pairing changes red's file.
		{"SPEC §4: re-pairing changes red's file.", func() error { return r.RePair("blue1", newPair(t), 6) }},
		// Proves SPEC §4: removing an active name changes red's file.
		{"SPEC §4: removing an active name changes red's file.", func() error { return r.RemoveName("a.example.test", 7) }},
		// Proves SPEC §4: removing a blue portal changes red's file.
		{"SPEC §4: removing a blue portal changes red's file.", func() error { return r.RemoveBlue("blue1", 8) }},
		// Proves SPEC §4: replacing the tunnel key changes red's file.
		{"SPEC §4: replacing the tunnel key changes red's file.", func() error { return r.ReplaceRedHost("red1", "h", edKey(t)) }},
	}
	for i, s := range steps {
		if s.do == nil {
			// Proves SPEC §4: adding a pending name leaves the flag alone.
			clearPending(t, r, "red1")
			if err := r.AddName("a.example.test", "blue1", grant.ModeOpen, 80, nil, 4); err != nil {
				t.Fatal(err)
			}
			if pending(t, r, "red1") {
				t.Fatal("pending name set the flag")
			}
			continue
		}
		clearPending(t, r, "red1")
		if err := s.do(); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if !pending(t, r, "red1") {
			t.Errorf("%s", s.proof)
		}
	}
	// Proves SPEC §4: removing a pending name does not change red's file.
	if err := r.AddBlueAt("blue9", "red1", newPair(t), 1); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("z.example.test", "blue9", grant.ModeOpen, 80, nil, 4); err != nil {
		t.Fatal(err)
	}
	clearPending(t, r, "red1")
	if err := r.RemoveName("z.example.test", 9); err != nil {
		t.Fatal(err)
	}
	if pending(t, r, "red1") {
		t.Fatal("removing a pending name set the flag")
	}
}

func pairAdd(t *testing.T, r *Registry, name string) (pairing.Pair, error) {
	p := newPair(t)
	return p, r.AddBlueAt(name, "red1", p, 1)
}

func TestRecordPush(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addRed(t, r, "red2", "other.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	addBlue(t, r, "blue3", "red2")
	if p, _ := r.GetPush("red1"); p.Attempted {
		t.Fatal("attempt before any")
	}
	st := grant.Held{Serial: 7, Hash: hash(t)}
	acc := func() *Accepted {
		return &Accepted{Formats: []int{1, 2}, Statement: st, StatementSigned: 90, Grants: []PushedGrant{
			{Blue: "blue1", Held: grant.Held{Serial: 8, Hash: hash(t)}, Signed: 90, Expires: 190},
			{Blue: "blue2", Held: grant.Held{Serial: 9, Hash: hash(t)}, Signed: 90, Expires: 190, LeftOut: true, Reason: "bad key"},
		}}
	}
	// Proves SPEC §4: a push that is not accepted records the attempt and leaves pending true.
	for _, o := range []Outcome{OutcomeRefused, OutcomeUnreachable, OutcomeNoAnswer} {
		if err := r.RecordPush("red1", 100, o, "timed out", nil); err != nil {
			t.Fatal(err)
		}
		p, _ := r.GetPush("red1")
		if !p.Attempted || p.Outcome != o || p.Detail != "timed out" || p.At != 100 || p.Statement.Serial != 0 || !pending(t, r, "red1") {
			t.Fatalf("%+v", p)
		}
	}
	// Proves SPEC §4: an accepted push clears pending and stores formats, statement and grants.
	if err := r.RecordPush("red1", 101, OutcomeAccepted, "", acc()); err != nil {
		t.Fatal(err)
	}
	x, _ := r.GetRed("red1")
	p, _ := r.GetPush("red1")
	g, _ := r.PushedGrants("red1")
	if x.Pending || len(x.Formats) != 2 || x.Formats[1] != 2 || p.Statement != st || p.StatementSigned != 90 || p.Outcome != OutcomeAccepted {
		t.Fatalf("%+v %+v", x, p)
	}
	if len(g) != 2 || g[0].Blue != "blue1" || g[0].Held.Serial != 8 || g[0].Expires != 190 || g[0].LeftOut || !g[1].LeftOut || g[1].Reason != "bad key" {
		t.Fatalf("%+v", g)
	}
	if g3, _ := r.PushedGrants("red2"); len(g3) != 0 {
		t.Fatal("other red has grants")
	}
	// Proves SPEC §4: a later failed attempt keeps the stored statement and grants.
	if err := r.RecordPush("red1", 102, OutcomeUnreachable, "", nil); err != nil {
		t.Fatal(err)
	}
	if p, _ := r.GetPush("red1"); p.Statement != st {
		t.Fatal("statement lost")
	}
	if g, _ := r.PushedGrants("red1"); len(g) != 2 {
		t.Fatal("grants lost")
	}
	bad := func(f func(a *Accepted)) *Accepted { a := acc(); f(a); return a }
	rows := []struct {
		proof   string
		outcome Outcome
		detail  string
		acc     *Accepted
		red     string
		want    error
	}{
		// Proves SPEC §4: an outcome is one of four.
		{"SPEC §4: an outcome is one of four.", "ok", "", nil, "red1", ErrInvalid},
		// Proves SPEC §4: a detail is at most 200 bytes.
		{"SPEC §4: a detail is at most 200 bytes.", OutcomeRefused, strings.Repeat("a", 201), nil, "red1", ErrInvalid},
		// Proves SPEC §4: a detail is printable ASCII.
		{"SPEC §4: a detail is printable ASCII.", OutcomeRefused, "a\nb", nil, "red1", ErrInvalid},
		// Proves SPEC §4: a detail is ASCII.
		{"SPEC §4: a detail is ASCII.", OutcomeRefused, "café", nil, "red1", ErrInvalid},
		// Proves SPEC §4: an accepted push carries what red accepted.
		{"SPEC §4: an accepted push carries what red accepted.", OutcomeAccepted, "", nil, "red1", ErrInvalid},
		// Proves SPEC §4: a refused push carries nothing accepted.
		{"SPEC §4: a refused push carries nothing accepted.", OutcomeRefused, "", acc(), "red1", ErrInvalid},
		// Proves SPEC §4: red's formats are valid.
		{"SPEC §4: red's formats are valid.", OutcomeAccepted, "", bad(func(a *Accepted) { a.Formats = []int{1, 3} }), "red1", ErrInvalid},
		// Proves SPEC §4: the statement's hash is valid.
		{"SPEC §4: the statement's hash is valid.", OutcomeAccepted, "", bad(func(a *Accepted) { a.Statement.Hash = "short" }), "red1", ErrInvalid},
		// Proves SPEC §4: a grant's serial is above zero.
		{"SPEC §4: a grant's serial is above zero.", OutcomeAccepted, "", bad(func(a *Accepted) { a.Grants[0].Held.Serial = 0 }), "red1", ErrInvalid},
		// Proves SPEC §4: a grant expires after it is signed.
		{"SPEC §4: a grant expires after it is signed.", OutcomeAccepted, "", bad(func(a *Accepted) { a.Grants[0].Expires = 90 }), "red1", ErrInvalid},
		// Proves SPEC §4: a reason is printable ASCII.
		{"SPEC §4: a reason is printable ASCII.", OutcomeAccepted, "", bad(func(a *Accepted) { a.Grants[1].Reason = "x\ty" }), "red1", ErrInvalid},
		// Proves SPEC §4: a reason belongs to a grant left out.
		{"SPEC §4: a reason belongs to a grant left out.", OutcomeAccepted, "", bad(func(a *Accepted) { a.Grants[0].Reason = "why" }), "red1", ErrInvalid},
		// Proves SPEC §4: a blue portal appears once.
		{"SPEC §4: a blue portal appears once.", OutcomeAccepted, "", bad(func(a *Accepted) { a.Grants[1].Blue = "blue1" }), "red1", ErrInvalid},
		// Proves SPEC §4: a grant names a blue portal of this red.
		{"SPEC §4: a grant names a blue portal of this red.", OutcomeAccepted, "", bad(func(a *Accepted) { a.Grants[1].Blue = "blue3" }), "red1", ErrInvalid},
		// Proves SPEC §4: the red portal is registered.
		{"SPEC §4: the red portal is registered.", OutcomeRefused, "", nil, "none", ErrNotFound},
	}
	for _, c := range rows {
		if err := r.RecordPush(c.red, 103, c.outcome, c.detail, c.acc); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v", c.proof, err)
		}
	}
	if p, _ := r.GetPush("red1"); p.At != 102 {
		t.Fatal("a refused call changed the record")
	}
	if _, err := r.GetPush("none"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := r.PushedGrants("none"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestSettingsAndActions(t *testing.T) {
	r := newReg(t)
	// Proves SPEC §4: a grant's lifetime defaults to 30 days.
	if l, err := r.GrantLifetime(); err != nil || l != 2_592_000 {
		t.Fatalf("%d %v", l, err)
	}
	// Proves SPEC §4: a grant's lifetime is from one hour to 35 days.
	for _, v := range []int64{0, 3599, 35*24*3600 + 1, -5} {
		if err := r.SetGrantLifetime(v); !errors.Is(err, ErrInvalid) {
			t.Errorf("%d: %v", v, err)
		}
	}
	for _, v := range []int64{3600, 35 * 24 * 3600} {
		if err := r.SetGrantLifetime(v); err != nil {
			t.Fatal(err)
		}
		if l, _ := r.GrantLifetime(); l != v {
			t.Fatal("not stored")
		}
	}
	// Proves SPEC §7: the record of admin actions is kept, newest first, and its text is plain ASCII of bounded size.
	for i := 1; i <= 3; i++ {
		if err := r.LogAction(int64(i), "action "+strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	a, err := r.Actions(2)
	if err != nil || len(a) != 2 || a[0].Text != "action 3" || a[1].At != 2 {
		t.Fatalf("%+v %v", a, err)
	}
	for _, s := range []string{strings.Repeat("a", 501), "a\nb", "é"} {
		if err := r.LogAction(5, s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", s, err)
		}
	}
	if err := r.LogAction(5, strings.Repeat("a", 500)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Actions(0); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestErrorsDoNotRepeatInput(t *testing.T) {
	// Proves SPEC §7: no error contains any part of what the caller passed in.
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	secret := "zq9secretword"
	var errs []error
	errs = append(errs, r.AddRed(secret, "example.test", "h", edKey(t)))
	errs = append(errs, r.AddRed("x", secret+"_.test", "h", edKey(t)))
	errs = append(errs, r.AddRed("red1", "q.test", "h", edKey(t)))
	errs = append(errs, r.AddRed("red9", "q.test", secret+" x", edKey(t)))
	errs = append(errs, r.AddRed("red9", "q.test", "h", secret))
	errs = append(errs, r.AddBlueAt(secret+"!", "red1", newPair(t), 1))
	errs = append(errs, r.AddBlueAt("b2", secret, newPair(t), 1))
	p := newPair(t)
	p.Authority = secret
	errs = append(errs, r.AddBlueAt("b2", "red1", p, 1))
	errs = append(errs, r.AddName(secret+"!.example.test", "blue1", grant.ModeOpen, 1, nil, 1))
	errs = append(errs, r.AddName("a."+secret+".example.test", "blue1", grant.ModeOpen, 1, nil, 1))
	errs = append(errs, r.AddName("a.example.test", secret, grant.ModeOpen, 1, nil, 1))
	errs = append(errs, r.AddName("a.example.test", "blue1", grant.ModeOpen, 1, &grant.Account{Name: secret + "!", UID: 5}, 1))
	errs = append(errs, r.ActivateName(secret, 1), r.RemoveName(secret, 1), r.Release(secret, 1))
	errs = append(errs, r.SetSigner(secret+"!", ecKey(t)), r.SetSigner("file", secret))
	errs = append(errs, r.LogAction(1, secret+"\n"), r.RecordPush("red1", 1, Outcome(secret), "", nil))
	errs = append(errs, r.RecordPush("red1", 1, OutcomeRefused, secret+"\n", nil))
	_, e := r.GetRed(secret)
	errs = append(errs, e)
	_, e = r.GetBlue(secret)
	errs = append(errs, e)
	for i, err := range errs {
		if err == nil {
			t.Errorf("error %d is nil", i)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error %d repeats input: %v", i, err)
		}
	}
	// Proves SPEC §7: a failure of the database is the fixed storage error and nothing from the driver.
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetRed("red1"); !errors.Is(err, ErrStorage) || err.Error() != ErrStorage.Error() {
		t.Fatalf("%v", err)
	}
}

func TestTwoRegistriesDoNotInterleave(t *testing.T) {
	// Proves SPEC §7: two runs of the program on one file cannot lose each other's serial numbers.
	path := filepath.Join(t.TempDir(), "admin")
	a, _ := openDir(t, path)
	b, _ := openDir(t, path)
	// Each call signs at a later time than any before it was handed out;
	// a run that reaches the file after a later one is refused as behind.
	seen := map[int64]bool{}
	var clock atomic.Int64
	clock.Store(1000)
	done := make(chan []int64, 2)
	for _, r := range []*Registry{a, b} {
		go func() {
			var got []int64
			for i := 0; i < 20; i++ {
				s, err := r.Allocate(clock.Add(1), 3)
				if errors.Is(err, ErrClockBehind) {
					continue
				}
				if err != nil {
					t.Error(err)
					break
				}
				got = append(got, s...)
			}
			done <- got
		}()
	}
	n := 0
	for i := 0; i < 2; i++ {
		for _, s := range <-done {
			if seen[s] {
				t.Fatalf("serial %d issued twice", s)
			}
			seen[s] = true
			n++
		}
	}
	if n < 3 {
		t.Fatalf("%d serials", n)
	}
}
