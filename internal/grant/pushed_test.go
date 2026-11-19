package grant

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/signed"
)

// pushedFixture holds what the pushed-file tests build on.
type pushedFixture struct {
	admin    signed.Signer
	red      signed.Signer
	portalA  signed.Signer
	portalB  signed.Signer
	stmt     []byte // the statement's envelope
	grantA   []byte
	grantB   []byte
	grantAP  []byte // payloads
	grantBP  []byte
	adminKey signed.PublicKey
	redKey   signed.PublicKey
}

func seal(t testing.TB, kind signed.Kind, payload []byte, s signed.Signer) []byte {
	t.Helper()
	env, err := signed.Seal(kind, payload, s)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func grantFor(t testing.TB, key signed.PublicKey, portal string) *Grant {
	g := validGrant(t)
	g.PortalKey = key.String()
	g.Portal = portal
	if portal != "alpha" {
		// A second machine holds names of its own: no two grants in a file
		// may hold the same name or the same wildcard.
		g.Wildcard = ""
		g.Entries = []Entry{{Kind: KindStatic, Name: portal + ".example.test", Access: AccessOpen, Port: 3000}}
	}
	return g
}

// Proves SPEC §10: a grant that claims a name or a wildcard an earlier grant in the file holds is left out.
func TestOpenPushedNameHeldTwice(t *testing.T) {
	f := newPushedFixture(t)
	a, err := ParseGrant(f.grantAP)
	if err != nil {
		t.Fatal(err)
	}
	zone := a.Zone().String()
	var static string
	for _, e := range a.Entries {
		if e.Kind == KindStatic {
			static = e.Name
		}
	}
	claims := map[string]func(g *Grant){
		"the same static name": func(g *Grant) {
			g.Entries = []Entry{{Kind: KindStatic, Name: static, Access: AccessOpen, Port: 3000}}
		},
		"the same wildcard": func(g *Grant) { g.Wildcard, g.Entries = a.Wildcard, []Entry{} },
		"a static name that is the other's wildcard label": func(g *Grant) {
			g.Entries = []Entry{{Kind: KindStatic, Name: a.Wildcard + "." + zone, Access: AccessOpen, Port: 3000}}
		},
	}
	for what, change := range claims {
		g := grantFor(t, f.portalB.Public(), "beta")
		change(g)
		p, err := g.Marshal()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		out, err := OpenPushed(f.file(t, f.grantA, seal(t, signed.Grant, p, f.admin)), f.adminKey, f.redKey)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if len(out.Grants) != 1 || len(out.Rejected) != 1 || out.Rejected[0].Index != 1 {
			t.Errorf("%s: accepted %d, rejected %v; want the second grant left out", what, len(out.Grants), out.Rejected)
			continue
		}
		wantRefusal(t, out.Rejected[0].Err, false, ruleNameHeld)
	}
}

func newPushedFixture(t testing.TB) *pushedFixture {
	t.Helper()
	f := &pushedFixture{admin: newAdmin(t), red: newEd25519(t), portalA: newEd25519(t), portalB: newEd25519(t)}
	f.adminKey, f.redKey = f.admin.Public(), f.red.Public()
	st := validStatement(t)
	st.TunnelKey = f.redKey.String()
	sp, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	f.stmt = seal(t, signed.Statement, sp, f.admin)
	f.grantAP, err = grantFor(t, f.portalA.Public(), "alpha").Marshal()
	if err != nil {
		t.Fatal(err)
	}
	f.grantBP, err = grantFor(t, f.portalB.Public(), "beta").Marshal()
	if err != nil {
		t.Fatal(err)
	}
	f.grantA = seal(t, signed.Grant, f.grantAP, f.admin)
	f.grantB = seal(t, signed.Grant, f.grantBP, f.admin)
	return f
}

func (f *pushedFixture) file(t testing.TB, grants ...[]byte) []byte {
	t.Helper()
	out, err := MarshalPushed(f.stmt, grants)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Proves SPEC §10: the pushed file is the statement and the grants' envelopes, as they are, in the fixed text.
func TestMarshalPushedLayout(t *testing.T) {
	f := newPushedFixture(t)
	got := f.file(t, f.grantA, f.grantB)
	want := `{"format":5,"statement":` + string(f.stmt) + `,"grants":[` + string(f.grantA) + `,` + string(f.grantB) + `]}`
	if string(got) != want {
		t.Fatalf("layout:\n%s", got)
	}
	empty := f.file(t)
	if string(empty) != `{"format":5,"statement":`+string(f.stmt)+`,"grants":[]}` {
		t.Fatalf("empty layout: %s", empty)
	}
	// Proves SPEC §10: MarshalPushed does not open the envelopes.
	if _, err := MarshalPushed([]byte("x"), [][]byte{[]byte("y")}); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §10: MarshalPushed refuses a file over MaxPushed.
	big := bytes.Repeat([]byte("a"), MaxPushed/2)
	if _, err := MarshalPushed(f.stmt, [][]byte{big, big}); !errors.Is(err, ErrSize) {
		t.Fatalf("got %v", err)
	}
}

// Proves SPEC §10: red accepts a file whose statement and grants verify, and hands back the envelopes as they came.
func TestOpenPushedAccepts(t *testing.T) {
	f := newPushedFixture(t)
	file := f.file(t, f.grantA, f.grantB)
	p, err := OpenPushed(file, f.adminKey, f.redKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rejected) != 0 || len(p.Grants) != 2 {
		t.Fatalf("grants %d rejected %v", len(p.Grants), p.Rejected)
	}
	if p.Statement.TunnelKey != f.redKey.String() || !bytes.Equal(p.StatementEnvelope, f.stmt) {
		t.Fatal("statement")
	}
	if !bytes.Equal(p.Grants[0].Envelope, f.grantA) || !bytes.Equal(p.Grants[1].Envelope, f.grantB) {
		t.Fatal("envelopes differ")
	}
	if p.Grants[0].Hash != Hash(f.grantAP) || p.Grants[1].Hash != Hash(f.grantBP) {
		t.Fatal("hashes differ")
	}
	if p.Grants[0].Grant.Portal != "alpha" || p.Grants[1].Grant.Portal != "beta" {
		t.Fatal("grants out of order")
	}
	// the result does not alias the input file
	file[bytes.Index(file, f.grantA)] = '!'
	if p.Grants[0].Envelope[0] != '{' {
		t.Fatal("envelope aliases the file")
	}
}

// Proves SPEC §10: a file with no grants is accepted, with empty lists.
func TestOpenPushedZeroGrants(t *testing.T) {
	f := newPushedFixture(t)
	p, err := OpenPushed(f.file(t), f.adminKey, f.redKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Grants) != 0 || len(p.Rejected) != 0 || p.Statement == nil {
		t.Fatalf("%+v", p)
	}
}

// Proves SPEC §10: a bad statement refuses the whole file with ErrStatement and returns nothing.
func TestOpenPushedStatementRefused(t *testing.T) {
	f := newPushedFixture(t)
	st := validStatement(t)
	st.TunnelKey = f.redKey.String()
	sp, _ := st.Marshal()
	otherKey := validStatement(t)
	otherKey.TunnelKey = newKeyText(t)
	op, _ := otherKey.Marshal()
	badPayload := validStatement(t)
	badPayload.TunnelKey = f.redKey.String()
	badPayload.Serial = 0
	bad := string(canonical(badPayload))
	rows := []struct {
		name string
		env  []byte
	}{
		// Proves SPEC §10: a statement signed by another admin key refuses the file.
		{"other admin", seal(t, signed.Statement, sp, newAdmin(t))},
		// Proves SPEC §10: a statement naming another tunnel key refuses the file.
		{"other tunnel key", seal(t, signed.Statement, op, f.admin)},
		// Proves SPEC §10: a statement sealed as a grant refuses the file.
		{"sealed as grant", seal(t, signed.Grant, sp, f.admin)},
		// Proves SPEC §10: a statement whose payload breaks a rule refuses the file.
		{"invalid payload", seal(t, signed.Statement, []byte(bad), f.admin)},
		// Proves SPEC §10: a statement that is not an envelope refuses the file.
		{"not an envelope", []byte(`"x"`)},
		// Proves SPEC §10: a null statement refuses the file.
		{"null", []byte(`null`)},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			file, _ := MarshalPushed(r.env, [][]byte{f.grantA})
			p, err := OpenPushed(file, f.adminKey, f.redKey)
			if p != nil || !errors.Is(err, ErrStatement) {
				t.Fatalf("got %v, %v", p, err)
			}
		})
	}
	// Proves SPEC §10: a statement named for the tunnel key of another red is refused with a fixed text.
	_, err := OpenPushed(f.file(t), f.adminKey, newEd25519(t).Public())
	if !errors.Is(err, ErrStatement) || !errors.Is(err, ErrInvalid) || err.Error() != ErrStatement.Error()+": "+ErrInvalid.Error()+": "+ruleStmtKey {
		t.Fatalf("got %v", err)
	}
}

// Proves SPEC §10: each grant is checked alone, and one that fails is listed with its index while the rest are kept.
func TestOpenPushedGrantRejected(t *testing.T) {
	f := newPushedFixture(t)
	invalidGrant := grantFor(t, newEd25519(t).Public(), "gamma")
	invalidGrant.Serial = 0
	otherTunnel := grantFor(t, newEd25519(t).Public(), "delta")
	otherTunnel.Tunnel = "tunnel.other.test"
	otherTunnel.Entries = []Entry{}
	otherTunnel.Wildcard = ""
	otherP, err := otherTunnel.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	dupP, err := grantFor(t, f.portalA.Public(), "again").Marshal()
	if err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name string
		env  []byte
		is   error
	}{
		// Proves SPEC §10: a grant signed by another key is rejected.
		{"other signer", seal(t, signed.Grant, f.grantBP, newAdmin(t)), signed.ErrSignature},
		// Proves SPEC §10: a grant with an invalid payload, correctly sealed, is rejected.
		{"invalid payload", seal(t, signed.Grant, canonical(invalidGrant), f.admin), ErrInvalid},
		// Proves SPEC §10: a grant sealed as a statement is rejected.
		{"sealed as statement", seal(t, signed.Statement, f.grantBP, f.admin), signed.ErrSignature},
		// Proves SPEC §10: a grant for another tunnel address is rejected.
		{"other tunnel", seal(t, signed.Grant, otherP, f.admin), ErrInvalid},
		// Proves SPEC §10: a grant not in the one spelling is rejected.
		{"bad spelling", seal(t, signed.Grant, append(append([]byte(nil), f.grantBP...), '\n'), f.admin), ErrSpelling},
		// Proves SPEC §10: a grant that is not an envelope is rejected.
		{"not an envelope", []byte(`{}`), signed.ErrForm},
		// Proves SPEC §10: a second grant for a machine key already taken is rejected.
		{"same machine key", seal(t, signed.Grant, dupP, f.admin), ErrInvalid},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			file := f.file(t, f.grantA, r.env, f.grantB)
			p, err := OpenPushed(file, f.adminKey, f.redKey)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Rejected) != 1 || p.Rejected[0].Index != 1 || !errors.Is(p.Rejected[0].Err, r.is) {
				t.Fatalf("rejected %+v", p.Rejected)
			}
			if len(p.Grants) != 2 || !bytes.Equal(p.Grants[0].Envelope, f.grantA) || !bytes.Equal(p.Grants[1].Envelope, f.grantB) {
				t.Fatalf("grants %d", len(p.Grants))
			}
			if e := p.Rejected[0].Err.Error(); strings.Contains(e, "alpha") || strings.Contains(e, "gamma") {
				t.Fatalf("error repeats input: %s", e)
			}
		})
	}
	// Proves SPEC §10: a rejected grant does not take its machine key, so a later grant for it passes.
	badForA := grantFor(t, f.portalA.Public(), "alpha")
	badForA.Serial = 0
	file := f.file(t, seal(t, signed.Grant, canonical(badForA), f.admin), f.grantA)
	p, err := OpenPushed(file, f.adminKey, f.redKey)
	if err != nil || len(p.Rejected) != 1 || len(p.Grants) != 1 || p.Grants[0].Grant.Portal != "alpha" {
		t.Fatalf("got %+v, %v", p, err)
	}
	// Proves SPEC §10: a grant over MaxGrant in its envelope is rejected, not fatal.
	huge := bytes.Repeat([]byte("A"), 2*MaxGrant)
	file = f.file(t, []byte(`{"payload":"`+string(huge)+`","signature":"`+strings.Repeat("A", 86)+`"}`))
	p, err = OpenPushed(file, f.adminKey, f.redKey)
	if err != nil || len(p.Rejected) != 1 || !errors.Is(p.Rejected[0].Err, signed.ErrSize) {
		t.Fatalf("got %+v, %v", p, err)
	}
}

// Proves SPEC §10: a pushed file not in the one spelling, or of another format, is refused whole.
func TestOpenPushedFileRefused(t *testing.T) {
	f := newPushedFixture(t)
	good := string(f.file(t, f.grantA))
	rows := []struct {
		name string
		file []byte
		want error
	}{
		// Proves SPEC §10: whitespace added to a pushed file is refused.
		{"trailing newline", []byte(good + "\n"), ErrSpelling},
		{"leading space", []byte(" " + good), ErrSpelling},
		{"space after colon", []byte(strings.Replace(good, `"format":`, `"format": `, 1)), ErrSpelling},
		{"space in list", []byte(strings.Replace(good, `"grants":[`, `"grants":[ `, 1)), ErrSpelling},
		// Proves SPEC §10: an unknown member of a pushed file is refused.
		{"unknown member", []byte(strings.Replace(good, `,"grants"`, `,"extra":1,"grants"`, 1)), ErrSpelling},
		// Proves SPEC §10: grants null in a pushed file is refused as a spelling.
		{"grants null", []byte(`{"format":5,"statement":` + string(f.stmt) + `,"grants":null}`), ErrSpelling},
		{"grants missing", []byte(`{"format":5,"statement":` + string(f.stmt) + `}`), ErrSpelling},
		{"statement missing", []byte(`{"format":5,"grants":[]}`), ErrSpelling},
		// Proves SPEC §10: members of a pushed file in another order are refused.
		{"swapped members", []byte(`{"statement":` + string(f.stmt) + `,"format":5,"grants":[]}`), ErrSpelling},
		{"repeated member", []byte(`{"format":5,"format":5,"statement":` + string(f.stmt) + `,"grants":[]}`), ErrSpelling},
		// Proves SPEC §10: a pushed file of a format newer than this program reads is refused with ErrFormat.
		{"format 6", []byte(strings.Replace(good, `"format":5`, `"format":6`, 1)), ErrFormat},
		// Proves SPEC §6 ("Proposed for phase P"): a pushed file of format 4, the one before, is refused with ErrFormat.
		{"format 4", []byte(strings.Replace(good, `"format":5`, `"format":4`, 1)), ErrFormat},
		{"format 3", []byte(strings.Replace(good, `"format":5`, `"format":3`, 1)), ErrFormat},
		// Proves SPEC §6 ("Proposed for phase N"): a pushed file of a format before 3 is refused with ErrFormat.
		{"format 2", []byte(strings.Replace(good, `"format":5`, `"format":2`, 1)), ErrFormat},
		{"format 1", []byte(strings.Replace(good, `"format":5`, `"format":1`, 1)), ErrFormat},
		{"format 0", []byte(strings.Replace(good, `"format":5`, `"format":0`, 1)), ErrFormat},
		{"format 5.0", []byte(strings.Replace(good, `"format":5`, `"format":5.0`, 1)), ErrSpelling},
		{"second value", []byte(good + good), ErrSpelling},
		{"empty", nil, ErrSpelling},
		{"null", []byte("null"), ErrSpelling},
		{"array", []byte("[]"), ErrSpelling},
		{"nested", []byte(`{"format":` + strings.Repeat("[", 100000)), ErrSpelling},
		// Proves SPEC §10: a file over MaxPushed is refused as too large.
		{"over MaxPushed", bytes.Repeat([]byte("x"), MaxPushed+1), ErrSize},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			p, err := OpenPushed(r.file, f.adminKey, f.redKey)
			if p != nil || !errors.Is(err, r.want) {
				t.Fatalf("got %v, %v", p, err)
			}
		})
	}
}
