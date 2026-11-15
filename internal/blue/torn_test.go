package blue

import (
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
)

// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the owner
// on 2026-11-14) and SPEC §7: the state a write cut short leaves, the grant
// and statement files written and the memory not, made by writing the files
// directly. A restart takes up the newer grant and statement (rather than
// ignore the grant, hold none, and end every link at start, judged against
// none): the grant is in force, its link lives, and a lower serial is
// refused. A grant file of the memory's serial with another hash is still
// ignored.
func TestTornWriteTakesStoredFiles(t *testing.T) {
	u := newUnit(t)
	linkMode := func(g *grant.Grant) {
		g.Entries[0].Mode, g.Entries[0].Generation = grant.ModeLink, 1
	}
	if !u.p.applyGrant(u.grantEnv(10, linkMode), nil) {
		t.Fatal("serial 10 refused")
	}
	b := &Blue{impl: u.p}
	app := mustName(t, "app.example.test")
	m, err := b.NewLink(0, app, link.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	tok := m.URL[len(m.URL)-link.SecretLen:]

	// Grant 11, and a statement, in their files; the memory still records
	// grant 10 and no statement.
	env11 := u.grantEnv(11, linkMode)
	if err := u.dir.Write(grantFile, env11); err != nil {
		t.Fatal(err)
	}
	red := newRedID(t)
	stmt := stmtEnv(t, u.admin, red.Public(), u.clock, 7, nil)
	if err := u.dir.Write(statementFile, stmt); err != nil {
		t.Fatal(err)
	}
	p := u.open(u.clock)
	if g := p.inForce(); g == nil || g.Serial != 11 {
		t.Fatal("the restarted blue does not hold the grant in the torn file")
	}
	if s := p.status(); s.Grant.Serial != 11 || s.Statement.Serial != 7 {
		t.Fatalf("the memory taken up: grant %+v, statement %+v", s.Grant, s.Statement)
	}
	if st := p.stmt.Load(); st == nil || st.Serial != 7 {
		t.Fatal("the statement in the torn file is not held")
	}
	if _, usable := p.checkLink(app, tokenOf(t, tok), p.timeNow()); usable != link.Usable {
		t.Fatalf("the link after the restart: %v", usable)
	}
	if p.applyGrant(u.grantEnv(10, linkMode), nil) {
		t.Fatal("serial 10 accepted after the torn file's 11")
	}
	if u.log.count("stored grant newer than the memory taken up") != 1 {
		t.Fatalf("not logged: %q", u.log.all())
	}

	// The same serial as the memory with another hash is no torn write.
	if err := p.flush(); err != nil {
		t.Fatal(err)
	}
	other := u.grantEnv(11, func(g *grant.Grant) { linkMode(g); g.Expires-- })
	if err := u.dir.Write(grantFile, other); err != nil {
		t.Fatal(err)
	}
	if g := u.open(u.clock).inForce(); g != nil {
		t.Fatal("a grant file of the memory's serial with another hash was taken up")
	}
}
