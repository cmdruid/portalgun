package admin

import "testing"

// Proves SPEC §6 ("Proposed for phase N"): an unlisted portal on a machine that is not registered gets the refusal for an unknown machine, not the one for a missing wildcard.
func TestOpenUnlistedUnknownMachine(t *testing.T) {
	f := keyFixture(t)
	r := f.run("open", "nope", "8080", "--link")
	if r.code != exitFail || r.err != "portalgun: refused: no such gateway, machine or portal is registered\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
}
