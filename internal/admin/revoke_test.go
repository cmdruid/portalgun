package admin

import (
	"strings"
	"testing"
)

// Proves SPEC §6: this name has no links to end, and a name that does not exist is refused, each with a fixed text and status 1.
func TestLinkRevokeRefusals(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.activeName("o.example.test", "b1")
	before := f.red.pushedBytes()
	r := f.run("revoke", "o.example.test", "--links")
	if r.code != exitFail || r.err != "portalgun: refused: this portal has no links to end\n" || r.out != "" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	r = f.run("revoke", "nosuch.example.test", "--links")
	if r.code != exitFail || r.err != "portalgun: refused: no such gateway, machine or portal is registered\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("a refused command pushed")
	}
}

// Proves SPEC §9: `revoke` is a usage error without a portal, with a second name, with none or more than one of --keys, --links and --all.
// Proves SPEC §9 ("Proposed for phase L"): revoke takes exactly one of --keys, --links and --all (L-9).
func TestLinkRevokeUsage(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	for _, args := range [][]string{
		{"link"},
		{"revoke"},
		{"revoke", "--links"},
		{"revoke", "a.example.test"},
		{"revoke", "a.example.test", "--keys", "--links"},
		{"revoke", "a.example.test", "--all", "--links"},
		{"revoke", "a.example.test", "someid", "--links"},
		{"revoke", "a.example.test", "b.example.test", "--links"},
	} {
		if r := f.run(args...); r.code != exitUsage {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
	if r := f.run("revoke"); !strings.Contains(r.err, "revoke <portal> --keys | --links | --all") {
		t.Errorf("usage text lacks the command: %q", r.err)
	}
}
