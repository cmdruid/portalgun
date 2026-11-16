package admin

import (
	"fmt"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

const fullRule = "this machine already holds the most names a machine may (40)"

// Proves SPEC §8 ("The most names a machine holds"): `open` of a static
// name and of a fixed name is refused with a fixed sentence once the
// machine holds grant.MaxNames, and changes nothing.
func TestNameAddRefusedAtMaxNames(t *testing.T) {
	w := newWorld(t)
	w.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	w.publishWildcard("apps", "b1")
	w.must(0, "verify", wildName)
	w.clk.Advance(60e9)
	// app.example.test is the world's first name of b1.
	for i := 1; i < grant.MaxNames; i++ {
		w.must(0, "open", "--on", "b1", "--to", "port:"+fmt.Sprint(3000+i), "--access", "public", "--name", fmt.Sprintf("s%d", i))
	}
	before := w.must(0, "list").out
	want := "portalgun: refused: registry: invalid: " + fullRule + "\n"
	if r := w.run("open", "--on", "b1", "--to", "port:4000", "--access", "public", "--name", "extra"); r.code != 1 || r.out != "" || r.err != want {
		t.Fatalf("static: exit %d, %q, %q", r.code, r.out, r.err)
	}
	if r := w.run("open", "--on", "b1", "--to", "port:4000", "--access", "public", "--name", "extra.apps"); r.code != 1 || r.out != "" || r.err != want {
		t.Fatalf("fixed: exit %d, %q, %q", r.code, r.out, r.err)
	}
	if after := w.must(0, "list").out; after != before {
		t.Fatalf("names changed:\n%s\nto\n%s", before, after)
	}
}
