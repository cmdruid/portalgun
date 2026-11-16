package admin

import (
	"bytes"
	"strings"
	"testing"
)

// Proves SPEC §12: --signer names a kind of grant key, file or tpm; anything else is a usage error with a fixed text.
func TestSignerFlag(t *testing.T) {
	var out, errb bytes.Buffer
	code := Main([]string{"--dir", t.TempDir(), "--signer", "Bogus_Kind", "red", "list"}, strings.NewReader(""), &out, &errb)
	if code != exitUsage || errb.String() != "portalgun: --signer is file or tpm\n" || out.Len() != 0 {
		t.Fatalf("%d %q", code, errb.String())
	}
	// Env.Signer is checked too, when a signature is needed.
	f := newFixture(t)
	f.signer = "Bogus_Kind"
	r := f.run("gateway", "add", "r1", testDest, "--zone", testZone, "--by-hand")
	if r.code != 1 || r.err != "portalgun: "+errSignerFlag.Error()+"\n" {
		t.Fatalf("%d %q", r.code, r.all())
	}
}
