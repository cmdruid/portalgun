package admin

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// brokenOut is a standard output that takes nothing, as a closed pipe or a
// full disk.
type brokenOut struct{}

func (brokenOut) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// Proves SPEC §6 ("Proposed for phase O"): a key or a link that `key generate` or `link generate` cannot write to standard output is not kept, since nobody received it: the command exits 1 with a fixed text, removes the record, and pushes the registry as it stands once more, with a grant that lists no key or link, saying in one last line that the gateway accepted it.
func TestUnwrittenSecretNotKept(t *testing.T) {
	for _, kind := range []string{"key generate", "link generate"} {
		f := credFixture(t)
		f.stdout = brokenOut{}
		portal := map[string]string{"key generate": "k.example.test", "link generate": "l.example.test"}[kind]
		words := strings.Fields(kind)
		before := f.red.pushes.Load()
		r := f.run(words[0], words[1], portal)
		if r.code != exitFail || secretRE.MatchString(r.err) {
			t.Fatalf("%s: %d %q", kind, r.code, r.err)
		}
		if !strings.Contains(r.err, "portalgun: "+fmt.Sprintf(msgCredUnwritten, words[0])+"\n") ||
			!strings.HasSuffix(r.err, "portalgun: "+fmt.Sprintf(msgRepushAccepted, words[0], words[0])+"\n") {
			t.Fatalf("%s: %q", kind, r.err)
		}
		if n := f.red.pushes.Load() - before; n != 2 {
			t.Fatalf("%s: %d pushes, want the grant and the one after it", kind, n)
		}
		if cs := f.creds("b1"); len(cs) != 0 {
			t.Fatalf("%s: kept %+v", kind, cs)
		}
		if e := f.pushedEntry(portal); e.Keys != nil || e.Links != nil {
			t.Fatalf("%s: the gateway holds %+v", kind, e)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): when `key add` cannot write the key's identifier to standard output, the key stays added, and the command exits 1 with a fixed text that says so and names `key list`, which shows the identifier again.
func TestUnwrittenKeyIDKept(t *testing.T) {
	f := credFixture(t)
	f.stdout = brokenOut{}
	before := f.red.pushes.Load()
	r := f.runIn(appKey+"\n", "key", "add", "k.example.test")
	if r.code != exitFail || !strings.HasSuffix(r.err, "portalgun: "+fmt.Sprintf(msgKeyIDUnwritten, "k.example.test")+"\n") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if n := f.red.pushes.Load() - before; n != 1 {
		t.Fatalf("%d pushes, want 1", n)
	}
	cs := f.creds("b1")
	if len(cs) != 1 {
		t.Fatalf("kept %+v", cs)
	}
	f.stdout = nil
	if l := f.must(0, "key", "list", "k.example.test"); !strings.Contains(l.out, cs[0].ID) {
		t.Fatalf("key list: %q", l.out)
	}
	if e := f.pushedEntry("k.example.test"); len(e.Keys) != 1 {
		t.Fatalf("the gateway holds %+v", e)
	}
}
