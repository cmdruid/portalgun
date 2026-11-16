package red

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §10: a red whose stored file is damaged after its statement still holds that statement, and refuses an older file afterwards.
func TestServiceStoredFileDamagedHoldsStatement(t *testing.T) {
	h := newHost(t)
	p := newPortal(t, "alpha")
	stored := h.file(h.goodStatement(5), h.grantFor(p, 5, "a.example.test"))
	cut := bytes.Index(stored, []byte(`"grants":[`))
	if cut < 0 {
		t.Fatal("no grants in the file")
	}
	if err := h.state.Write(pushedFile, stored[:cut+12]); err != nil {
		t.Fatal(err)
	}
	h.run()
	h.waitHostLog("the stored pushed file does not load; red holds its statement")
	older := h.file(h.goodStatement(3), h.grantFor(p, 3, "a.example.test"))
	if a := h.push(older); a.Result != push.Refused || a.Reason != push.ReasonOlder {
		t.Fatalf("an older file: %+v", a)
	}
	newer := h.file(h.goodStatement(6), h.grantFor(p, 6, "a.example.test"))
	if a := h.push(newer); a.Result != push.Accepted {
		t.Fatalf("a newer file: %+v", a)
	}
	h.mustTunnel(p)
}

// Proves SPEC §10: a red whose stored file is missing but whose file before it is good holds that file's statement, and refuses an older file afterwards.
func TestServiceStoredPrevHoldsStatement(t *testing.T) {
	h := newHost(t)
	p := newPortal(t, "alpha")
	if err := h.state.Write(pushedPrev, h.file(h.goodStatement(5), h.grantFor(p, 5, "a.example.test"))); err != nil {
		t.Fatal(err)
	}
	h.run()
	h.waitHostLog("the stored pushed file does not load; red holds the statement of the file before it")
	older := h.file(h.goodStatement(4), h.grantFor(p, 4, "a.example.test"))
	if a := h.push(older); a.Result != push.Refused || a.Reason != push.ReasonOlder {
		t.Fatalf("an older file: %+v", a)
	}
	newer := h.file(h.goodStatement(6), h.grantFor(p, 6, "a.example.test"))
	if a := h.push(newer); a.Result != push.Accepted {
		t.Fatalf("a newer file: %+v", a)
	}
}

// Proves SPEC §10: a red whose stored file and the file before it are both damaged holds nothing, says so, and is rebuilt: it accepts any file within its thirty days.
func TestServiceStoredNothingHeld(t *testing.T) {
	h := newHost(t)
	p := newPortal(t, "alpha")
	for _, name := range []string{pushedFile, pushedPrev} {
		if err := h.state.Write(name, []byte(`{"format":1,"statement":`)); err != nil {
			t.Fatal(err)
		}
	}
	h.run()
	h.waitHostLog("the stored pushed file does not load; red holds no statement")
	if a := h.push(h.file(h.goodStatement(1), h.grantFor(p, 1, "a.example.test"))); a.Result != push.Accepted {
		t.Fatalf("answer %+v", a)
	}
}

// Proves SPEC §10: the statement of a stored file is taken only if it verifies under the admin's key and names red's own key.
func TestHeldOfStored(t *testing.T) {
	h := newHost(t)
	p := newPortal(t, "alpha")
	good := h.file(h.goodStatement(7), h.grantFor(p, 7, "a.example.test"))
	other := newPortal(t, "other")
	cases := []struct {
		file []byte
		ok   bool
	}{
		// Proves SPEC §10: a whole stored file gives its statement.
		{good, true},
		// Proves SPEC §10: a stored file cut after its statement gives its statement.
		{good[:bytes.Index(good, []byte(`"grants"`))], true},
		// Proves SPEC §10: a stored file cut inside its statement gives nothing.
		{good[:30], false},
		// Proves SPEC §10: a stored statement naming another tunnel key gives nothing.
		{h.file(h.statement(7, other.pub, h.admin)), false},
		// Proves SPEC §10: a stored statement signed by another key gives nothing.
		{h.file(h.statement(7, h.redPub, newAdmin(t))), false},
		// Proves SPEC §10: a stored file whose first field is not the format gives nothing.
		{[]byte(`{"statement":1}`), false},
		// Proves SPEC §10: an empty stored file gives nothing.
		{nil, false},
	}
	for i, c := range cases {
		held, ok := heldOf(c.file, h.admin.Public(), h.redPub)
		if ok != c.ok {
			t.Errorf("case %d: %v", i, ok)
		}
		if ok && held.Serial != 7 {
			t.Errorf("case %d: serial %d", i, held.Serial)
		}
	}
}

// waitHostLog waits until the service's log holds s.
func (h *host) waitHostLog(s string) {
	h.t.Helper()
	testutil.Eventually(h.t, within, "the service's log line", func() bool { return strings.Contains(h.log.String(), s) })
}

// storedSeed is a stored file holding a statement of serial 7 naming own,
// signed by admin, and one grant.
func storedSeed(tb testing.TB, admin signed.Signer, own signed.PublicKey) []byte {
	tb.Helper()
	p, err := (&grant.Statement{Format: grant.Format, Tunnel: tunnelHost, TunnelKey: own.String(), Serial: 7, Signed: 1000, Expires: 2000}).Marshal()
	if err != nil {
		tb.Fatal(err)
	}
	st, err := signed.Seal(signed.Statement, p, admin)
	if err != nil {
		tb.Fatal(err)
	}
	b, err := grant.MarshalPushed(st, [][]byte{[]byte(`{}`)})
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// Proves SPEC §10: whatever bytes a stored file holds, red takes from it only a statement that verifies under the admin's key and names red's own key, and never panics.
func FuzzHeldOf(f *testing.F) {
	admin := newAdmin(f)
	own := newPortal(f, "red").pub
	good := storedSeed(f, admin, own)
	f.Add(good)
	f.Add(good[:len(good)/2])
	f.Add(good[:bytes.Index(good, []byte(`"grants"`))])
	f.Add([]byte(`{"format":1,"statement":{"payload":"","signature":""}}`))
	f.Add([]byte(`{"format":1e999,"statement":`))
	f.Fuzz(func(t *testing.T, file []byte) {
		held, ok := heldOf(file, admin.Public(), own)
		if !ok {
			if held != (grant.Accepted{}) {
				t.Fatal("something held from a refused file")
			}
			return
		}
		// Only the admin signs statements, and it signed serial 7 alone.
		if held.Serial != 7 {
			t.Fatalf("serial %d", held.Serial)
		}
	})
}
