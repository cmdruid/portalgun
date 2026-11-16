package red

import (
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §4 "Pairing": replacing a machine's key is pairing again; the old key stops working at the push: its tunnel is closed, a new tunnel with it is refused, and the new key is accepted.
func TestReplacedKeyStopsWorkingAtThePush(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	oldKey := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(oldKey, 1, "app."+zone))
	f.serve()
	b := f.mustBlue(oldKey, nil)

	// The same machine, paired again: a new key in a new grant.
	newKey := newPortal(t, "alpha")
	f.load(f.goodStatement(2), f.grantFor(newKey, 2, "app."+zone))
	select {
	case <-b.b.Done():
	case <-time.After(within):
		t.Fatal("the old key's tunnel was not closed at the push")
	}
	testutil.Eventually(t, within, "the old key is no longer connected", func() bool { return !f.r.Connected(oldKey.pub) })
	if _, err := f.dialBlue(oldKey, nil); err == nil {
		t.Fatal("the old key set up a tunnel after the push")
	}
	if f.r.Connected(oldKey.pub) {
		t.Fatal("the old key is connected")
	}
	f.mustBlue(newKey, nil)
	f.echoConn("app." + zone)
}
