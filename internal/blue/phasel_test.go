package blue

import (
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Proves SPEC §9 ("Proposed for phase L"), L-25: a key just made carries the
// path of its name's route, which follows the key in the address.
func TestKeyMadeCarriesRoutePath(t *testing.T) {
	w := startKeys(t)
	for host, want := range map[string]string{keySock: sockRoute, keyPort: portRoute} {
		if m := w.newKey(t, host, 0, ""); m.Path != want || !grant.PlainPath(m.Path) {
			t.Errorf("%s: path %q; want %q", host, m.Path, want)
		}
	}
}
