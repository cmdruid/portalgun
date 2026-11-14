package blue

import (
	"testing"

	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
)

// Proves SPEC §6 ("Proposed for phase K"): the limits of the key package
// (which cannot import the grant package) are those of the grant and of the
// key-list answer, so that a saved state of keys is never one the other
// packages would not hold.
func TestKeyLimitsAgree(t *testing.T) {
	if key.MaxNames != grant.MaxNames {
		t.Errorf("key.MaxNames %d != grant.MaxNames %d", key.MaxNames, grant.MaxNames)
	}
	if key.MaxKeys != grant.MaxKeysPerName {
		t.Errorf("key.MaxKeys %d != grant.MaxKeysPerName %d", key.MaxKeys, grant.MaxKeysPerName)
	}
	if key.MaxKeys != control.MaxListKeys {
		t.Errorf("key.MaxKeys %d != control.MaxListKeys %d", key.MaxKeys, control.MaxListKeys)
	}
}
