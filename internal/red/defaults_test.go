package red

import (
	"testing"
	"time"
)

// Proves SPEC §11: red gives a new connection ten seconds to send its TLS hello when the configuration says nothing.
func TestDefaultHelloTimeout(t *testing.T) {
	if defaultHelloTimeout != 10*time.Second {
		t.Errorf("default hello time %v; SPEC §11 says 10 s", defaultHelloTimeout)
	}
}
