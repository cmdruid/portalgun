package tunnel

import (
	"testing"
	"time"
)

// Proves SPEC §11: the tunnel's keep-alive interval is 30 s and it is declared dead after 90 s, when the configuration says nothing.
func TestDefaultsAreTheTable(t *testing.T) {
	cfg := Config{}.withDefaults()
	if cfg.KeepAlive != 30*time.Second {
		t.Errorf("keep-alive %v; SPEC §11 says 30 s", cfg.KeepAlive)
	}
	if cfg.DeadAfter != 90*time.Second {
		t.Errorf("dead after %v; SPEC §11 says 90 s", cfg.DeadAfter)
	}
}
