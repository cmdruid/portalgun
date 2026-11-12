package control

import (
	"testing"
	"time"
)

// Proves SPEC §10: the control socket's request is at most 4 KiB and its answer at most 256 kB; a caller has five seconds, and sixteen are served at once.
func TestDefaultsAreTheSpecification(t *testing.T) {
	if MaxRequest != 4096 {
		t.Errorf("request limit %d; the specification says 4 KiB", MaxRequest)
	}
	if MaxAnswer != 256_000 {
		t.Errorf("answer limit %d; the specification says 256 kB", MaxAnswer)
	}
	if DefaultReadTimeout != 5*time.Second || DefaultWriteTimeout != 5*time.Second {
		t.Errorf("timeouts %v and %v; the specification says five seconds", DefaultReadTimeout, DefaultWriteTimeout)
	}
	if DefaultMaxConns != 16 {
		t.Errorf("callers at once %d; the specification says sixteen", DefaultMaxConns)
	}
}
