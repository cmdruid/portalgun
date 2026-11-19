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

// Proves SPEC §11 ("Red's limits"): red handles at most one report a second from a machine when the configuration says nothing, and a negative gap is refused.
func TestDefaultReportGap(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	if got := f.r.impl.cfg.ReportGap; got != time.Second || defaultReportGap != time.Second {
		t.Errorf("report gap %v; SPEC §11 says 1 s", got)
	}
	if _, err := New(Config{TunnelName: f.r.impl.cfg.TunnelName, AdminKey: f.admin.Public(), Key: f.redKey, ReportGap: -1}); err == nil {
		t.Error("a negative report gap was taken")
	}
}
