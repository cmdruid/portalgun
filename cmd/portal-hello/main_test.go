package main

import "testing"

// Proves SPEC §13 (testing): the server has fixed timeouts and a 64 kB
// header limit, so a trial's service cannot be held open or fed without end.
func TestServerLimits(t *testing.T) {
	s := server()
	if s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.WriteTimeout == 0 || s.IdleTimeout == 0 {
		t.Error("a timeout is not set")
	}
	if s.MaxHeaderBytes != 64<<10 {
		t.Errorf("header limit %d", s.MaxHeaderBytes)
	}
}
