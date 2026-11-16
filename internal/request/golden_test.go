package request

import (
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Proves SPEC §6 ("Proposed for phase M"): a store holding only requests of
// the old shape is saved in version 1, byte for byte as before the phase.
func TestEncodeVersion1Golden(t *testing.T) {
	s := NewStore()
	rnd := &counter{}
	if _, err := s.Add(svc(), mustName(t, "a.example.test"), 8080, grant.ModeOpen, t0(), rnd); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(grant.Account{Name: "other", UID: 1002}, mustName(t, "b.example.test"), 9000, grant.ModeLink, t0().Add(time.Minute), rnd); err != nil {
		t.Fatal(err)
	}
	b, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"version":1,"requests":[` +
		`{"id":"00000000000000000000000000000001","name":"a.example.test","port":8080,"mode":"open","account":{"name":"svc","uid":1001},"made":1800000000},` +
		`{"id":"00000000000000000000000000000002","name":"b.example.test","port":9000,"mode":"link","account":{"name":"other","uid":1002},"made":1800000060}]}`
	if string(b) != want {
		t.Fatalf("encoded %s", b)
	}
}
