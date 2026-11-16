package red

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// doorGrant returns the envelope of a format-2 grant for p: the wildcard
// "w", whose account is wild, holding an unlisted portal whose account is
// another, so that the grant needs format 2.
func (f *fixture) doorGrant(p *testPortal, serial int64) []byte {
	f.t.Helper()
	at, exp := f.times()
	g := &grant.Grant{
		Format: 2, OldestFormat: 1, Portal: p.name, PortalKey: p.pub.String(),
		Tunnel: tunnelHost, Serial: serial, Signed: at, Expires: exp,
		Wildcard: "w", WildcardAccount: &grant.Account{Name: "wild", UID: 1100},
		Entries: []grant.Entry{{
			Kind: grant.KindFixed, Name: "abcdefghijklmnopqrstuvwxyz.w." + zone, Door: true,
			Mode: grant.ModeLink, Generation: 1, Port: 8080, Account: &grant.Account{Name: "notes", UID: 1200},
		}},
	}
	if g.LowestFormat() != 2 {
		f.t.Fatal("the grant does not need format 2")
	}
	payload, err := g.Marshal()
	if err != nil {
		f.t.Fatal(err)
	}
	env, err := signed.Seal(signed.Grant, payload, f.admin)
	if err != nil {
		f.t.Fatal(err)
	}
	return env
}

// reportOfFormat returns the envelope of an empty report about p, signed by
// p, written in format (which need not be one a program reads).
func reportOfFormat(t *testing.T, p *testPortal, format string, when int64) []byte {
	t.Helper()
	r := &grant.Report{
		Format: 2, PortalKey: p.pub.String(), Time: when, StateCreated: 1,
		Certificates: []grant.Certificate{}, Links: []grant.LinkCount{}, Requests: []grant.Request{}, Served: []grant.Served{}, Mapped: []grant.Mapped{},
	}
	payload, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	payload = bytes.Replace(payload, []byte(`{"format":2,`), []byte(`{"format":`+format+`,`), 1)
	s, err := signed.Ed25519Signer(p.key)
	if err != nil {
		t.Fatal(err)
	}
	env, err := signed.Seal(signed.Report, payload, s)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// Proves SPEC §6 ("Proposed for phase M"): red reads a pushed file holding a
// format-2 grant, answers that it reads formats [1,2], leaves nothing out,
// relays the grant to its machine byte for byte, and relays the machine's
// format-2 report in its status byte for byte; a report of a format red does
// not read (3) is refused as before and the last good one kept.
func TestFormat2Relayed(t *testing.T) {
	h, _ := statusHost(t)
	h.run()
	a := newPortal(t, "alpha")
	g := h.doorGrant(a, 1)
	ans := h.push(h.file(h.goodStatement(1), g))
	if ans.Result != push.Accepted || len(ans.LeftOut) != 0 || !slices.Equal(ans.Formats, []int{1, 2}) {
		t.Fatalf("answer %+v", ans)
	}
	bl, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m := bl.next(t); m.Type != tunnel.TypeGrant || !bytes.Equal(m.Envelope, g) {
		t.Fatal("the machine was not sent its format-2 grant byte for byte")
	}
	good := reportOfFormat(t, a, "2", 100)
	sendEnv(t, bl, good)
	e := h.waitEntry(a, "the format-2 report", func(e push.PortalStatus) bool { return len(e.Report) > 0 })
	if !bytes.Equal(e.Report, good) {
		t.Fatal("the format-2 report was not relayed byte for byte")
	}
	sendEnv(t, bl, reportOfFormat(t, a, "3", 200))
	testutil.Eventually(t, within, "the format-3 report refused", func() bool {
		return strings.Contains(h.log.String(), "report refused")
	})
	h.settle()
	if e := h.entry(a); !bytes.Equal(e.Report, good) {
		t.Fatal("a format-3 report replaced the good one")
	}
}
