package red

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// unlistedGrant returns the envelope of a grant for p: the wildcard "w",
// holding an unlisted portal.
func (f *fixture) unlistedGrant(p *testPortal, serial int64) []byte {
	f.t.Helper()
	at, exp := f.times()
	g := &grant.Grant{
		Format: grant.Format, Portal: p.name, PortalKey: p.pub.String(),
		Tunnel: tunnelHost, Serial: serial, Signed: at, Expires: exp, CredentialsUntil: grant.CredentialsUntil(at, exp),
		Wildcard: "w",
		Entries: []grant.Entry{{
			Kind: grant.KindFixed, Name: "abcdefghijklmnopqrstuvwxyz.w." + zone, Unlisted: true,
			Access: grant.AccessRestricted, Port: 8080,
		}},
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
		Format: grant.Format, PortalKey: p.pub.String(), Time: when, StateCreated: 1,
		Certificates: []grant.Certificate{}, Links: []grant.LinkUse{}, Served: []grant.Served{},
	}
	payload, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	payload = bytes.Replace(payload, []byte(`{"format":5,`), []byte(`{"format":`+format+`,`), 1)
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

// Proves SPEC §6 ("Proposed for phase P"): red reads a pushed file of
// format 5, answers that it reads [5], leaves nothing out, relays the grant
// to its machine byte for byte, and relays the machine's format-5 report in
// its status byte for byte; a report of format 2, 3, 4 or 6 is refused and the
// last good one kept.
func TestFormat5Relayed(t *testing.T) {
	h, clk := statusHost(t)
	h.run()
	a := newPortal(t, "alpha")
	g := h.unlistedGrant(a, 1)
	ans := h.push(h.file(h.goodStatement(1), g))
	if ans.Result != push.Accepted || len(ans.LeftOut) != 0 {
		t.Fatalf("answer %+v", ans)
	}
	bl, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m := bl.next(t); m.Type != tunnel.TypeGrant || !bytes.Equal(m.Envelope, g) {
		t.Fatal("the machine was not sent its grant byte for byte")
	}
	good := reportOfFormat(t, a, "5", 100)
	sendEnv(t, bl, good)
	e := h.waitEntry(a, "the format-5 report", func(e push.PortalStatus) bool { return len(e.Report) > 0 })
	if !bytes.Equal(e.Report, good) {
		t.Fatal("the format-5 report was not relayed byte for byte")
	}
	clk.Advance(time.Second) // past the second after the good one
	for i, f := range []string{"2", "3", "4", "6"} {
		// Each closes its tunnel (SPEC §8): the next comes on a new one.
		if i > 0 {
			if bl, err = h.dialBlue(a, nil); err != nil {
				t.Fatal(err)
			}
		}
		sendEnv(t, bl, reportOfFormat(t, a, f, int64(200+i)))
		testutil.Eventually(t, within, "the report of format "+f+" refused", func() bool {
			return strings.Count(h.log.String(), "a report that is not the machine's own") == i+1
		})
	}
	h.settle()
	if e := h.entry(a); !bytes.Equal(e.Report, good) {
		t.Fatal("a report of another format replaced the good one")
	}
}
