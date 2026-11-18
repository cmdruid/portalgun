package red

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// doorGrant returns the envelope of a grant for p: the wildcard "w",
// holding an unlisted portal.
func (f *fixture) doorGrant(p *testPortal, serial int64) []byte {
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
	payload = bytes.Replace(payload, []byte(`{"format":4,`), []byte(`{"format":`+format+`,`), 1)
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

// Proves SPEC §6 ("Proposed for phase N"): red reads a pushed file of
// format 4, answers that it reads [4], leaves nothing out, relays the grant
// to its machine byte for byte, and relays the machine's format-4 report in
// its status byte for byte; a report of format 1, 2, 3 or 5 is refused and the
// last good one kept.
func TestFormat4Relayed(t *testing.T) {
	h, _ := statusHost(t)
	h.run()
	a := newPortal(t, "alpha")
	g := h.doorGrant(a, 1)
	ans := h.push(h.file(h.goodStatement(1), g))
	if ans.Result != push.Accepted || len(ans.LeftOut) != 0 || !slices.Equal(ans.Formats, []int{4}) {
		t.Fatalf("answer %+v", ans)
	}
	bl, err := h.dialBlue(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m := bl.next(t); m.Type != tunnel.TypeGrant || !bytes.Equal(m.Envelope, g) {
		t.Fatal("the machine was not sent its grant byte for byte")
	}
	good := reportOfFormat(t, a, "4", 100)
	sendEnv(t, bl, good)
	e := h.waitEntry(a, "the format-4 report", func(e push.PortalStatus) bool { return len(e.Report) > 0 })
	if !bytes.Equal(e.Report, good) {
		t.Fatal("the format-4 report was not relayed byte for byte")
	}
	for i, f := range []string{"1", "2", "3", "5"} {
		sendEnv(t, bl, reportOfFormat(t, a, f, int64(200+i)))
		testutil.Eventually(t, within, "the report of format "+f+" refused", func() bool {
			return strings.Count(h.log.String(), "report refused") == i+1
		})
	}
	h.settle()
	if e := h.entry(a); !bytes.Equal(e.Report, good) {
		t.Fatal("a report of another format replaced the good one")
	}
}

// phaseMFile is a pushed file as phase M wrote it, signed by the fixture's
// admin for red's key: format 1, a format-1 statement of serial serial, and
// one grant of format 2 for p.
func (f *fixture) phaseMFile(p *testPortal, serial int64) []byte {
	f.t.Helper()
	at, exp := f.times()
	st := fmt.Appendf(nil, `{"format":1,"tunnel":%q,"tunnel_key":%q,"serial":%d,"signed":%d,"expires":%d}`,
		tunnelHost, f.redPub.String(), serial, at, exp)
	g := fmt.Appendf(nil, `{"format":2,"oldest_format":1,"portal":%q,"portal_key":%q,"tunnel":%q,"serial":%d,"signed":%d,"expires":%d,`+
		`"entries":[{"kind":"static","name":%q,"mode":"open","port":8080}]}`,
		p.name, p.pub.String(), tunnelHost, serial, at, exp, "a."+zone)
	se, err := signed.Seal(signed.Statement, st, f.admin)
	if err != nil {
		f.t.Fatal(err)
	}
	ge, err := signed.Seal(signed.Grant, g, f.admin)
	if err != nil {
		f.t.Fatal(err)
	}
	return []byte(`{"format":1,"statement":` + string(se) + `,"grants":[` + string(ge) + `]}`)
}

// Proves SPEC §6 ("Proposed for phase N", V-11): a red upgraded over the
// file phase M pushed keeps that file on disk and does not load it: it
// holds no statement and serves nothing, says so once, refuses a push that
// names the old file's statement, and accepts the admin's take-over push,
// after which it serves.
func TestStoredPhaseMFileTakenOver(t *testing.T) {
	h := newHost(t)
	p := newPortal(t, "alpha")
	old := h.phaseMFile(p, 5)
	if err := h.state.Write(pushedFile, old); err != nil {
		t.Fatal(err)
	}
	h.run()
	const line = "the stored pushed file does not load; red holds no statement, and will accept any file within its thirty days"
	h.waitHostLog(line)
	if n := strings.Count(h.log.String(), "the stored pushed file"); n != 1 {
		t.Fatalf("%d lines about the stored file: %s", n, h.log.String())
	}
	if b, err := h.state.Read(pushedFile, grant.MaxPushed); err != nil || !bytes.Equal(b, old) {
		t.Fatalf("the stored file was changed (%v)", err)
	}
	if _, err := h.dialBlue(p, nil); err == nil {
		t.Fatal("the machine of the old file was let in")
	}
	// A push naming the statement of the old file, as the admin's record
	// of its last accepted push does, is refused: red holds none.
	oldStmt := bytes.TrimSuffix(bytes.TrimPrefix(old, []byte(`{"format":1,"statement":`)), old[bytes.Index(old, []byte(`,"grants":`)):])
	stPayload, err := signed.Open(signed.Statement, oldStmt, h.admin.Public(), grant.MaxStatement)
	if err != nil {
		t.Fatal(err)
	}
	file := h.file(h.goodStatement(6), h.grantFor(p, 6, "a."+zone))
	if a := h.pushNaming(grant.Hash(stPayload), file); a.Result != push.Refused || a.Reason != push.ReasonHeldDiffers || a.Held != "" {
		t.Fatalf("a push naming the old statement: %+v", a)
	}
	// The take-over.
	if a := h.pushNaming(push.ExpectAny, file); a.Result != push.Accepted || len(a.LeftOut) != 0 {
		t.Fatalf("the take-over: %+v", a)
	}
	h.mustTunnel(p)
}
