package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
)

// credFixture is a gateway, one machine, and two active restricted portals
// of its own: k.example.test with the route GET,POST:/api/v1, and
// l.example.test with none. Random bytes come from a fixed seed.
func credFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.rng = newPCG(5)
	f.activeProtected("k.example.test", "b1", "--route", "GET,POST:/api/v1", "8081")
	f.activeProtected("l.example.test", "b1", "8082")
	f.clk.Advance(time.Minute)
	return f
}

// creds is what the registry holds of machine blue's keys and links.
func (f *fixture) creds(blue string) []registry.Credential {
	f.t.Helper()
	var out []registry.Credential
	f.withReg(func(r *registry.Registry) {
		var err error
		if out, err = r.Credentials(blue); err != nil {
			f.t.Fatal(err)
		}
	})
	return out
}

// taggedHash is SHA-256(tag ‖ secret) as base64url without padding, worked
// out here and not by the code under test.
func taggedHash(tag, secret string) string {
	sum := sha256.Sum256([]byte(tag + secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

var (
	keyLineRE  = regexp.MustCompile(`^([A-Za-z0-9_-]{43})\n$`)
	linkLineRE = regexp.MustCompile(`^https://l\.example\.test/\.portalgun/link\?t=([A-Za-z0-9_-]{43})\n$`)
	secretRE   = regexp.MustCompile(`[A-Za-z0-9_-]{43}`)
)

// newKey runs `key generate` on k.example.test and returns the key and the
// result.
func (f *fixture) newKey(args ...string) (string, result) {
	f.t.Helper()
	r := f.must(0, append([]string{"key", "generate", "k.example.test"}, args...)...)
	m := keyLineRE.FindStringSubmatch(r.out)
	if m == nil {
		f.t.Fatalf("key generate printed %q", r.out)
	}
	return m[1], r
}

// newLink runs `link generate` on l.example.test and returns the token.
func (f *fixture) newLink(args ...string) (string, result) {
	f.t.Helper()
	r := f.must(0, append([]string{"link", "generate", "l.example.test"}, args...)...)
	m := linkLineRE.FindStringSubmatch(r.out)
	if m == nil {
		f.t.Fatalf("link generate printed %q", r.out)
	}
	return m[1], r
}

// Proves SPEC §6 ("Proposed for phase O"): `key generate` prints the key alone on standard output, a token of 43 base64url characters and no address; on standard error the push's verdict, the key's identifier and expiry, how a program sends it (Authorization: Bearer) and that it is shown once and kept nowhere; the grant pushed lists the key under its portal as generated (minted), with the tagged hash of the key, never the key, an expiry 90 days after the admin's clock by default, and credentials_until seven days after signing.
func TestKeyGenerateOutput(t *testing.T) {
	f := credFixture(t)
	r := f.must(0, "key", "generate", "k.example.test")
	if r.out != "jUeyuxD6NUw6Mw_4W1xElXYkVRhCG60dKCzK5xbse-A\n" {
		t.Fatalf("stdout %q", r.out)
	}
	if r.err != "gateway r1: accepted\n"+
		"key 73d29902bb011ed48ed9921bace4c662 of k.example.test expires 2027-04-15T08:01:03Z\n"+
		"A program sends it in the header Authorization: Bearer <key>.\n"+
		"The key is shown this once and kept nowhere. Keep it out of logs.\n" {
		t.Fatalf("stderr %q", r.err)
	}
	key := keyLineRE.FindStringSubmatch(r.out)[1]
	g := f.pushedGrant("b1")
	if g.Format != grant.Format || g.CredentialsUntil != g.Signed+7*24*3600 {
		t.Fatalf("format %d, credentials until %d, signed %d", g.Format, g.CredentialsUntil, g.Signed)
	}
	e := f.pushedEntry("k.example.test")
	if len(e.Keys) != 1 || e.Keys[0].ID != "73d29902bb011ed48ed9921bace4c662" || e.Keys[0].Expires != f.clk.Now().Unix()+90*86400 ||
		!e.Keys[0].Minted || e.Keys[0].Hash != taggedHash("portalgun/key\x00", key) {
		t.Fatalf("%+v", e.Keys)
	}
	// Proves SPEC §6 ("Proposed for phase O"): `key list` shows the identifier, when it was made, its expiry and generated or added, never the key or its hash; a key has no payload (O-14).
	l := f.must(0, "key", "list", "k.example.test")
	if l.out != "73d29902bb011ed48ed9921bace4c662 made 2027-01-15T08:01:03Z expires 2027-04-15T08:01:03Z generated\n" || l.err != "" {
		t.Fatalf("%q %q", l.out, l.err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): `link generate` prints, alone on standard output, the link's whole address, on standard error its identifier, expiry, uses and the lives of its sessions; the grant lists it with the tagged hash of its token, its options, and since equal to the serial of the grant that first lists it, which later grants keep.
func TestLinkNewOutput(t *testing.T) {
	f := credFixture(t)
	r := f.must(0, "link", "generate", "l.example.test", "--ttl", "2h", "--uses", "3", "--session", "1h", "--idle", "30m", "--payload", "guest")
	if r.out != "https://l.example.test/.portalgun/link?t=jUeyuxD6NUw6Mw_4W1xElXYkVRhCG60dKCzK5xbse-A\n" {
		t.Fatalf("stdout %q", r.out)
	}
	if r.err != "gateway r1: accepted\n"+
		"link 73d29902bb011ed48ed9921bace4c662 of l.example.test expires 2027-01-15T10:01:03Z, uses 3, sessions of 1h0m0s, idle 30m0s\n"+
		"The address is the link: anyone who holds it can use it. It is shown this once and kept nowhere.\n" {
		t.Fatalf("stderr %q", r.err)
	}
	token := linkLineRE.FindStringSubmatch(r.out)[1]
	g := f.pushedGrant("b1")
	e := f.pushedEntry("l.example.test")
	if len(e.Links) != 1 {
		t.Fatalf("%+v", e.Links)
	}
	l := e.Links[0]
	if l.Hash != taggedHash("portalgun/link\x00", token) || l.Since != g.Serial || l.Expires != f.clk.Now().Unix()+2*3600 ||
		l.Uses != 3 || l.Session != 3600 || l.Idle != 1800 || l.Payload != "guest" {
		t.Fatalf("%+v, serial %d", l, g.Serial)
	}
	first := g.Serial
	if c := f.creds("b1"); len(c) != 1 || c[0].Since != first {
		t.Fatalf("%+v", c)
	}
	f.clk.Advance(time.Minute)
	f.must(0, "push")
	if g2, e2 := f.pushedGrant("b1"), f.pushedEntry("l.example.test"); g2.Serial <= first || e2.Links[0].Since != first {
		t.Fatalf("serial %d, since %d, first %d", g2.Serial, e2.Links[0].Since, first)
	}
	// Proves SPEC §6 ("Proposed for phase N"): `link list` shows each link's identifier, when it was made, its expiry, its uses and how many are left and its sessions ("?" while no report has it), until when grants list it, its payload, and that no report has come.
	ls := f.must(0, "link", "list", "l.example.test")
	if ls.out != "73d29902bb011ed48ed9921bace4c662 made 2027-01-15T08:01:03Z expires 2027-01-15T10:01:03Z uses 3 left ? sessions ? listed until 2027-01-15T11:01:03Z payload \"guest\"\n"+
		"no report from machine b1 yet: what is used and the sessions are not known\n" {
		t.Fatalf("%q", ls.out)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): the defaults of a link are a life of 24 hours, one use, sessions of 12 hours and an idle time of 2 hours.
// Proves SPEC §6 ("Proposed for phase O"): a generated key without --ttl lives 90 days from the admin's clock at the command, and later signings never move its expiry.
func TestCredentialDefaults(t *testing.T) {
	f := credFixture(t)
	f.newLink()
	l := f.pushedEntry("l.example.test").Links[0]
	if l.Expires != f.clk.Now().Unix()+24*3600 || l.Uses != 1 || l.Session != 12*3600 || l.Idle != 2*3600 || l.Payload != "" {
		t.Fatalf("%+v", l)
	}
	f.clk.Advance(time.Minute)
	made := f.clk.Now().Unix()
	f.newKey()
	if k := f.pushedEntry("k.example.test").Keys[0]; k.Expires != made+90*86400 {
		t.Fatalf("%+v", k)
	}
	f.clk.Advance(24 * time.Hour)
	f.must(0, "push")
	if k := f.pushedEntry("k.example.test").Keys[0]; k.Expires != made+90*86400 {
		t.Fatalf("moved by a signing: %+v", k)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): neither a key nor a token is in the registry's file, its record of actions or anything printed but the one line on standard output.
func TestSecretsAreKeptNowhere(t *testing.T) {
	f := credFixture(t)
	key, kr := f.newKey()
	f.clk.Advance(time.Minute)
	token, lr := f.newLink()
	f.clk.Advance(time.Minute)
	var listed []result
	for _, args := range [][]string{{"key", "list", "k.example.test"}, {"link", "list", "l.example.test"}, {"status"}, {"list"}} {
		listed = append(listed, f.run(args...))
	}
	db, err := os.ReadFile(filepath.Join(f.dir, registry.FileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{key, token} {
		if bytes.Contains(db, []byte(secret)) {
			t.Error("the registry's file holds a secret")
		}
		raw, err := base64.RawURLEncoding.DecodeString(secret)
		if err != nil || bytes.Contains(db, raw) {
			t.Error("the registry's file holds a secret's bytes")
		}
		if strings.Contains(kr.err+lr.err, secret) {
			t.Error("standard error holds a secret")
		}
		for _, l := range listed {
			if strings.Contains(l.all(), secret) {
				t.Error("a listing holds a secret")
			}
		}
	}
	if strings.Count(kr.out, key) != 1 || strings.Count(lr.out, token) != 1 {
		t.Fatal("the secret is not on its line")
	}
	f.withReg(func(r *registry.Registry) {
		acts, err := r.Actions(100)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range acts {
			if strings.Contains(a.Text, key) || strings.Contains(a.Text, token) {
				t.Fatalf("the record of actions holds a secret: %q", a.Text)
			}
		}
	})
}

// failingPush is a far end that answers every push with answer, or fails
// with an error when answer is nil.
func failingPush(answer func(file []byte) ([]byte, error)) Transport {
	return transportFunc(func(_ context.Context, _ string, file []byte) ([]byte, error) { return answer(file) })
}

// thenRed is a far end that answers the first push with first and passes
// the pushes after it to red, or answers them too with first when failAll
// is set; it keeps every file pushed.
type thenRed struct {
	first   func(file []byte) ([]byte, error)
	red     Transport
	failAll bool
	files   [][]byte
}

func (t *thenRed) Push(ctx context.Context, d, expect string, file []byte) ([]byte, error) {
	t.files = append(t.files, bytes.Clone(file))
	if len(t.files) == 1 || t.failAll {
		return t.first(file)
	}
	return t.red.Push(ctx, d, expect, file)
}

func (t *thenRed) Status(ctx context.Context, d string) ([]byte, error) { return t.red.Status(ctx, d) }

// Proves SPEC §6 ("Proposed for phase N"): a key or a link is printed only once the grant that lists it was signed and taken by the gateway, and kept only when it was printed: with the signer failing, the gateway unreachable, refusing the file, giving no usable answer, or leaving the machine's grant out, nothing goes to standard output, the status is 1, the registry holds no credential, and the next push lists none.
// Proves SPEC §6 ("Proposed for phase O"): what the admin says then is true: when nothing was sent, that nothing of the credential was kept; when the grant was sent but the gateway did not confirm it, that the credential was not added to the registry, that the machine may honour it until it receives a later grant if the gateway relayed it anyway, and that `portalgun push` sends the registry as it stands; the admin then pushes once more, with a grant that lists no key or link, and says in one last line whether the gateway accepted it.
func TestNothingShownUnsignedNothingKeptUnshown(t *testing.T) {
	accepted := func(left []push.LeftOut) func(file []byte) ([]byte, error) {
		return func(file []byte) ([]byte, error) {
			a := push.Answer{Format: push.Format, Formats: push.SupportedFormats(), File: push.FileHash(file), Result: push.Accepted,
				Held: stmtHashOf(file), LeftOut: left}
			return a.Marshal()
		}
	}
	for _, c := range []struct {
		what   string
		signer string
		answer func(file []byte) ([]byte, error)
		want   string
	}{
		{"the signer fails", "tpm", nil, ""},
		{"the gateway cannot be reached", "", func([]byte) ([]byte, error) { return nil, errors.New("down") }, "gateway r1: pending (the gateway could not be reached)"},
		{"the gateway refuses the file", "", func(file []byte) ([]byte, error) {
			a := push.NewRefused(file, push.ReasonState, "")
			return a.Marshal()
		}, "gateway r1: pending (the gateway refused the file: state)"},
		{"the gateway gives no answer", "", func([]byte) ([]byte, error) { return []byte("{}"), nil }, "gateway r1: pending (the gateway gave no usable answer)"},
		{"the gateway leaves the machine out", "", accepted([]push.LeftOut{{Index: 0, Reason: push.GrantOther}}), "gateway r1: machine b1 was left out by the gateway: other"},
	} {
		for _, kind := range []string{"key generate", "key add", "link generate"} {
			for _, failAll := range []bool{false, true} {
				if c.answer == nil && failAll {
					continue
				}
				f := credFixture(t)
				before := f.red.pushedBytes()
				f.signer = c.signer
				tr := &thenRed{first: c.answer, red: f.red, failAll: failAll}
				if c.answer != nil {
					f.tr.inner = tr
				}
				portal := map[string]string{"key generate": "k.example.test", "key add": "k.example.test", "link generate": "l.example.test"}[kind]
				words := strings.Fields(kind)
				word := words[0]
				r := f.runIn(appKey+"\n", words[0], words[1], portal)
				what := fmt.Sprintf("%s, %s, second push failing %v", c.what, kind, failAll)
				if r.code != exitFail || r.out != "" || secretRE.MatchString(r.err) || strings.Contains(r.err, appKey) || !strings.Contains(r.err, c.want) {
					t.Fatalf("%s: %d %q %q", what, r.code, r.out, r.err)
				}
				switch {
				case c.signer != "":
					if !strings.HasSuffix(r.err, "portalgun: "+fmt.Sprintf(msgCredUnsent, word)+"\n") || len(tr.files) != 0 {
						t.Fatalf("%s: %q, %d pushes", what, r.err, len(tr.files))
					}
				default:
					last := msgRepushAccepted
					if failAll {
						last = msgRepushFailed
					}
					want := "portalgun: " + fmt.Sprintf(msgCredUnconfirmed, word, word) + "\n"
					if !strings.Contains(r.err, want) || !strings.HasSuffix(r.err, "portalgun: "+strings.ReplaceAll(last, "%s", word)+"\n") {
						t.Fatalf("%s: %q", what, r.err)
					}
					if !strings.Contains(r.err[strings.Index(r.err, want):], "gateway r1: ") {
						t.Fatalf("%s: the second push says nothing: %q", what, r.err)
					}
					// The second push may be sent twice, when red holds another
					// statement than the one the first answer named.
					if len(tr.files) < 2 {
						t.Fatalf("%s: %d pushes, want a second", what, len(tr.files))
					}
					// What the second push signed lists no key or link: red is
					// given it, and its entry is read back.
					f.tr.inner = f.red
					if _, err := f.red.Push(context.Background(), testDest, push.ExpectAny, tr.files[len(tr.files)-1]); err != nil {
						t.Fatalf("%s: %v", what, err)
					}
					if e := f.pushedEntry(portal); e.Keys != nil || e.Links != nil {
						t.Fatalf("%s: the second push lists %+v", what, e)
					}
				}
				if strings.Contains(r.err, "the change is kept") {
					t.Fatalf("%s: %q", what, r.err)
				}
				if cs := f.creds("b1"); len(cs) != 0 {
					t.Fatalf("%s: kept %+v", what, cs)
				}
				f.signer, f.tr.inner = "", f.red
				if c.signer != "" && !bytes.Equal(f.red.pushedBytes(), before) {
					t.Fatalf("%s: pushed", what)
				}
				f.clk.Advance(time.Minute)
				f.must(0, "push")
				if e := f.pushedEntry(portal); e.Keys != nil || e.Links != nil {
					t.Fatalf("%s: listed %+v", what, e)
				}
			}
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a link's payload is at most 128 bytes of printable ASCII, not beginning or ending with a space: 128 bytes are taken, 129 and a control byte are usage errors that change nothing.
// Proves SPEC §6 ("Proposed for phase O"): a key takes no payload (O-14): --payload on `key generate` and on `key add` is an unknown flag, a usage error.
func TestPayloadRule(t *testing.T) {
	f := credFixture(t)
	f.newLink("--payload", strings.Repeat("p", 128))
	for _, sub := range []string{"generate", "add"} {
		if r := f.runIn(appKey+"\n", "key", sub, "k.example.test", "--payload", "p"); r.code != exitUsage || r.out != "" || !strings.HasPrefix(r.err, "usage: portalgun") {
			t.Fatalf("key %s --payload: %d %q %q", sub, r.code, r.out, r.err)
		}
	}
	for _, args := range [][]string{
		{"link", "generate", "l.example.test", "--payload", "p\x01"},
		{"link", "generate", "l.example.test", "--payload", strings.Repeat("p", 129)},
	} {
		if r := f.run(args...); r.code != exitUsage || r.err != "portalgun: "+msgPayload+"\n" || r.out != "" {
			t.Fatalf("%q: %d %q %q", args[len(args)-1], r.code, r.out, r.err)
		}
	}
	if cs := f.creds("b1"); len(cs) != 1 {
		t.Fatalf("%+v", cs)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a portal holds at most 16 links; the 17th is refused with a fixed text and nothing changes, nothing is signed or pushed.
// Proves SPEC §6 ("Proposed for phase O"): a portal has no number of keys of its own (O-11): a 17th key is made.
func TestPortalCaps(t *testing.T) {
	f := credFixture(t)
	for i := 0; i < 16; i++ {
		f.newKey()
		f.newLink()
		f.clk.Advance(time.Second)
	}
	f.newKey()
	before := f.red.pushedBytes()
	if r := f.run("link", "generate", "l.example.test"); r.code != exitFail || r.out != "" || r.err != "portalgun: "+msgLinksFull+"\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if cs := f.creds("b1"); len(cs) != 33 || !bytes.Equal(f.red.pushedBytes(), before) {
		t.Fatalf("%d kept", len(cs))
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a machine's grant holds at most 300 links, counted apart from its keys (O-11); one more link is refused with a fixed text and nothing changes, and a key is still made.
func TestPoolCap(t *testing.T) {
	f := credFixture(t)
	for i := 0; i < 18; i++ {
		f.activeProtected(string(rune('a'+i))+"x.example.test", "b1", strconv.Itoa(9000+i))
	}
	now := f.clk.Now().Unix()
	f.withReg(func(r *registry.Registry) {
		for i := 0; i < grant.MaxLinks; i++ {
			name := string(rune('a'+i/16)) + "x.example.test"
			if i >= 18*16 {
				name = "l.example.test"
			}
			id := strings.Repeat("0", 24) + hex8(i)
			c := registry.Credential{ID: id, Name: name, Kind: registry.CredentialLink, Hash: taggedHash("x", id), Made: now,
				Expires: now + 3600, Uses: 1, Session: 60, Idle: 60}
			if err := r.AddCredential(c); err != nil {
				t.Fatalf("%d: %v", i, err)
			}
		}
	})
	f.clk.Advance(time.Minute)
	f.must(0, "push")
	before := f.red.pushedBytes()
	if r := f.run("link", "generate", "l.example.test"); r.code != exitFail || r.out != "" || r.err != "portalgun: "+msgLinksPoolFull+"\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if cs := f.creds("b1"); len(cs) != grant.MaxLinks || !bytes.Equal(f.red.pushedBytes(), before) {
		t.Fatalf("%d kept", len(cs))
	}
	g := f.pushedGrant("b1")
	n := 0
	for _, e := range g.Entries {
		n += len(e.Links)
	}
	if n != grant.MaxLinks {
		t.Fatalf("%d listed", n)
	}
	f.newKey()
	if cs := f.creds("b1"); len(cs) != grant.MaxLinks+1 {
		t.Fatalf("%d kept after a key", len(cs))
	}
}

func hex8(i int) string {
	const digits = "0123456789abcdef"
	b := make([]byte, 8)
	for j := 7; j >= 0; j-- {
		b[j] = digits[i&15]
		i >>= 4
	}
	return string(b)
}

// Proves SPEC §6 ("Proposed for phase N"): the admin makes and measures each grant before it signs: a grant that would not be valid is refused with a fixed text, a link expiring more than seven days after the signing (a clock set back) is left out of it, not refused; a grant whose payload is over the limit is refused with the size text. The pure measure is shown here.
func TestPlanGrantMeasures(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.Ed25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	b := registry.Blue{Name: "b1", Pair: pairing.Pair{PortalKey: s.Public().String()}}
	act := []registry.Name{
		{Name: "k.example.test", Kind: registry.KindStatic, Access: grant.AccessRestricted, Port: 8081,
			Route: &grant.Route{Path: "/", Methods: []string{"GET"}, MaxBody: 1}, State: registry.StateActive},
		{Name: "l.example.test", Kind: registry.KindStatic, Access: grant.AccessRestricted, Port: 8082,
			State: registry.StateActive},
	}
	now := int64(1_800_000_000)
	k := func(id, hash string) registry.Credential {
		return registry.Credential{ID: id, Name: "k.example.test", Kind: registry.CredentialKey, Hash: hash, Made: now}
	}
	l := func(id string, expires int64) registry.Credential {
		return registry.Credential{ID: id, Name: "l.example.test", Kind: registry.CredentialLink, Hash: taggedHash("l", id),
			Made: now, Expires: expires, Uses: 1, Session: 60, Idle: 60}
	}
	id1, id2 := strings.Repeat("1", 32), strings.Repeat("2", 32)
	plan := func(cs ...registry.Credential) string {
		_, why := planGrant(b, act, cs, "tunnel.example.test", now, now, now+30*86400)
		return why
	}
	if why := plan(k(id1, taggedHash("k", id1)), l(id2, now+7*86400)); why != "" {
		t.Fatalf("a good grant: %q", why)
	}
	if why := plan(k(id1, taggedHash("same", "")), k(id2, taggedHash("same", ""))); why != msgGrantInvalid {
		t.Fatalf("a hash twice: %q", why)
	}
	// Proves SPEC §6 ("Proposed for phase N"): a link expiring more than seven days after the signing is left out of the grant and reported, never a refusal; it is listed again by a signing within the window, with its since if a grant listed it, or that signing's serial if none did.
	lateLinks := func(since int64) registry.Credential {
		c := l(id2, now+7*86400+1)
		c.Since = since
		return c
	}
	out, why := planGrant(b, act, []registry.Credential{lateLinks(0)}, "tunnel.example.test", now, now, now+30*86400)
	if why != "" || len(out.links) != 0 || len(out.late) != 1 || out.late[0] != (lateLink{portal: "l.example.test", id: id2}) {
		t.Fatalf("a link past the window: %q %+v", why, out)
	}
	for _, c := range []struct{ since, want int64 }{{0, now + 60}, {now - 5, now - 5}} {
		in, why := planGrant(b, act, []registry.Credential{lateLinks(c.since)}, "tunnel.example.test", now+60, now+60, now+30*86400)
		if why != "" || len(in.late) != 0 || len(in.links) != 1 {
			t.Fatalf("listed again: %q %+v", why, in)
		}
		g, err := grant.ParseGrant(in.payload)
		if err != nil || g.Entries[1].Links[0].Since != c.want {
			t.Fatalf("since: %v %+v", err, g.Entries)
		}
	}
	// A grant whose payload would pass grant.MaxGrant: a portal's name is
	// not checked by the measure, so a name too long to be valid stands for
	// a grant too large to be valid.
	big := []registry.Name{act[0]}
	big[0].Route = &grant.Route{Path: "/" + strings.Repeat("a", grant.MaxGrant), Methods: []string{"GET"}}
	if _, why := planGrant(b, big, nil, "tunnel.example.test", now, now, now+86400); why != msgGrantSize && why != msgGrantInvalid {
		t.Fatalf("a grant too large: %q", why)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a key is dropped from the grant by the first signing at or after its expiry, and a link by the first at or after its expiry plus the life of a session, when none of its sessions can be alive; the registry forgets them then.
func TestPruningByTime(t *testing.T) {
	f := credFixture(t)
	made := f.clk.Now().Unix()
	f.newKey("--ttl", "1h")
	f.newLink("--ttl", "1h", "--session", "2h")
	at := func(t2 int64) (keys, links int) {
		f.clk.SetWall(time.Unix(t2, 0))
		f.must(0, "push")
		return len(f.pushedEntry("k.example.test").Keys), len(f.pushedEntry("l.example.test").Links)
	}
	if k, l := at(made + 3600 - 1); k != 1 || l != 1 {
		t.Fatalf("before the key's expiry: %d %d", k, l)
	}
	if k, l := at(made + 3600); k != 0 || l != 1 {
		t.Fatalf("at the key's expiry: %d %d", k, l)
	}
	if k, l := at(made + 3*3600 - 1); k != 0 || l != 1 {
		t.Fatalf("before the link's expiry plus a session: %d %d", k, l)
	}
	if cs := f.creds("b1"); len(cs) != 1 || cs[0].Kind != registry.CredentialLink {
		t.Fatalf("%+v", cs)
	}
	if k, l := at(made + 3*3600); k != 0 || l != 0 {
		t.Fatalf("at the link's expiry plus a session: %d %d", k, l)
	}
	if cs := f.creds("b1"); len(cs) != 0 {
		t.Fatalf("%+v", cs)
	}
}

// capture is a far end that accepts every file and keeps the last, as a
// gateway whose clock does not judge serials would.
type capture struct {
	f     *fixture
	files int
	last  *grant.Pushed
}

func (c *capture) Push(_ context.Context, _, _ string, file []byte) ([]byte, error) {
	p, err := grant.OpenPushed(file, c.f.adminKey, c.f.red.pub)
	if err != nil {
		c.f.t.Fatalf("the pushed file does not open: %v", err)
	}
	c.files++
	c.last = p
	a := push.Answer{Format: push.Format, Formats: push.SupportedFormats(), File: push.FileHash(file), Result: push.Accepted,
		Held: stmtHashOf(file), LeftOut: []push.LeftOut{}}
	return a.Marshal()
}

func (c *capture) Status(context.Context, string) ([]byte, error) {
	return nil, errors.New("no status")
}

// Proves SPEC §6 ("Proposed for phase N"): after `push --reset-clock` sets the serial below a link's since, the next grant lists the link with since lowered to that grant's serial, and the registry keeps it.
func TestSinceLoweredAfterReset(t *testing.T) {
	f := credFixture(t)
	start := f.clk.Now()
	f.newLink()
	first := f.pushedEntry("l.example.test").Links[0].Since
	c := &capture{f: f}
	f.tr.inner = c
	f.clk.SetWall(start.Add(-time.Hour))
	if r := f.runIn("reset\n", "push", "--reset-clock"); r.code != 0 {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	g := c.last.Grants[0].Grant
	since := g.Entries[1].Links[0].Since
	if g.Serial >= first || since != g.Serial {
		t.Fatalf("serial %d, since %d, first %d", g.Serial, since, first)
	}
	if cs := f.creds("b1"); cs[0].Since != g.Serial {
		t.Fatalf("%+v", cs)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a link expiring more than seven days after a signing (the clock set back) never stops a push: it is left out of the grant and named on standard error, by every command that signs, with its machine, portal and identifier; every machine of the gateway is still pushed; `check` finds nothing wrong; and a later signing within seven days of its expiry lists it again with its original since.
func TestLateLinkLeftOut(t *testing.T) {
	f := credFixture(t)
	f.addBlue("b2")
	f.activeProtected("m.example.test", "b2", "--route", "GET:/", "8083")
	start := f.clk.Now()
	c := &capture{f: f}
	f.tr.inner = c
	f.newLink("--ttl", "3d")
	// A second link of seven days, made an hour later and listed then.
	f.clk.SetWall(start.Add(time.Hour))
	f.newLink("--ttl", "7d")
	var early, late registry.Credential
	for _, x := range f.creds("b1") {
		if x.Expires > start.Unix()+7*86400+60 {
			late = x
		} else {
			early = x
		}
	}
	if late.Since == 0 || early.Since == 0 {
		t.Fatalf("%+v %+v", early, late)
	}
	f.clk.SetWall(start)
	files := c.files
	r := f.runIn("reset\n", "push", "--reset-clock")
	if r.code != 0 || c.files != files+1 || len(c.last.Grants) != 2 {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	want := "machine b1: link " + late.ID + " of l.example.test is not listed: it expires more than seven days after this signing, " +
		"as happens after the clock was set back, and it has no sessions on the machine while it is out; " +
		"it is listed again by itself once a signing falls within seven days of its expiry, " +
		"or end it with portalgun link revoke l.example.test " + late.ID + "\n"
	if !strings.Contains(r.err, want) || strings.Count(r.err, "is not listed") != 1 {
		t.Fatalf("%q", r.err)
	}
	for _, pg := range c.last.Grants {
		for _, e := range pg.Grant.Entries {
			for _, l := range e.Links {
				if l.ID == late.ID {
					t.Fatalf("the late link is listed")
				}
			}
		}
	}
	// The registry keeps the row and its since; the other link is still listed.
	for _, x := range f.creds("b1") {
		if x.ID == late.ID && x.Since != late.Since {
			t.Fatalf("since %d, was %d", x.Since, late.Since)
		}
	}
	if ls := c.last.Grants[0].Grant.Entries[1].Links; len(ls) != 1 || ls[0].ID != early.ID {
		t.Fatalf("%+v", ls)
	}
	if ck := f.run("check"); strings.Contains(ck.out+ck.err, "no grant has been signed") || strings.Contains(ck.out+ck.err, "was lost") {
		t.Fatalf("%q %q", ck.out, ck.err)
	}
	// Another command that signs names it too, and still pushes.
	if r := f.must(0, "key", "generate", "m.example.test"); !strings.Contains(r.err, want) {
		t.Fatalf("%q", r.err)
	}
	// A signing within seven days of its expiry lists it again, with its original since.
	f.clk.SetWall(start.Add(2 * time.Hour))
	f.must(0, "push")
	ls := c.last.Grants[0].Grant.Entries[1].Links
	if len(ls) != 2 {
		t.Fatalf("%+v", ls)
	}
	for _, l := range ls {
		if l.ID == late.ID && l.Since != late.Since {
			t.Fatalf("since %d, was %d", l.Since, late.Since)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): `key generate --ttl` sets the key's life from the admin's clock: a duration, whole days (10d), or never for no expiry; more than ten years (grant.MaxKeyTTL) or anything else is a usage error that changes nothing.
func TestKeyTTL(t *testing.T) {
	f := credFixture(t)
	f.activeProtected("m.example.test", "b1", "--route", "GET:/", "8090")
	expiry := func(args ...string) int64 {
		t.Helper()
		f.clk.Advance(time.Minute)
		r := f.must(0, append([]string{"key", "generate", "m.example.test"}, args...)...)
		id := strings.Fields(strings.Split(r.err, "\n")[1])[1]
		for _, k := range f.pushedEntry("m.example.test").Keys {
			if k.ID == id {
				return k.Expires
			}
		}
		t.Fatalf("%v: not listed", args)
		return 0
	}
	if e := expiry("--ttl", "61m"); e != f.clk.Now().Unix()+61*60 {
		t.Fatalf("61m: %d", e)
	}
	if e := expiry("--ttl", "10d"); e != f.clk.Now().Unix()+10*86400 {
		t.Fatalf("10d: %d", e)
	}
	if e := expiry("--ttl", "3650d"); e != f.clk.Now().Unix()+grant.MaxKeyTTL {
		t.Fatalf("3650d: %d", e)
	}
	if e := expiry("--ttl", "never"); e != 0 {
		t.Fatalf("never: %d", e)
	}
	if r := f.must(0, "key", "list", "m.example.test"); strings.Count(r.out, " expires never generated\n") != 1 {
		t.Fatalf("%q", r.out)
	}
	before := f.red.pushedBytes()
	for _, ttl := range []string{"3651d", "87601h", "soon", "0d", "", "Never", "1.5d"} {
		if r := f.run("key", "generate", "m.example.test", "--ttl", ttl); r.code != exitUsage || r.out != "" || r.err != "portalgun: "+msgKeyTTLUsage+"\n" {
			t.Fatalf("%q: %d %q", ttl, r.code, r.err)
		}
	}
	if cs := f.creds("b1"); len(cs) != 4 || !bytes.Equal(f.red.pushedBytes(), before) {
		t.Fatalf("%+v", cs)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): `key` and `link` commands refuse, each with a fixed text, a portal that is not registered, one that is open, and one that is pending; bad options are usage errors; nothing changes.
func TestCredentialRefusals(t *testing.T) {
	f := credFixture(t)
	f.activeName("o.example.test", "b1")
	f.must(0, "open", "b1", "8095", "--route", "GET:/", "--name", "p")
	before := f.red.pushedBytes()
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"key", "generate", "nosuch.example.test"}, exitFail, "refused: no portal matches"},
		// Proves SPEC §6 ("Proposed for phase O"): keys and links are only on a restricted portal (O-9): every key and link command refuses an open one.
		{[]string{"key", "generate", "o.example.test"}, exitFail, msgCredOpen},
		{[]string{"key", "add", "o.example.test"}, exitFail, msgCredOpen},
		{[]string{"link", "generate", "o.example.test"}, exitFail, msgCredOpen},
		{[]string{"key", "list", "o.example.test"}, exitFail, msgCredOpen},
		{[]string{"link", "list", "o.example.test"}, exitFail, msgCredOpen},
		{[]string{"key", "revoke", "o.example.test", "--all"}, exitFail, msgCredOpen},
		{[]string{"link", "revoke", "k.example.test", "--all"}, exitFail, msgNoLinks},
		{[]string{"key", "generate", "p.example.test"}, exitFail, msgCredPending},
		{[]string{"key", "add", "p.example.test"}, exitFail, msgCredPending},
		{[]string{"link", "generate", "p.example.test"}, exitFail, msgCredPending},
		{[]string{"key", "revoke", "k.example.test", "--all"}, exitFail, msgNoKeys},
		{[]string{"link", "revoke", "l.example.test", "--all"}, exitFail, msgNoLinks},
		{[]string{"key", "revoke", "k.example.test", "0123456789abcdef"}, exitFail, msgNoKeyID},
		// Proves SPEC §6 ("Proposed for phase N"): a link's options are bounded: ttl and session up to seven days, uses 1 to 10, idle up to the session.
		{[]string{"link", "generate", "l.example.test", "--ttl", "8d"}, exitUsage, msgLinkOptions},
		{[]string{"link", "generate", "l.example.test", "--session", "169h"}, exitUsage, msgLinkOptions},
		{[]string{"link", "generate", "l.example.test", "--uses", "11"}, exitUsage, msgLinkOptions},
		{[]string{"link", "generate", "l.example.test", "--uses", "0"}, exitUsage, msgLinkOptions},
		{[]string{"link", "generate", "l.example.test", "--session", "1h", "--idle", "2h"}, exitUsage, msgLinkOptions},
		{[]string{"link", "generate", "l.example.test", "--ttl", "1.5s"}, exitUsage, msgLinkOptions},
		{[]string{"key", "revoke", "k.example.test", "0123456"}, exitUsage, msgIDUsage},
		{[]string{"key", "revoke", "k.example.test", "0123456789ABCDEF"}, exitUsage, msgIDUsage},
		{[]string{"key", "revoke", "k.example.test"}, exitUsage, msgCredRevokeOne},
		{[]string{"key", "revoke", "k.example.test", "01234567", "--all"}, exitUsage, msgCredRevokeOne},
	} {
		r := f.run(c.args...)
		if r.code != c.code || r.out != "" || r.err != "portalgun: "+c.want+"\n" {
			t.Errorf("%v: %d %q %q", c.args, r.code, r.out, r.err)
		}
	}
	for _, args := range [][]string{{"key"}, {"link"}, {"key", "generate"}, {"key", "generate", "a", "b"}, {"key", "add"}, {"key", "add", "a", "b"}, {"link", "list"}, {"key", "make", "k.example.test"}} {
		if r := f.run(args...); r.code != exitUsage || r.out != "" {
			t.Errorf("%v: %d %q", args, r.code, r.out)
		}
	}
	if cs := f.creds("b1"); len(cs) != 0 || !bytes.Equal(f.red.pushedBytes(), before) {
		t.Fatalf("%+v", cs)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): `key revoke` and `link revoke` end one credential named by the start of its identifier, refuse a start that more than one has, and with --all end every one of the portal's; each pushes, and the grant no longer lists what ended.
func TestCredRevoke(t *testing.T) {
	f := credFixture(t)
	f.newKey()
	f.withReg(func(r *registry.Registry) {
		for _, id := range []string{"abcdef01" + strings.Repeat("0", 24), "abcdef01" + strings.Repeat("1", 24)} {
			if err := r.AddCredential(registry.Credential{ID: id, Name: "k.example.test", Kind: registry.CredentialKey,
				Hash: taggedHash("x", id), Made: f.clk.Now().Unix()}); err != nil {
				t.Fatal(err)
			}
		}
	})
	f.clk.Advance(time.Minute)
	if r := f.run("key", "revoke", "k.example.test", "abcdef01"); r.code != exitFail || r.err != "portalgun: "+msgManyKeyID+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	r := f.must(0, "key", "revoke", "k.example.test", "abcdef011")
	if r.out != "key abcdef01111111111111111111111111 of k.example.test ends when the machine receives the grant\ngateway r1: accepted\n" {
		t.Fatalf("%q", r.out)
	}
	if ks := f.pushedEntry("k.example.test").Keys; len(ks) != 2 {
		t.Fatalf("%+v", ks)
	}
	f.clk.Advance(time.Minute)
	r = f.must(0, "key", "revoke", "k.example.test", "--all")
	if r.out != "every key of k.example.test ends when the machine receives the grant\ngateway r1: accepted\n" {
		t.Fatalf("%q", r.out)
	}
	if ks := f.pushedEntry("k.example.test").Keys; ks != nil {
		t.Fatalf("%+v", ks)
	}
	f.newLink()
	f.clk.Advance(time.Minute)
	id := f.creds("b1")[0].ID
	r = f.must(0, "link", "revoke", "l.example.test", id[:8])
	if r.out != "link "+id+" of l.example.test ends with its sessions when the machine receives the grant\ngateway r1: accepted\n" {
		t.Fatalf("%q", r.out)
	}
	if ls := f.pushedEntry("l.example.test").Links; ls != nil {
		t.Fatalf("%+v", ls)
	}
	f.withReg(func(r *registry.Registry) {
		acts, err := r.Actions(5)
		if err != nil || acts[0].Text != "link revoke l.example.test "+id {
			t.Fatalf("%+v %v", acts, err)
		}
	})
}

// Proves SPEC §6 ("Proposed for phase N"): `revoke --keys`, `--links` and `--all` remove the portal's credentials of that kind and push; each is refused when the portal has none of that kind, and `--all` when it has neither; `close` drops a portal's credentials with it, and `machine rm` those of its portals.
func TestRevokeRemovesCredentials(t *testing.T) {
	f := credFixture(t)
	f.activeProtected("lk.example.test", "b1", "--route", "GET:/", "8083")
	f.must(0, "key", "generate", "lk.example.test")
	f.must(0, "link", "generate", "lk.example.test")
	f.clk.Advance(time.Minute)
	r := f.must(0, "revoke", "lk.example.test", "--keys")
	if r.out != "every key of lk.example.test ends when the machine receives the grant\ngateway r1: accepted\n" {
		t.Fatalf("%q", r.out)
	}
	if e := f.pushedEntry("lk.example.test"); e.Keys != nil || len(e.Links) != 1 {
		t.Fatalf("%+v", e)
	}
	if r := f.run("revoke", "lk.example.test", "--keys"); r.code != exitFail || r.err != "portalgun: "+msgNoKeys+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.clk.Advance(time.Minute)
	r = f.must(0, "revoke", "lk.example.test", "--all")
	if r.out != "every link and session of lk.example.test ends when the machine receives the grant\ngateway r1: accepted\n" {
		t.Fatalf("%q", r.out)
	}
	if e := f.pushedEntry("lk.example.test"); e.Keys != nil || e.Links != nil {
		t.Fatalf("%+v", e)
	}
	for _, args := range [][]string{{"revoke", "lk.example.test", "--links"}, {"revoke", "lk.example.test", "--all"}} {
		if r := f.run(args...); r.code != exitFail || !strings.Contains(r.err, "refused: this portal has no ") {
			t.Fatalf("%v: %d %q", args, r.code, r.err)
		}
	}
	f.must(0, "key", "generate", "lk.example.test")
	f.must(0, "link", "generate", "l.example.test")
	f.clk.Advance(time.Minute)
	f.must(0, "close", "lk.example.test")
	if cs := f.creds("b1"); len(cs) != 1 || cs[0].Name != "l.example.test" {
		t.Fatalf("%+v", cs)
	}
	f.clk.Advance(time.Minute)
	f.must(0, "machine", "rm", "b1")
	f.withReg(func(r *registry.Registry) {
		if _, err := r.PortalCredentials("l.example.test", registry.CredentialLink); !errors.Is(err, registry.ErrNotFound) {
			t.Fatalf("%v", err)
		}
	})
}

// Proves SPEC §6 ("Proposed for phase N"): status prints, for each portal with keys or links, how many of each and the sessions the machine's newest report counts; `link list` shows the report's uses and sessions and its age; while the report's links_from is above the since of a listed link, status says the machine's record of links was lost, and not otherwise.
func TestStatusAndListOfCredentials(t *testing.T) {
	w := newWorld(t)
	w.addBlueKey("b3")
	w.activeProtected("k.example.test", "b3", "--route", "GET:/", "8081")
	w.activeProtected("l.example.test", "b3", "8082")
	w.clk.Advance(time.Minute)
	w.must(0, "key", "generate", "k.example.test")
	w.must(0, "link", "generate", "l.example.test")
	cs := w.creds("b3")
	var linkID string
	var since int64
	for _, c := range cs {
		if c.Kind == registry.CredentialLink {
			linkID, since = c.ID, c.Since
		}
	}
	reported := w.nowUnix()
	w.refresh("b3", func(r *grant.Report) {
		r.Links = []grant.LinkUse{{ID: linkID, Used: 1, Sessions: 1}}
	})
	w.clk.Advance(90 * time.Second)
	st := w.run("status")
	for _, want := range []string{
		"machine b3: k.example.test: keys 1, links 0, sessions 0\n",
		"machine b3: l.example.test: keys 0, links 1, sessions 1\n",
	} {
		if !strings.Contains(st.out, want) {
			t.Errorf("missing %q in\n%s", want, st.out)
		}
	}
	if strings.Contains(st.out, "record of links was lost") {
		t.Fatalf("%s", st.out)
	}
	ls := w.must(0, "link", "list", "l.example.test")
	if want := " uses 1 left 0 sessions 1 listed until "; !strings.Contains(ls.out, want) ||
		!strings.HasSuffix(ls.out, "used and sessions as machine b3 reported them at "+rfc3339(reported)+", 1m30s ago\n") {
		t.Fatalf("%q", ls.out)
	}
	w.clk.Advance(time.Second)
	w.refresh("b3", func(r *grant.Report) {
		r.Links = []grant.LinkUse{}
		r.LinksFrom = since + 1
	})
	st = w.run("status")
	if want := "machine b3: links first listed before grant serial " + strconv.FormatInt(since+1, 10) + " are refused: its record of links was lost\n"; !strings.Contains(st.out, want) {
		t.Fatalf("missing %q in\n%s", want, st.out)
	}
	w.clk.Advance(time.Second)
	w.refresh("b3", func(r *grant.Report) {
		r.Links = []grant.LinkUse{}
		r.LinksFrom = since
	})
	if st = w.run("status"); strings.Contains(st.out, "record of links was lost") {
		t.Fatalf("%s", st.out)
	}
}
