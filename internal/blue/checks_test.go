package blue

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

func TestCheckStatement(t *testing.T) {
	admin := newAdmin(t)
	red := newRedID(t)
	other := newRedID(t)
	tn := mustName(t, testTunnel)
	good := statementEnv(t, admin, testTunnel, red.Public())
	portal := newRedID(t).Public() // any Ed25519 key will do as a grant's machine key
	cases := []struct {
		name string
		env  []byte
		key  signed.PublicKey
		want error
	}{
		// Proves SPEC §10: a statement that opens under the admin key, names the tunnel and the key red proved is accepted.
		{"good", good, red.Public(), nil},
		// Proves SPEC §10: a statement signed by another key than the admin's is refused.
		{"wrong signer", statementEnv(t, newAdmin(t), testTunnel, red.Public()), red.Public(), errStatementOpen},
		// Proves SPEC §10: a grant's envelope presented as a statement is refused.
		{"grant as statement", grantFor(t, admin, portal, 1, nil, nil), red.Public(), errStatementOpen},
		// Proves SPEC §10: a statement for another tunnel name is refused.
		{"other tunnel", statementEnv(t, admin, "tunnel.other.test", red.Public()), red.Public(), errStatementTunnel},
		// Proves SPEC §10: a statement naming another key than the one red proved in this handshake is refused.
		{"other key", good, other.Public(), errStatementKey},
		// Proves SPEC §10: bytes that are not an envelope are refused.
		{"garbage", []byte("tunnel.example.test\n\x1b[31m"), red.Public(), errStatementOpen},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, _, err := checkStatement(c.env, c.key, admin.Public(), tn, grant.Accepted{}, time.Now().Unix())
			if c.want == nil {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v; want %v", err, c.want)
			}
			noInput(t, err)
		})
	}
}

func TestCheckGrant(t *testing.T) {
	admin := newAdmin(t)
	dir := newState(t)
	keys, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	tn := mustName(t, testTunnel)
	entries := []grant.Entry{static("app.example.test", grant.ModeOpen, 8080)}
	otherPortal := newRedID(t).Public()
	// format3 is a good grant whose payload says format 3, signed by admin.
	format3 := func() []byte {
		env := grantFor(t, admin, keys.Portal, 1, entries, nil)
		payload, err := signed.Open(signed.Grant, env, admin.Public(), grant.MaxGrant)
		if err != nil {
			t.Fatal(err)
		}
		out, err := signed.Seal(signed.Grant, []byte(strings.Replace(string(payload), `{"format":1,`, `{"format":3,`, 1)), admin)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	door := grant.Entry{Kind: grant.KindFixed, Name: doorFixed, Door: true, Mode: grant.ModeLink, Generation: 1, Port: 8080,
		Account: &grant.Account{Name: "other", UID: 1002}}
	cases := []struct {
		name string
		env  []byte
		want error
	}{
		// Proves SPEC §6 ("Proposed for phase M"): a format-2 grant (an unlisted portal with an account of its own) is accepted.
		{"format 2", grantFor(t, admin, keys.Portal, 1, []grant.Entry{door}, func(g *grant.Grant) {
			g.Format, g.WildcardAccount = 2, &grant.Account{Name: "hive", UID: 1100}
		}), nil},
		// Proves SPEC §6 ("Proposed for phase M"): a grant of a format blue does not read (3) is refused as before.
		{"format 3", format3(), grant.ErrFormat},
		// Proves SPEC §4: a grant that opens under the admin key, carries blue's key and names its tunnel is accepted.
		{"good", grantFor(t, admin, keys.Portal, 1, entries, nil), nil},
		// Proves SPEC §4: a grant signed by another key than the admin's is refused.
		{"wrong signer", grantFor(t, newAdmin(t), keys.Portal, 1, entries, nil), errGrantOpen},
		// Proves SPEC §4: a statement's envelope presented as a grant is refused.
		{"statement as grant", statementEnv(t, admin, testTunnel, otherPortal), errGrantOpen},
		// Proves SPEC §4: a grant for another machine's key is refused.
		{"other machine", grantFor(t, admin, otherPortal, 1, entries, nil), errGrantPortal},
		// Proves SPEC §4: a grant naming another tunnel is refused.
		{"other tunnel", grantFor(t, admin, keys.Portal, 1, nil, func(g *grant.Grant) { g.Tunnel = "tunnel.other.test" }), errGrantTunnel},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g, _, _, err := checkGrant(c.env, admin.Public(), keys.Portal, tn, grant.Accepted{}, time.Now().Unix())
			if c.want == nil {
				if err != nil || g == nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if !errors.Is(err, c.want) || g != nil {
				t.Fatalf("got %v; want %v", err, c.want)
			}
			noInput(t, err)
		})
	}
}

// Proves SPEC §4: a grant that fails its check is ignored and the one in
// force stays; an accepted grant replaces it in one step.
func TestRefusedGrantLeavesOldInForce(t *testing.T) {
	admin := newAdmin(t)
	dir := newState(t)
	keys, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := newPortal(Config{
		State: dir, TunnelAddr: "x:443", TunnelName: mustName(t, testTunnel),
		AdminKey: admin.Public(), Authority: Authority{DirectoryURL: "https://127.0.0.1:1/dir"},
	})
	if err != nil {
		t.Fatal(err)
	}
	first := grantFor(t, admin, keys.Portal, 1, []grant.Entry{static("app.example.test", grant.ModeOpen, 8080)}, nil)
	if !p.applyGrant(first, nil) {
		t.Fatal("good grant refused")
	}
	inForce := p.grant.Load()
	bad := grantFor(t, newAdmin(t), keys.Portal, 2, []grant.Entry{static("evil.example.test", grant.ModeOpen, 22)}, nil)
	if p.applyGrant(bad, nil) {
		t.Fatal("bad grant accepted")
	}
	if p.grant.Load() != inForce {
		t.Fatal("refused grant changed the grant in force")
	}
	second := grantFor(t, admin, keys.Portal, 3, []grant.Entry{static("www.example.test", grant.ModeOpen, 8081)}, nil)
	if !p.applyGrant(second, nil) {
		t.Fatal("good grant refused")
	}
	if _, ok := lookupServed(p.grant.Load(), mustName(t, "app.example.test")); ok {
		t.Fatal("old name still served after a new grant")
	}
	if _, ok := lookupServed(p.grant.Load(), mustName(t, "www.example.test")); !ok {
		t.Fatal("new name not served")
	}
}

func TestGate(t *testing.T) {
	admin := newAdmin(t)
	portal := newRedID(t).Public()
	env := grantFor(t, admin, portal, 1, []grant.Entry{
		static("app.example.test", grant.ModeOpen, 8080),
		static("secret.example.test", grant.ModeLink, 8081),
		fixedEntry("grafana.hive.example.test", 3000),
		{Kind: grant.KindFixed, Name: "wiki.hive.example.test", Mode: grant.ModeLink, Port: 3001, Generation: 1},
		{Kind: grant.KindRandom, Names: []string{"aaaaaaaaaaaaaaa2.hive.example.test"}, FirstPort: 9000, LastPort: 9009},
	}, nil)
	g, _, _, err := checkGrant(env, admin.Public(), portal, mustName(t, testTunnel), grant.Accepted{}, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, sni string
		ok        bool
	}{
		// Proves SPEC §5: a fixed name under the wildcard, of mode open, passes the handshake, with the wildcard's certificate.
		{"fixed", "grafana.hive.example.test", true},
		// Proves SPEC §8: a fixed name of mode link under the wildcard passes the handshake, with the wildcard's certificate.
		{"fixed link", "wiki.hive.example.test", true},
		// Proves SPEC §5: a name under the wildcard that is neither fixed nor random is not provisioned.
		{"unprovisioned under wildcard", "other.hive.example.test", false},
		// Proves SPEC §5: a name deeper than one label under the wildcard is not served.
		{"deeper", "x.grafana.hive.example.test", false},
		// Proves SPEC §5: the wildcard's own label is not a name served.
		{"bare label", "hive.example.test", false},
		// Proves SPEC §5: a static open name of the grant passes the handshake.
		{"static open", "app.example.test", true},
		// Proves SPEC §5: names are compared after lowering ASCII letters.
		{"capitals", "APP.Example.TEST", true},
		// Proves SPEC §5: a name that has not been provisioned is refused.
		{"ungranted", "other.example.test", false},
		// Proves SPEC §6: a static entry whose mode is link passes the handshake, as an open one does.
		{"link", "secret.example.test", true},
		// Proves SPEC §5: a random name that is not mapped is not served.
		{"random", "aaaaaaaaaaaaaaa2.hive.example.test", false},
		// Proves SPEC §5: a server name with a line break is refused before it is used.
		{"line break", "app.example.test\n", false},
		// Proves SPEC §5: a server name with an escape sequence is refused.
		{"escape", "\x1b[31mapp.example.test", false},
		// Proves SPEC §5: a server name with a space is refused.
		{"space", "app .example.test", false},
		// Proves SPEC §5: a server name with non-ASCII letters is refused, and the Kelvin sign is not folded.
		{"kelvin", "app.example.tesK", false},
		// Proves SPEC §5: a trailing dot is refused.
		{"trailing dot", "app.example.test.", false},
		// Proves SPEC §5: a handshake without a server name is refused.
		{"empty", "", false},
		// Proves SPEC §5: a server name carries no port.
		{"port", "app.example.test:443", false},
		// Proves SPEC §5: a server name longer than 253 characters is refused.
		{"long", strings.Repeat("a.", 130) + "app.example.test", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n, e, s, ok := gate(c.sni, grantView(g))
			if ok != c.ok {
				t.Fatalf("gate(%q) = %v; want %v", c.sni, ok, c.ok)
			}
			want, port, sub := "app.example.test", 8080, nameSub(t, "app.example.test")
			switch c.name {
			case "link":
				want, port, sub = "secret.example.test", 8081, nameSub(t, "secret.example.test")
			case "fixed":
				want, port, sub = "grafana.hive.example.test", 3000, wildSub(t, "hive.example.test")
			case "fixed link":
				want, port, sub = "wiki.hive.example.test", 3001, wildSub(t, "hive.example.test")
			}
			if ok && (n.String() != want || e.port != port || s != sub) {
				t.Fatalf("gate gave %q port %d certificate %s", n, e.port, s)
			}
		})
	}
	// Proves SPEC §5: with no grant in force, nothing is served.
	if _, _, _, ok := gate("app.example.test", grantView(nil)); ok {
		t.Fatal("served with no grant")
	}
}

// noInput checks that an error's text is one of the fixed texts and repeats
// nothing that was sent.
func noInput(t *testing.T, err error) {
	t.Helper()
	for _, bad := range []string{"other.test", "\n", "\x1b", "example.test"} {
		if strings.Contains(err.Error(), bad) {
			t.Fatalf("error repeats input %q: %q", bad, err.Error())
		}
	}
}
