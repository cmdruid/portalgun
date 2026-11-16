package grant

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/signed"
)

// credHash is a credential's hash as a grant spells it, made from n.
func credHash(n int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("credential %d", n)))
	return signed.EncodeText(sum[:])
}

const (
	credSigned  = int64(1_000_000)
	credExpires = credSigned + 30*24*3600
)

// credGrant is a valid format-2 grant that lists credentials: a key name
// with two keys, a link name with two links, and a name with both ways in
// holding one of each.
func credGrant(t testing.TB) *Grant {
	t.Helper()
	route := &Route{Path: "/hook", Methods: []string{"POST"}, MaxBody: 1024}
	return &Grant{
		Format: 2, OldestFormat: 1, Portal: "alpha", PortalKey: newKeyText(t),
		Tunnel: "tunnel.example.test", Serial: 9, Signed: credSigned, Expires: credExpires,
		CredentialsUntil: CredentialsUntil(credSigned, credExpires),
		Entries: []Entry{
			{Kind: KindStatic, Name: "api.example.test", Mode: ModeKey, Port: 3000, KeyGeneration: 1, Route: route,
				Keys: []Key{
					{ID: hexID(1), Hash: credHash(1)},
					{ID: hexID(2), Hash: credHash(2), Expires: credSigned + 60, Payload: "tenant=7"},
				}},
			{Kind: KindStatic, Name: "both.example.test", Mode: ModeLinkKey, Port: 3001, Generation: 1, KeyGeneration: 1, Route: route,
				Keys:  []Key{{ID: hexID(3), Hash: credHash(3)}},
				Links: []Link{{ID: hexID(4), Hash: credHash(4), Since: 9, Expires: credSigned + 3600, Uses: 1, Session: 600, Idle: 60}}},
			{Kind: KindStatic, Name: "open.example.test", Mode: ModeOpen, Port: 3002},
			{Kind: KindStatic, Name: "web.example.test", Mode: ModeLink, Port: 3003, Generation: 1,
				Links: []Link{
					{ID: hexID(5), Hash: credHash(5), Since: 1, Expires: credSigned + CredentialWindow, Uses: 10, Session: MaxLinkSession, Idle: MaxLinkSession, Payload: "a"},
					{ID: hexID(6), Hash: credHash(6), Since: 9, Expires: 1, Uses: 1, Session: 1, Idle: 1},
				}},
		},
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a grant lists keys and links with
// credentials_until, writes them in one spelling and reads them back, and
// needs format 2 to carry them.
func TestCredentialsRoundTrip(t *testing.T) {
	g := credGrant(t)
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		`"expires":3592000,"credentials_until":1604800,`,
		`"keys":[{"id":"00000000000000000000000000000001","hash":"` + credHash(1) + `"},`,
		`{"id":"00000000000000000000000000000002","hash":"` + credHash(2) + `","expires":1000060,"payload":"tenant=7"}]`,
		`"links":[{"id":"00000000000000000000000000000004","hash":"` + credHash(4) + `","since":9,"expires":1003600,"uses":1,"session":600,"idle":60}]`,
	} {
		if !strings.Contains(string(p), s) {
			t.Fatalf("%s missing from %s", s, p)
		}
	}
	back, err := ParseGrant(p)
	if err != nil {
		t.Fatal(err)
	}
	again, err := back.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	equalBytes(t, p, again)
	if g.LowestFormat() != 2 {
		t.Fatalf("lowest format %d; want 2", g.LowestFormat())
	}
	only := validGrant(t)
	only.Expires = credExpires
	only.CredentialsUntil = credSigned
	only.Signed = credSigned - 10
	if only.LowestFormat() != 2 {
		t.Fatal("credentials_until alone does not need format 2")
	}
	none := credGrant(t)
	none.CredentialsUntil = 0
	for i := range none.Entries {
		none.Entries[i].Keys, none.Entries[i].Links = nil, nil
	}
	if p, err := none.MarshalAs(1); err != nil || bytes.Contains(p, []byte("credentials_until")) {
		t.Fatalf("a grant without credentials is not format 1: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): credentials_until is the earlier
// of the grant's expiry and seven days after its signing.
func TestCredentialsUntilRule(t *testing.T) {
	for _, c := range []struct{ signed, expires, want int64 }{
		{100, 100 + 30*24*3600, 100 + CredentialWindow},
		{100, 100 + CredentialWindow, 100 + CredentialWindow},
		{100, 200, 200},
	} {
		if got := CredentialsUntil(c.signed, c.expires); got != c.want {
			t.Errorf("CredentialsUntil(%d, %d) = %d; want %d", c.signed, c.expires, got, c.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a payload is at most 128 bytes of
// printable ASCII, not beginning or ending with a space.
func TestValidPayload(t *testing.T) {
	for p, want := range map[string]bool{
		"":                             true,
		"a":                            true,
		"a b":                          true,
		strings.Repeat("x", 128):       true,
		strings.Repeat("\"", 128):      true,
		strings.Repeat("x", 129):       false,
		" a":                           false,
		"a ":                           false,
		"a\tb":                         false,
		"a\x7f":                        false,
		"caf\xc3\xa9":                  false,
		"a\nb":                         false,
		strings.Repeat("~", 128):       true,
		strings.Repeat("!", 127) + " ": false,
	} {
		if ValidPayload(p) != want {
			t.Errorf("ValidPayload(%q) = %v", p, !want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): the limits of a grant's
// credentials are inclusive: 16 keys and 16 links on one portal, a payload of
// 128 bytes, a link expiring exactly seven days after the signing, since
// equal to the serial, credentials_until at expires, and 300 in all.
func TestCredentialsBoundariesAccepted(t *testing.T) {
	g := credGrant(t)
	g.Entries[1].Keys, g.Entries[1].Links = nil, nil
	g.Entries[0].Keys = nil
	for i := range MaxKeysPerPortal {
		g.Entries[0].Keys = append(g.Entries[0].Keys, Key{ID: hexID(100 + i), Hash: credHash(100 + i), Payload: strings.Repeat("\"", MaxPayload)})
	}
	g.Entries[3].Links = nil
	for i := range MaxLinksPerPortal {
		g.Entries[3].Links = append(g.Entries[3].Links, Link{ID: hexID(200 + i), Hash: credHash(200 + i), Since: g.Serial,
			Expires: g.Signed + CredentialWindow, Uses: MaxLinkUses, Session: MaxLinkSession, Idle: MaxLinkSession})
	}
	g.CredentialsUntil = g.Signed + CredentialWindow
	if _, err := g.Marshal(); err != nil {
		t.Fatalf("16 keys and 16 links: %v", err)
	}
	short := credGrant(t)
	short.Expires = short.Signed + 3600
	short.CredentialsUntil = short.Expires
	for i := range short.Entries {
		short.Entries[i].Links = nil
	}
	if err := short.Validate(); err != nil {
		t.Fatalf("credentials_until at expires: %v", err)
	}
	all := poolGrant(t, MaxCredentials)
	if err := all.Validate(); err != nil {
		t.Fatalf("300 credentials: %v", err)
	}
}

// poolGrant is a valid grant of MaxNames link names listing n links in
// all, at most 16 on a name.
func poolGrant(t testing.TB, n int) *Grant {
	t.Helper()
	g := credGrant(t)
	g.Entries = nil
	for i := range MaxNames {
		e := Entry{Kind: KindStatic, Name: fmt.Sprintf("n%02d.example.test", i), Mode: ModeLink, Port: 3000 + i, Generation: 1}
		for j := 0; j < MaxLinksPerPortal && n > 0; j++ {
			k := i*100 + j
			e.Links = append(e.Links, Link{ID: hexID(k), Hash: credHash(k), Since: 1, Expires: g.Signed + 60, Uses: 1, Session: 60, Idle: 60})
			n--
		}
		g.Entries = append(g.Entries, e)
	}
	return g
}

// Proves SPEC §6 ("Proposed for phase N"): each rule of a grant's
// credentials is a refusal with its fixed text.
func TestCredentialsRefusals(t *testing.T) {
	rows := []struct {
		name   string
		mutate func(g *Grant)
		rule   string
	}{
		// Proves SPEC §6 ("Proposed for phase N"): a format-1 grant lists no credential.
		{"keys in format 1", func(g *Grant) { g.Format = 1 }, ruleCredentialsOld},
		// Proves SPEC §6 ("Proposed for phase N"): a format-1 grant has no credentials_until.
		{"credentials_until in format 1", func(g *Grant) {
			g.Format = 1
			for i := range g.Entries {
				g.Entries[i].Keys, g.Entries[i].Links = nil, nil
			}
		}, ruleCredentialsOld},
		// Proves SPEC §6 ("Proposed for phase N"): credentials_until is after signed.
		{"credentials_until at signed", func(g *Grant) { g.CredentialsUntil = g.Signed }, ruleCredentialsUntil},
		// Proves SPEC §6 ("Proposed for phase N"): credentials_until is at most expires.
		{"credentials_until after expires", func(g *Grant) {
			g.Expires = g.Signed + 3600
			g.CredentialsUntil = g.Expires + 1
		}, ruleCredentialsUntil},
		// Proves SPEC §6 ("Proposed for phase N"): credentials are good for at most seven days after signing.
		{"credentials_until past seven days", func(g *Grant) { g.CredentialsUntil = g.Signed + CredentialWindow + 1 }, ruleCredentialsUntil},
		// Proves SPEC §6 ("Proposed for phase N"): credentials_until is not negative.
		{"credentials_until negative", func(g *Grant) { g.CredentialsUntil = -1 }, ruleCredentialsUntil},
		// Proves SPEC §6 ("Proposed for phase N"): a grant that lists credentials has credentials_until.
		{"keys without credentials_until", func(g *Grant) { g.CredentialsUntil = 0 }, ruleCredentialsNoWindow},
		// Proves SPEC §6 ("Proposed for phase N"): keys only on a name whose mode has key.
		{"keys on a link name", func(g *Grant) { g.Entries[3].Keys = []Key{{ID: hexID(50), Hash: credHash(50)}} }, ruleKeysPlace},
		// Proves SPEC §6 ("Proposed for phase N"): no credential on a public portal.
		{"keys on a public portal", func(g *Grant) { g.Entries[2].Keys = []Key{{ID: hexID(50), Hash: credHash(50)}} }, ruleKeysPlace},
		// Proves SPEC §6 ("Proposed for phase N"): links only on a name whose mode has link.
		{"links on a key name", func(g *Grant) { g.Entries[0].Links = g.Entries[1].Links; g.Entries[1].Links = nil }, ruleLinksPlace},
		// Proves SPEC §6 ("Proposed for phase N"): no link on a public portal.
		{"links on a public portal", func(g *Grant) { g.Entries[2].Links = g.Entries[1].Links; g.Entries[1].Links = nil }, ruleLinksPlace},
		// Proves SPEC §6 ("Proposed for phase N"): an empty list is not an absent one.
		{"empty keys on a public portal", func(g *Grant) { g.Entries[2].Keys = []Key{} }, ruleKeysPlace},
		// Proves SPEC §6 ("Proposed for phase N"): a portal holds at most 16 keys.
		{"17 keys", func(g *Grant) {
			g.Entries[0].Keys = nil
			for i := range MaxKeysPerPortal + 1 {
				g.Entries[0].Keys = append(g.Entries[0].Keys, Key{ID: hexID(100 + i), Hash: credHash(100 + i)})
			}
		}, ruleKeysMany},
		// Proves SPEC §6 ("Proposed for phase N"): a portal holds at most 16 links.
		{"17 links", func(g *Grant) {
			g.Entries[3].Links = nil
			for i := range MaxLinksPerPortal + 1 {
				g.Entries[3].Links = append(g.Entries[3].Links, Link{ID: hexID(100 + i), Hash: credHash(100 + i), Since: 1, Expires: 1, Uses: 1, Session: 1, Idle: 1})
			}
		}, ruleLinksMany},
		// Proves SPEC §6 ("Proposed for phase N"): an identifier appears once in the grant, across portals.
		{"id twice across portals", func(g *Grant) { g.Entries[3].Links[0].ID = hexID(2) }, ruleCredentialIDDup},
		// Proves SPEC §6 ("Proposed for phase N"): an identifier appears once in the grant, on one portal.
		{"id twice on a portal", func(g *Grant) { g.Entries[0].Keys[1].ID = hexID(1) }, ruleCredentialIDDup},
		// Proves SPEC §6 ("Proposed for phase N"): a hash appears once in the grant, across keys and links.
		{"hash twice", func(g *Grant) { g.Entries[3].Links[0].Hash = credHash(1) }, ruleCredentialHashDup},
		// Proves SPEC §6 ("Proposed for phase N"): a hash appears once in the grant, on one portal.
		{"hash twice on a portal", func(g *Grant) { g.Entries[0].Keys[1].Hash = credHash(1) }, ruleCredentialHashDup},
		// Proves SPEC §6 ("Proposed for phase N"): keys are in ascending order of identifier.
		{"keys out of order", func(g *Grant) {
			g.Entries[0].Keys[0], g.Entries[0].Keys[1] = g.Entries[0].Keys[1], g.Entries[0].Keys[0]
		}, ruleKeysOrder},
		// Proves SPEC §6 ("Proposed for phase N"): links are in ascending order of identifier.
		{"links out of order", func(g *Grant) {
			g.Entries[3].Links[0], g.Entries[3].Links[1] = g.Entries[3].Links[1], g.Entries[3].Links[0]
		}, ruleLinksOrder},
		// Proves SPEC §6 ("Proposed for phase N"): a key's identifier is lower-case hex.
		{"key id capital", func(g *Grant) { g.Entries[0].Keys[0].ID = strings.Repeat("A", 32) }, ruleCredentialID},
		// Proves SPEC §6 ("Proposed for phase N"): a link's identifier has 32 digits.
		{"link id 31", func(g *Grant) { g.Entries[1].Links[0].ID = strings.Repeat("a", 31) }, ruleCredentialID},
		// Proves SPEC §6 ("Proposed for phase N"): a hash is base64url of 32 bytes, not 31.
		{"hash 31 bytes", func(g *Grant) { g.Entries[0].Keys[0].Hash = signed.EncodeText(make([]byte, 31)) }, ruleCredentialHash},
		// Proves SPEC §6 ("Proposed for phase N"): a hash has no padding.
		{"hash padded", func(g *Grant) { g.Entries[1].Links[0].Hash += "=" }, ruleCredentialHash},
		// Proves SPEC §6 ("Proposed for phase N"): a hash is in its one spelling, without stray bits.
		{"hash stray bits", func(g *Grant) {
			h := g.Entries[0].Keys[0].Hash
			g.Entries[0].Keys[0].Hash = h[:42] + strayBit(h[42])
		}, ruleCredentialHash},
		// Proves SPEC §6 ("Proposed for phase N"): a hash is not hex.
		{"hash hex", func(g *Grant) { g.Entries[0].Keys[0].Hash = strings.Repeat("a", 64) }, ruleCredentialHash},
		// Proves SPEC §6 ("Proposed for phase N"): a key's expires is 0 or at least 1.
		{"key expires negative", func(g *Grant) { g.Entries[0].Keys[0].Expires = -1 }, ruleKeyExpires},
		// Proves SPEC §6 ("Proposed for phase N"): a key's payload is at most 128 bytes.
		{"key payload 129", func(g *Grant) { g.Entries[0].Keys[0].Payload = strings.Repeat("x", 129) }, rulePayload},
		// Proves SPEC §6 ("Proposed for phase N"): a link's payload is printable ASCII.
		{"link payload control", func(g *Grant) { g.Entries[1].Links[0].Payload = "a\nb" }, rulePayload},
		// Proves SPEC §6 ("Proposed for phase N"): a payload does not begin with a space.
		{"payload leading space", func(g *Grant) { g.Entries[0].Keys[0].Payload = " a" }, rulePayload},
		// Proves SPEC §6 ("Proposed for phase N"): since is at least 1.
		{"since 0", func(g *Grant) { g.Entries[1].Links[0].Since = 0 }, ruleLinkSince},
		// Proves SPEC §6 ("Proposed for phase N"): a link was first listed by this grant or an earlier one.
		{"since after serial", func(g *Grant) { g.Entries[1].Links[0].Since = g.Serial + 1 }, ruleLinkSince},
		// Proves SPEC §6 ("Proposed for phase N"): a link's expires is at least 1.
		{"link expires 0", func(g *Grant) { g.Entries[1].Links[0].Expires = 0 }, ruleLinkExpires},
		// Proves SPEC §6 ("Proposed for phase N"): a link expires at most seven days after the signing.
		{"link expires past the window", func(g *Grant) { g.Entries[1].Links[0].Expires = g.Signed + CredentialWindow + 1 }, ruleLinkWindow},
		// Proves SPEC §6 ("Proposed for phase N"): a link allows at least one use.
		{"uses 0", func(g *Grant) { g.Entries[1].Links[0].Uses = 0 }, ruleLinkUses},
		// Proves SPEC §6 ("Proposed for phase N"): a link allows at most ten uses.
		{"uses 11", func(g *Grant) { g.Entries[1].Links[0].Uses = 11 }, ruleLinkUses},
		// Proves SPEC §6 ("Proposed for phase N"): a session lasts at least one second.
		{"session 0", func(g *Grant) { g.Entries[1].Links[0].Session = 0 }, ruleLinkSession},
		// Proves SPEC §6 ("Proposed for phase N"): a session lasts at most seven days.
		{"session past seven days", func(g *Grant) {
			l := &g.Entries[1].Links[0]
			l.Session, l.Idle = MaxLinkSession+1, 1
		}, ruleLinkSession},
		// Proves SPEC §6 ("Proposed for phase N"): idle is at least one second.
		{"idle 0", func(g *Grant) { g.Entries[1].Links[0].Idle = 0 }, ruleLinkIdle},
		// Proves SPEC §6 ("Proposed for phase N"): idle is at most the session.
		{"idle past session", func(g *Grant) { g.Entries[1].Links[0].Idle = g.Entries[1].Links[0].Session + 1 }, ruleLinkIdle},
		// Proves SPEC §6 ("Proposed for phase N"): a grant holds at most 300 keys and links.
		{"301 credentials", func(g *Grant) { *g = *poolGrant(t, MaxCredentials+1) }, ruleCredentialsMany},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			g := credGrant(t)
			row.mutate(g)
			err := g.Validate()
			wantRefusal(t, err, false, row.rule)
			if p, err := g.Marshal(); err == nil || p != nil {
				t.Fatal("Marshal wrote an invalid grant")
			}
		})
	}
}

// strayBit returns the base64url character after c, which for the last
// character of 32 bytes (whose two low bits are unused) sets a stray bit when
// c's are clear.
func strayBit(c byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alphabet, c)
	return string(alphabet[(i&^3)|1])
}

// worstCredGrant is the largest grant the caps allow: MaxNames static
// entries of every field at its largest (names of 253 bytes, socket paths of
// 256, a route of 256 bytes with seven methods, numbers of 19 digits), and
// MaxCredentials links, each at its largest, payloads of 128 '"' that
// escape to 256 bytes.
func worstCredGrant(t testing.TB) *Grant {
	t.Helper()
	g := worstGrant(t, MaxNames)
	g.Format = 2
	g.Serial, g.Signed = 9_000_000_000_000_000_000, 9_000_000_000_000_000_000
	g.Expires = g.Signed + 30*24*3600
	g.CredentialsUntil = CredentialsUntil(g.Signed, g.Expires)
	route := "/" + strings.Repeat("r", MaxRoutePath-1)
	sock := "/" + strings.Repeat("s", 127) + "/" + strings.Repeat("s", MaxSocketPath-129)
	payload := strings.Repeat("\"", MaxPayload)
	left := MaxCredentials
	for i := range g.Entries {
		e := &g.Entries[i]
		e.Mode, e.Port, e.Socket = ModeLinkKey, 0, sock
		e.KeyGeneration, e.KeyMaxTTL = 18446744073709551615, MaxKeyTTL
		e.Route = &Route{Path: route, Methods: append([]string(nil), routeMethods...), MaxBody: MaxRouteBody}
		for j := 0; j < MaxLinksPerPortal && left > 0; j++ {
			k := i*100 + j
			e.Links = append(e.Links, Link{ID: hexID(k), Hash: credHash(k), Since: g.Serial, Expires: g.Signed + CredentialWindow,
				Uses: MaxLinkUses, Session: MaxLinkSession, Idle: MaxLinkSession, Payload: payload})
			left--
		}
	}
	return g
}

// Proves SPEC §6 ("Proposed for phase N"): the caps on names and
// credentials alone keep every valid grant under its limit: the worst grant
// they allow is at most 200,000 bytes, against MaxGrant of 256,000.
func TestWorstCredentialGrantFits(t *testing.T) {
	g := worstCredGrant(t)
	p, err := g.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	t.Logf("worst grant with %d links: %d bytes", MaxCredentials, len(p))
	if len(p) > 200_000 {
		t.Fatalf("worst grant is %d bytes; more than 200,000", len(p))
	}
	if _, err := ParseGrant(p); err != nil {
		t.Fatalf("ParseGrant: %v", err)
	}
	// A key is smaller than a link: keys in place of links cannot do worse.
	worstKey := Key{ID: hexID(1), Hash: credHash(1), Expires: 9_000_000_000_000_000_000, Payload: strings.Repeat("\"", MaxPayload)}
	worstLink := g.Entries[0].Links[0]
	if len(canonical(worstKey)) >= len(canonical(worstLink)) {
		t.Fatalf("a worst key (%d bytes) is not smaller than a worst link (%d bytes)", len(canonical(worstKey)), len(canonical(worstLink)))
	}
}
