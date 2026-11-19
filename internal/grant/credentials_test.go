package grant

import (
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

// credGrant is a valid grant that lists credentials: a restricted portal
// with a route and two keys (one minted), a restricted portal with a route
// holding a key and a link, an open portal, and a restricted portal with two
// links and no route.
func credGrant(t testing.TB) *Grant {
	t.Helper()
	route := &Route{Path: "/hook", Methods: []string{"POST"}, MaxBody: 1024}
	return &Grant{
		Format: Format, Portal: "alpha", PortalKey: newKeyText(t),
		Tunnel: "tunnel.example.test", Serial: 9, Signed: credSigned, Expires: credExpires,
		CredentialsUntil: CredentialsUntil(credSigned, credExpires),
		Entries: []Entry{
			{Kind: KindStatic, Name: "api.example.test", Access: AccessRestricted, Port: 3000, Route: route,
				Keys: []Key{
					{ID: hexID(1), Hash: credHash(1)},
					{ID: hexID(2), Hash: credHash(2), Expires: credSigned + 60, Minted: true},
				}},
			{Kind: KindStatic, Name: "both.example.test", Access: AccessRestricted, Port: 3001, Route: route,
				Keys:  []Key{{ID: hexID(3), Hash: credHash(3)}},
				Links: []Link{{ID: hexID(4), Hash: credHash(4), Since: 9, Expires: credSigned + 3600, Uses: 1, Session: 600, Idle: 60}}},
			{Kind: KindStatic, Name: "open.example.test", Access: AccessOpen, Port: 3002},
			{Kind: KindStatic, Name: "web.example.test", Access: AccessRestricted, Port: 3003,
				Links: []Link{
					{ID: hexID(5), Hash: credHash(5), Since: 1, Expires: credSigned + CredentialWindow, Uses: 10, Session: MaxLinkSession, Idle: MaxLinkSession, Payload: "a"},
					{ID: hexID(6), Hash: credHash(6), Since: 9, Expires: 1, Uses: 1, Session: 1, Idle: 1},
				}},
		},
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a grant lists keys (id, hash,
// expires and minted, no payload: O-14, O-6) and links with
// credentials_until, writes them in one spelling and reads them back.
func TestCredentialsRoundTrip(t *testing.T) {
	g := credGrant(t)
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		`"expires":3592000,"credentials_until":1604800,`,
		`"keys":[{"id":"00000000000000000000000000000001","hash":"` + credHash(1) + `"},`,
		`{"id":"00000000000000000000000000000002","hash":"` + credHash(2) + `","expires":1000060,"minted":true}]`,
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

// Proves SPEC §6 ("Proposed for phase N"): a link's payload is at most 128
// bytes of printable ASCII, not beginning or ending with a space.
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

// Proves SPEC §6 ("Proposed for phase O"): the limits of a grant's
// credentials are inclusive: 16 links on one portal, a payload of 128 bytes
// on a link, a link expiring exactly seven days after the signing, since
// equal to the serial, credentials_until at expires; 2,000 keys on one
// portal, with no smaller number for a portal (O-11); and 2,000 keys and 300
// links in one grant, counted apart.
func TestCredentialsBoundariesAccepted(t *testing.T) {
	g := credGrant(t)
	g.Entries[1].Keys, g.Entries[1].Links = nil, nil
	g.Entries[0].Keys = nil
	for i := range MaxKeys {
		g.Entries[0].Keys = append(g.Entries[0].Keys, Key{ID: hexID(10_000 + i), Hash: credHash(10_000 + i), Minted: i%2 == 0})
	}
	g.Entries[3].Links = nil
	for i := range MaxLinksPerPortal {
		g.Entries[3].Links = append(g.Entries[3].Links, Link{ID: hexID(200 + i), Hash: credHash(200 + i), Since: g.Serial,
			Expires: g.Signed + CredentialWindow, Uses: MaxLinkUses, Session: MaxLinkSession, Idle: MaxLinkSession,
			Payload: strings.Repeat("\"", MaxPayload)})
	}
	g.CredentialsUntil = g.Signed + CredentialWindow
	if _, err := g.Marshal(); err != nil {
		t.Fatalf("2,000 keys on one portal and 16 links: %v", err)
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
	all := poolGrant(t, MaxLinks)
	all.Entries[0].Keys = nil
	for i := range MaxKeys {
		all.Entries[0].Keys = append(all.Entries[0].Keys, Key{ID: hexID(10_000 + i), Hash: credHash(10_000 + i)})
	}
	if err := all.Validate(); err != nil {
		t.Fatalf("2,000 keys and 300 links: %v", err)
	}
}

// manyKeys returns n keys whose identifiers and hashes start at from,
// ascending.
func manyKeys(from, n int) []Key {
	out := make([]Key, n)
	for i := range out {
		out[i] = Key{ID: hexID(from + i), Hash: credHash(from + i)}
	}
	return out
}

// poolGrant is a valid grant of MaxNames restricted names listing n links
// in all, at most 16 on a name.
func poolGrant(t testing.TB, n int) *Grant {
	t.Helper()
	g := credGrant(t)
	g.Entries = nil
	for i := range MaxNames {
		e := Entry{Kind: KindStatic, Name: fmt.Sprintf("n%02d.example.test", i), Access: AccessRestricted, Port: 3000 + i}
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
		// Proves SPEC §6 ("Proposed for phase N"): every grant has credentials_until, with credentials or without.
		{"keys without credentials_until", func(g *Grant) { g.CredentialsUntil = 0 }, ruleCredentialsUntil},
		{"no credentials and no credentials_until", func(g *Grant) {
			g.CredentialsUntil = 0
			for i := range g.Entries {
				g.Entries[i].Keys, g.Entries[i].Links = nil, nil
			}
		}, ruleCredentialsUntil},
		// Proves SPEC §6 ("Proposed for phase O"): keys are allowed only on a restricted portal.
		{"keys on an open portal", func(g *Grant) { g.Entries[2].Keys = []Key{{ID: hexID(50), Hash: credHash(50)}} }, ruleKeysPlace},
		// Proves SPEC §6 ("Proposed for phase O"): links are allowed only on a restricted portal.
		{"links on an open portal", func(g *Grant) { g.Entries[2].Links = g.Entries[1].Links; g.Entries[1].Links = nil }, ruleLinksPlace},
		// Proves SPEC §6 ("Proposed for phase N"): an empty list is not an absent one.
		{"empty keys on an open portal", func(g *Grant) { g.Entries[2].Keys = []Key{} }, ruleKeysPlace},
		// Proves SPEC §6 ("Proposed for phase O"): an empty list of links is not an absent one either.
		{"empty links on an open portal", func(g *Grant) { g.Entries[2].Links = []Link{} }, ruleLinksPlace},
		// Proves SPEC §6 ("Proposed for phase O"): a grant holds at most 2,000 keys, on one portal.
		{"2001 keys on one portal", func(g *Grant) { g.Entries[0].Keys = manyKeys(10_000, MaxKeys+1) }, ruleKeysMany},
		// Proves SPEC §6 ("Proposed for phase O"): a grant holds at most 2,000 keys, counted across portals.
		{"2001 keys across portals", func(g *Grant) {
			g.Entries[0].Keys = manyKeys(10_000, MaxKeys)
			g.Entries[1].Keys = manyKeys(20_000, 1)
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
		// Proves SPEC §6 ("Proposed for phase N"): a link's payload is at most 128 bytes.
		{"link payload 129", func(g *Grant) { g.Entries[1].Links[0].Payload = strings.Repeat("x", 129) }, rulePayload},
		// Proves SPEC §6 ("Proposed for phase N"): a link's payload is printable ASCII.
		{"link payload control", func(g *Grant) { g.Entries[1].Links[0].Payload = "a\nb" }, rulePayload},
		// Proves SPEC §6 ("Proposed for phase N"): a payload does not begin with a space.
		{"payload leading space", func(g *Grant) { g.Entries[3].Links[0].Payload = " a" }, rulePayload},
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
		// Proves SPEC §6 ("Proposed for phase O"): a grant holds at most 300 links.
		{"301 links", func(g *Grant) { *g = *poolGrant(t, MaxLinks+1) }, ruleLinksGrant},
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

// worstCredGrant is the largest grant the caps allow (SPEC §6, "Proposed
// for phase O", O-11): MaxNames unlisted entries of every field at its
// largest (names of 253 bytes, socket paths of 256, a route of 256 bytes
// with seven methods, numbers of 19 digits); MaxLinks links, each at its
// largest, payloads of 128 '"' that escape to 256 bytes; and MaxKeys keys,
// each at its largest: an expiry of 19 digits, minted; and MaxAuthorities
// authorities of 253 bytes each ("Proposed for phase P", D-12.4). A
// wildcard portal holds no credential and no route, so an unlisted entry is
// always the larger.
func worstCredGrant(t testing.TB) *Grant {
	t.Helper()
	g := worstGrant(t, MaxNames)
	g.WildcardIssuer = "https://" + strings.Repeat("a", 500)
	for i := range MaxAuthorities {
		g.Authorities = append(g.Authorities, strings.Repeat("a", 63)+"."+strings.Repeat("b", 63)+"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", 60)+string(rune('a'+i)))
	}
	g.Serial, g.Signed = 9_000_000_000_000_000_000, 9_000_000_000_000_000_000
	g.Expires = g.Signed + 30*24*3600
	g.CredentialsUntil = CredentialsUntil(g.Signed, g.Expires)
	route := "/" + strings.Repeat("r", MaxRoutePath-1)
	sock := "/" + strings.Repeat("s", 127) + "/" + strings.Repeat("s", MaxSocketPath-129)
	payload := strings.Repeat("\"", MaxPayload)
	links, keys := MaxLinks, MaxKeys
	for i := range g.Entries {
		e := &g.Entries[i]
		// Unlisted portals under the wildcard: names of 253 bytes as long as
		// a static one's, and the "unlisted" field besides.
		label := strings.Repeat("a", 24) + string(rune('a'+i/26)) + string(rune('a'+i%26))
		e.Kind, e.Name, e.Unlisted = KindFixed, label+"."+worstWildcard()+"."+worstZone(), true
		e.Access, e.Port, e.Socket = AccessRestricted, 0, sock
		e.Route = &Route{Path: route, Methods: append([]string(nil), routeMethods...), MaxBody: MaxRouteBody}
		for j := 0; j < MaxLinksPerPortal && links > 0; j++ {
			k := 1_000_000 + i*100 + j
			e.Links = append(e.Links, Link{ID: hexID(k), Hash: credHash(k), Since: g.Serial, Expires: g.Signed + CredentialWindow,
				Uses: MaxLinkUses, Session: MaxLinkSession, Idle: MaxLinkSession, Payload: payload})
			links--
		}
		for j := 0; j < MaxKeys/MaxNames && keys > 0; j++ {
			k := 2_000_000 + i*1000 + j
			e.Keys = append(e.Keys, Key{ID: hexID(k), Hash: credHash(k), Expires: 9_000_000_000_000_000_000, Minted: true})
			keys--
		}
	}
	if links != 0 || keys != 0 {
		t.Fatalf("worst grant: %d links and %d keys left over", links, keys)
	}
	return g
}

// worstGrantBound is what TestWorstCredentialGrantFits holds the worst
// grant to.
const worstGrantBound = 480_000

// Proves SPEC §6 ("Proposed for phase O"): the caps on names and
// credentials alone keep every valid grant under its limit (O-11): the
// worst grant they allow, 40 entries at their longest with 2,000 keys and
// 300 links at their largest, is at most 480,000 bytes, against MaxGrant of
// 512,000.
func TestWorstCredentialGrantFits(t *testing.T) {
	g := worstCredGrant(t)
	p, err := g.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	t.Logf("worst grant with %d keys and %d links: %d bytes; a worst key %d bytes, a worst link %d",
		MaxKeys, MaxLinks, len(p), len(canonical(g.Entries[0].Keys[0])), len(canonical(g.Entries[0].Links[0])))
	if len(p) > worstGrantBound {
		t.Fatalf("worst grant is %d bytes; more than %d", len(p), worstGrantBound)
	}
	if _, err := ParseGrant(p); err != nil {
		t.Fatalf("ParseGrant: %v", err)
	}
}
