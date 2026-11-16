package grant

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/signed"
)

// Proves SPEC §10: a valid grant is accepted and round-trips to the same bytes.
func TestGrantRoundTrip(t *testing.T) {
	g := validGrant(t)
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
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
	if back.Portal != g.Portal || len(back.Entries) != len(g.Entries) || back.Entries[1].Account.UID != 1000 {
		t.Fatalf("content changed: %+v", back)
	}
}

// Proves SPEC §10: a grant with no wildcard and no entries is written with an empty list.
func TestGrantEmpty(t *testing.T) {
	g := validGrant(t)
	g.Wildcard, g.WildcardAccount = "", nil
	g.Entries = []Entry{}
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p), `"entries":[]`) || strings.Contains(string(p), "wildcard") {
		t.Fatalf("payload: %s", p)
	}
	back, err := ParseGrant(p)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.Marshal()
	equalBytes(t, p, again)
}

// Proves SPEC §10: markup characters are written as they are, one spelling.
func TestGrantNoHTMLEscape(t *testing.T) {
	g := validGrant(t)
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.ContainsAny(p, "\n") || bytes.Contains(p, []byte(backslashU("003c"))) {
		t.Fatalf("payload has escapes or a newline: %s", p)
	}
}

// Proves SPEC §10: a name of one label under the zone and a wildcard's fixed
// names may be in ascending order; boundary values are accepted.
func TestGrantBoundariesAccepted(t *testing.T) {
	g := validGrant(t)
	g.Entries[0].Port = 65535
	g.Entries[1].Port = 1
	g.Entries[1].Account = &Account{Name: "_" + strings.Repeat("a", 31), UID: 65533}
	g.Entries[3].Account = &Account{Name: "a-b_9", UID: 1}
	g.Entries[4].FirstPort = 1024
	g.Entries[4].LastPort = 1024
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
}

type grantRow struct {
	name   string
	mutate func(g *Grant)
	format bool
	rule   string
}

func TestGrantValidateRefusals(t *testing.T) {
	long := strings.Repeat("a", 33)
	rows := []grantRow{
		// Proves SPEC §10: format 0 is not a format this program reads.
		{"format 0", func(g *Grant) { g.Format = 0 }, true, ""},
		// Proves SPEC §10: a format newer than NewestFormat is not one this program reads.
		{"format 3", func(g *Grant) { g.Format = NewestFormat + 1 }, true, ""},
		// Proves SPEC §10: oldest_format is at least 1.
		{"oldest 0", func(g *Grant) { g.OldestFormat = 0 }, false, ruleOldestFormat},
		// Proves SPEC §10: oldest_format is at most format.
		{"oldest above format", func(g *Grant) { g.OldestFormat = 2 }, false, ruleOldestFormat},
		// Proves SPEC §10: the machine is one label, so no dot.
		{"machine with dot", func(g *Grant) { g.Portal = "a.b" }, false, rulePortal},
		// Proves SPEC §10: the machine label has no capital letter.
		{"machine capital", func(g *Grant) { g.Portal = "Alpha" }, false, rulePortal},
		// Proves SPEC §10: the machine label is not empty.
		{"machine empty", func(g *Grant) { g.Portal = "" }, false, rulePortal},
		// Proves SPEC §10: the machine key is Ed25519, not P-256.
		{"machine key p256", func(g *Grant) { g.PortalKey = newAdmin(t).Public().String() }, false, ruleKey},
		// Proves SPEC §10: the machine key is in its accepted form.
		{"machine key garbage", func(g *Grant) { g.PortalKey = "AAAA" }, false, ruleKey},
		// Proves SPEC §10: the tunnel's first label is "tunnel".
		{"tunnel not tunnel", func(g *Grant) { g.Tunnel = "www.example.test" }, false, ruleTunnel},
		// Proves SPEC §10: the tunnel has at least one more label than "tunnel".
		{"tunnel one label", func(g *Grant) { g.Tunnel = "tunnel" }, false, ruleTunnel},
		// Proves SPEC §10: the tunnel is a valid name.
		{"tunnel capital", func(g *Grant) { g.Tunnel = "tunnel.Example.test" }, false, ruleTunnel},
		// Proves SPEC §10: the tunnel is a valid name, not a trailing dot.
		{"tunnel empty zone label", func(g *Grant) { g.Tunnel = "tunnel." }, false, ruleTunnel},
		// Proves SPEC §10: serial is at least 1.
		{"serial 0", func(g *Grant) { g.Serial = 0 }, false, ruleSerial},
		// Proves SPEC §10: serial is not negative.
		{"serial negative", func(g *Grant) { g.Serial = -5 }, false, ruleSerial},
		// Proves SPEC §10: signed is at least 1.
		{"signed 0", func(g *Grant) { g.Signed = 0; g.Expires = 5 }, false, ruleSigned},
		// Proves SPEC §10: expires is after signed, not equal to it.
		{"expires equal signed", func(g *Grant) { g.Expires = g.Signed }, false, ruleExpires},
		// Proves SPEC §10: expires is after signed, not before it.
		{"expires before signed", func(g *Grant) { g.Expires = g.Signed - 1 }, false, ruleExpires},
		// Proves SPEC §10: a wildcard label is not reserved.
		{"wildcard reserved", func(g *Grant) { g.Wildcard = "tunnel"; g.Entries = []Entry{} }, false, ruleWildcardRsvd},
		// Proves SPEC §10: a wildcard is one label.
		{"wildcard two labels", func(g *Grant) { g.Wildcard = "a.b"; g.Entries = []Entry{} }, false, ruleWildcard},
		// Proves SPEC §10: a wildcard label has no capital letter.
		{"wildcard capital", func(g *Grant) { g.Wildcard = "W"; g.Entries = []Entry{} }, false, ruleWildcard},
		// Proves SPEC §10: the wildcard and the zone must make a valid name.
		{"wildcard makes long name", func(g *Grant) {
			g.Tunnel = "tunnel." + strings.Repeat(strings.Repeat("b", 60)+".", 3) + "example.test"
			g.Wildcard = strings.Repeat("c", 60)
			g.Entries = []Entry{}
		}, false, ruleWildcardZone},
		// Proves SPEC §10: entries is not nil.
		{"entries nil", func(g *Grant) { g.Entries = nil }, false, ruleEntriesNil},
		// Proves SPEC §10: a static name is one label under the zone, not two deep.
		{"static two deep", func(g *Grant) { g.Entries[1].Name = "x.y.example.test" }, false, ruleStaticName},
		// Proves SPEC §10: a static name is under the grant's zone.
		{"static other zone", func(g *Grant) { g.Entries[1].Name = "app.other.test" }, false, ruleStaticName},
		// Proves SPEC §10: a static name is the zone's own name, not the zone itself.
		{"static is the zone", func(g *Grant) { g.Entries[1].Name = "example.test" }, false, ruleStaticName},
		// Proves SPEC §10: a static name has no capital letter.
		{"static capital", func(g *Grant) { g.Entries[1].Name = "App.example.test" }, false, ruleStaticName},
		// Proves SPEC §10: a static name is not the tunnel's name.
		{"static is tunnel", func(g *Grant) { g.Entries[1].Name = "tunnel.example.test" }, false, ruleStaticRsvd},
		// Proves SPEC §10: a static name's label is not the wildcard's label.
		{"static is wildcard label", func(g *Grant) { g.Entries[1].Name = "w.example.test" }, false, ruleStaticWild},
		// Proves SPEC §10: a fixed entry needs a wildcard.
		{"fixed without wildcard", func(g *Grant) { g.Wildcard, g.WildcardAccount = "", nil }, false, ruleFixedNoWild},
		// Proves SPEC §10: a fixed name is under the wildcard's label.
		{"fixed wrong label", func(g *Grant) { g.Entries[0].Name = "a.x.example.test" }, false, ruleFixedName},
		// Proves SPEC §10: a fixed name is exactly one label under the wildcard.
		{"fixed two deep", func(g *Grant) { g.Entries[0].Name = "q.a.w.example.test" }, false, ruleFixedName},
		// Proves SPEC §10: a fixed name is not the wildcard's name itself.
		{"fixed is wildcard zone", func(g *Grant) { g.Entries[0].Name = "w.example.test" }, false, ruleFixedName},
		// Proves SPEC §10: a static entry's mode is open or link, not login.
		{"mode login", func(g *Grant) { g.Entries[1].Mode = "login" }, false, ruleMode},
		// Proves SPEC §10: a static entry has a mode.
		{"mode empty", func(g *Grant) { g.Entries[1].Mode = "" }, false, ruleMode},
		// Proves SPEC §10: a port is at least 1.
		{"port 0", func(g *Grant) { g.Entries[1].Port = 0 }, false, rulePort},
		// Proves SPEC §10: a port is at most 65535.
		{"port 65536", func(g *Grant) { g.Entries[1].Port = 65536 }, false, rulePort},
		// Proves SPEC §10: a port is not negative.
		{"port negative", func(g *Grant) { g.Entries[1].Port = -1 }, false, rulePort},
		// Proves SPEC §10: a link entry has generation at least 1.
		{"link generation 0", func(g *Grant) { g.Entries[0].Generation = 0 }, false, ruleGeneration},
		// Proves SPEC §10: an open entry has generation 0.
		{"open generation 1", func(g *Grant) { g.Entries[1].Generation = 1 }, false, ruleGeneration},
		// Proves SPEC §10: an account name has no capital letter.
		{"account capital", func(g *Grant) { g.Entries[1].Account.Name = "Alice" }, false, ruleAccountName},
		// Proves SPEC §10: an account name has no space.
		{"account space", func(g *Grant) { g.Entries[1].Account.Name = "al ice" }, false, ruleAccountName},
		// Proves SPEC §10: an account name is at most 32 bytes.
		{"account 33 bytes", func(g *Grant) { g.Entries[1].Account.Name = long }, false, ruleAccountName},
		// Proves SPEC §10: an account name is not empty.
		{"account empty", func(g *Grant) { g.Entries[1].Account.Name = "" }, false, ruleAccountName},
		// Proves SPEC §10: an account name does not start with a digit.
		{"account digit first", func(g *Grant) { g.Entries[1].Account.Name = "1abc" }, false, ruleAccountName},
		// Proves SPEC §10: an account's UID is not 0.
		{"uid 0", func(g *Grant) { g.Entries[1].Account.UID = 0 }, false, ruleAccountUID},
		// Proves SPEC §10: an account's UID is not 65534.
		{"uid 65534", func(g *Grant) { g.Entries[1].Account.UID = 65534 }, false, ruleAccountUID},
		// Proves SPEC §10: a static entry's Names is empty.
		{"static with names", func(g *Grant) { g.Entries[1].Names = []string{"x"} }, false, ruleStaticExtra},
		// Proves SPEC §10: a static entry's FirstPort is empty.
		{"static with first port", func(g *Grant) { g.Entries[1].FirstPort = 5 }, false, ruleStaticExtra},
		// Proves SPEC §10: a fixed entry's LastPort is empty.
		{"fixed with last port", func(g *Grant) { g.Entries[2].LastPort = 5 }, false, ruleStaticExtra},
		// Proves SPEC §10: the random entry needs a wildcard.
		{"random without wildcard", func(g *Grant) { g.Wildcard, g.WildcardAccount = "", nil; g.Entries = g.Entries[4:] }, false, ruleRandomNoWild},
		// Proves SPEC §10: at most one random entry.
		{"two random", func(g *Grant) { g.Entries = append(g.Entries, g.Entries[4]) }, false, ruleRandomTwo},
		// Proves SPEC §10: the random entry's Names is not empty.
		{"random names empty", func(g *Grant) { g.Entries[4].Names = nil }, false, ruleRandomEmpty},
		// Proves SPEC §10: random names are in ascending order.
		{"random names unsorted", func(g *Grant) {
			n := g.Entries[4].Names
			n[0], n[1] = n[1], n[0]
		}, false, ruleRandomSorted},
		// Proves SPEC §10: random names are strictly ascending, no repeat.
		{"random names repeated", func(g *Grant) { g.Entries[4].Names[1] = g.Entries[4].Names[0] }, false, ruleRandomSorted},
		// Proves SPEC §10: random names are under the wildcard's label.
		{"random name wrong label", func(g *Grant) { g.Entries[4].Names[0] = rname1 + ".x.example.test" }, false, ruleRandomName},
		// Proves SPEC §10: random names are exactly one label under the wildcard.
		{"random name two deep", func(g *Grant) { g.Entries[4].Names[1] = "q." + rname2 + ".w.example.test" }, false, ruleRandomName},
		// Proves SPEC §10: random names are valid names, without capitals.
		{"random name capital", func(g *Grant) { g.Entries[4].Names[1] = "Bbbbbbbbbbbbbbb3.w.example.test" }, false, ruleRandomName},
		// Proves SPEC §8: a port block starts at 1024 or above (1023 is refused).
		{"random first port 1023", func(g *Grant) { g.Entries[4].FirstPort = 1023 }, false, ruleRandomPorts},
		// Proves SPEC §8: a port block ends at 65535 or below (a block from 65000).
		{"random block ends at 65536", func(g *Grant) { g.Entries[4].FirstPort, g.Entries[4].LastPort = 65000, 65536 }, false, ruleRandomPorts},
		// Proves SPEC §8: a port block holds at most 1024 ports (1025 are refused).
		{"random block of 1025", func(g *Grant) { g.Entries[4].FirstPort, g.Entries[4].LastPort = 20000, 21024 }, false, ruleRandomBlock},
		// Proves SPEC §8: a port block holds no port another entry leads to (the first port).
		{"random block holds a static port at its start", func(g *Grant) { g.Entries[1].Port = 20000 }, false, ruleRandomLeads},
		// Proves SPEC §8: a port block holds no port another entry leads to (the last port).
		{"random block holds a fixed port at its end", func(g *Grant) { g.Entries[0].Port = 20010 }, false, ruleRandomLeads},
		// Proves SPEC §8: a random label is sixteen characters (15 refused).
		{"random label 15", func(g *Grant) { g.Entries[4].Names[0] = rname1[1:] + ".w.example.test" }, false, ruleRandomLabel},
		// Proves SPEC §8: a random label is sixteen characters (17 refused).
		{"random label 17", func(g *Grant) { g.Entries[4].Names[1] = rname2 + "b.w.example.test" }, false, ruleRandomLabel},
		// Proves SPEC §8: a random label has no upper-case letter.
		{"random label capital", func(g *Grant) { g.Entries[4].Names[1] = "Bbbbbbbbbbbbbbb3.w.example.test" }, false, ruleRandomName},
		// Proves SPEC §8: a random label's digits are 2 to 7 (1 refused).
		{"random label digit 1", func(g *Grant) { g.Entries[4].Names[1] = "bbbbbbbbbbbbbbb1.w.example.test" }, false, ruleRandomLabel},
		// Proves SPEC §8: a random label's digits are 2 to 7 (8 refused).
		{"random label digit 8", func(g *Grant) { g.Entries[4].Names[1] = "bbbbbbbbbbbbbbb8.w.example.test" }, false, ruleRandomLabel},
		// Proves SPEC §8: a random label is no longer two words and four characters.
		{"random label old form", func(g *Grant) { g.Entries[4].Names[1] = "amber-otter-k7m2.w.example.test" }, false, ruleRandomLabel},
		// Proves SPEC §8: a wildcard has at most 256 random names (257 refused).
		{"257 random names", func(g *Grant) { g.Entries[4].Names = manyRandom(257) }, false, ruleRandomMany},
		// Proves SPEC §8: a wildcard has an account.
		{"wildcard without account", func(g *Grant) { g.WildcardAccount = nil }, false, ruleWildcardNoAcct},
		// Proves SPEC §8: a grant without a wildcard has no wildcard account.
		{"account without wildcard", func(g *Grant) { g.Wildcard = ""; g.Entries = []Entry{g.Entries[1], g.Entries[3]} }, false, ruleWildcardAcctNone},
		// Proves SPEC §8: a wildcard's account is valid as an entry's is (name).
		{"wildcard account name", func(g *Grant) { g.WildcardAccount.Name = "Carol" }, false, ruleAccountName},
		// Proves SPEC §8: a wildcard's account is valid as an entry's is (number 0).
		{"wildcard account uid 0", func(g *Grant) { g.WildcardAccount.UID = 0 }, false, ruleAccountUID},
		// Proves SPEC §8: a wildcard's account is valid as an entry's is (number 65534).
		{"wildcard account uid 65534", func(g *Grant) { g.WildcardAccount.UID = 65534 }, false, ruleAccountUID},
		// Proves SPEC §8: a fixed entry has no account of its own.
		{"fixed with account", func(g *Grant) { g.Entries[0].Account = &Account{Name: "alice", UID: 1000} }, false, ruleFixedAccount},
		// Proves SPEC §8: a port block starts at 1024 or above (0 is refused).
		{"random first port 0", func(g *Grant) { g.Entries[4].FirstPort = 0 }, false, ruleRandomPorts},
		// Proves SPEC §8: a port block ends at 65535 or below.
		{"random last port 65536", func(g *Grant) { g.Entries[4].LastPort = 65536 }, false, ruleRandomPorts},
		// Proves SPEC §8: a port block is not upside down.
		{"random first above last", func(g *Grant) { g.Entries[4].FirstPort, g.Entries[4].LastPort = 20010, 20000 }, false, ruleRandomPorts},
		// Proves SPEC §10: the random entry has no mode.
		{"random with mode", func(g *Grant) { g.Entries[4].Mode = ModeOpen }, false, ruleRandomExtra},
		// Proves SPEC §10: the random entry has no name.
		{"random with name", func(g *Grant) { g.Entries[4].Name = "x.w.example.test" }, false, ruleRandomExtra},
		// Proves SPEC §10: the random entry has no port.
		{"random with port", func(g *Grant) { g.Entries[4].Port = 80 }, false, ruleRandomExtra},
		// Proves SPEC §10: the random entry has no account.
		{"random with account", func(g *Grant) { g.Entries[4].Account = &Account{Name: "a", UID: 5} }, false, ruleRandomExtra},
		// Proves SPEC §10: the random entry has no generation.
		{"random with generation", func(g *Grant) { g.Entries[4].Generation = 1 }, false, ruleRandomExtra},
		// Proves SPEC §10: no name appears twice, across a fixed entry and the random list.
		{"fixed and random share a name", func(g *Grant) { g.Entries[0].Name = rname1 + ".w.example.test" }, false, ruleNamesDup},
		// Proves SPEC §10: no name appears twice, across two static entries.
		{"static twice", func(g *Grant) {
			g.Entries = []Entry{g.Entries[1], g.Entries[3], g.Entries[4]}
			g.Entries[1].Name = g.Entries[0].Name
		}, false, ruleNamesDup},
		// Proves SPEC §10: static and fixed entries are in ascending order of name.
		{"entries out of order", func(g *Grant) { g.Entries[1], g.Entries[3] = g.Entries[3], g.Entries[1] }, false, ruleOrder},
		// Proves SPEC §10: the random entry comes after every static entry.
		{"random before static", func(g *Grant) { g.Entries[3], g.Entries[4] = g.Entries[4], g.Entries[3] }, false, ruleRandomLast},
		// Proves SPEC §10: an entry of another kind is invalid.
		{"unknown kind", func(g *Grant) { g.Entries[1].Kind = "weird" }, false, ruleKind},
		// Proves SPEC §10: an entry with no kind is invalid.
		{"empty kind", func(g *Grant) { g.Entries[1].Kind = "" }, false, ruleKind},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			g := validGrant(t)
			r.mutate(g)
			wantRefusal(t, g.Validate(), r.format, r.rule)
			// A refused grant is not written either.
			if p, err := g.Marshal(); err == nil || p != nil {
				t.Fatalf("Marshal wrote an invalid grant")
			}
		})
	}
}

// Proves SPEC §10: a grant's validation never panics on a missing value.
func TestGrantNil(t *testing.T) {
	var g *Grant
	wantRefusal(t, g.Validate(), false, ruleNil)
	if !g.Zone().IsZero() {
		t.Fatal("zone of nil grant")
	}
}

// Proves SPEC §10: random names may follow static names of the same zone, equal
// neighbours among static names are refused only as duplicates.
func TestGrantNamesOnlyRandom(t *testing.T) {
	g := validGrant(t)
	g.Entries = g.Entries[4:]
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §10: the zone is the tunnel without its first label.
func TestGrantZone(t *testing.T) {
	g := validGrant(t)
	if got := g.Zone().String(); got != "example.test" {
		t.Fatalf("zone %q", got)
	}
	g.Tunnel = "tunnel.a.example.test"
	if got := g.Zone().String(); got != "a.example.test" {
		t.Fatalf("zone %q", got)
	}
	// Proves SPEC §10: the zone of a grant with an invalid tunnel is the zero name.
	for _, bad := range []string{"", "tunnel", "www.example.test", "tunnel.Example.test"} {
		g.Tunnel = bad
		if !g.Zone().IsZero() {
			t.Fatalf("zone of %q is %q", bad, g.Zone())
		}
	}
}

func TestGrantSpelling(t *testing.T) {
	g := validGrant(t)
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	nilEntries := validGrant(t)
	nilEntries.Entries = nil
	null := canonical(nilEntries)
	if !strings.Contains(string(null), `"entries":null`) {
		t.Fatalf("setup: %s", null)
	}
	for name, in := range spellingVariants(p, "tunnel", null) {
		t.Run(name, func(t *testing.T) {
			// Proves SPEC §10: a payload not in the one spelling is refused.
			_, err := ParseGrant(in)
			checkRefused(t, name, err, variantWant(name, in, MaxGrant), in)
		})
	}
	// Proves SPEC §10: a missing entries list is refused like null.
	missing := []byte(strings.Replace(string(null), `,"entries":null`, "", 1))
	if _, err := ParseGrant(missing); err == nil {
		t.Fatal("accepted a grant without entries")
	}
	// Proves SPEC §10: a string written with a unicode escape is refused.
	esc := strings.Replace(string(p), `"alpha"`, `"alph`+backslashU("0061")+`"`, 1)
	_, err = ParseGrant([]byte(esc))
	checkRefused(t, "escape in value", err, ErrSpelling, []byte(esc))
	// Proves SPEC §10: a number that overflows its field is a spelling error.
	big := strings.Replace(string(p), `"serial":7`, `"serial":99999999999999999999`, 1)
	_, err = ParseGrant([]byte(big))
	checkRefused(t, "overflow", err, ErrSpelling, []byte(big))
}

// Proves SPEC §10: a payload that parses but breaks a rule reports the rule, before the spelling check.
func TestGrantParseReportsRule(t *testing.T) {
	g := validGrant(t)
	g.Serial = 0
	in := canonical(g)
	_, err := ParseGrant(in)
	wantRefusal(t, err, false, ruleSerial)
	g = validGrant(t)
	g.Format = NewestFormat + 1
	_, err = ParseGrant(canonical(g))
	wantRefusal(t, err, true, "")
}

// Proves SPEC §10: a payload over the limit is refused as too large before anything else.
func TestGrantSize(t *testing.T) {
	in := bytes.Repeat([]byte("x"), MaxGrant+1)
	_, err := ParseGrant(in)
	checkRefused(t, "size", err, ErrSize, in)
	// at the limit, the size check passes and the spelling check refuses
	_, err = ParseGrant(in[:MaxGrant])
	checkRefused(t, "at limit", err, ErrSpelling, in)

	g := validGrant(t)
	g.Wildcard, g.WildcardAccount = "", nil
	g.Entries = nil
	for i := 0; i < 4000; i++ {
		g.Entries = append(g.Entries, Entry{Kind: KindStatic, Name: fmt.Sprintf("s%05d.example.test", i), Mode: ModeOpen, Port: 80})
	}
	// Proves SPEC §8 ("The most names a machine holds"): Marshal refuses
	// more than MaxNames names, so no valid grant reaches MaxGrant.
	if _, err := g.Marshal(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Marshal: %v", err)
	}
	g.Entries = g.Entries[:MaxNames]
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseGrant(p); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §10: a grant or statement is known by the SHA-256 of its payload as 43 base64url characters.
func TestHash(t *testing.T) {
	p := []byte("some payload")
	sum := sha256.Sum256(p)
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if got := Hash(p); got != want || len(got) != 43 {
		t.Fatalf("hash %q", got)
	}
	if Hash([]byte("another payload")) == Hash(p) {
		t.Fatal("different payloads, same hash")
	}
	if raw, ok := signed.DecodeText(Hash(nil)); !ok || len(raw) != 32 {
		t.Fatal("hash of nothing is not 32 bytes of text")
	}
}
