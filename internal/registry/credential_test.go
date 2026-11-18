package registry

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

// credID is a credential identifier made of one hex digit repeated.
func credID(d byte) string { return strings.Repeat(string(d), 32) }

func credKey(t *testing.T, name string, id string) Credential {
	return Credential{ID: id, Name: name, Kind: CredentialKey, Hash: hash(t), Made: 100}
}

func credLink(t *testing.T, name string, id string) Credential {
	return Credential{ID: id, Name: name, Kind: CredentialLink, Hash: hash(t), Made: 100, Expires: 200, Uses: 1, Session: 60, Idle: 60}
}

// credReg is a registry with one red, two machines and, on blue1, active
// portals k.example.test (restricted, with a route), l.example.test
// (restricted), lk.example.test (restricted, with a route) and
// o.example.test (open), and a pending restricted portal p.example.test.
func credReg(t *testing.T) *Registry {
	t.Helper()
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	route := &grant.Route{Path: "/", Methods: []string{"GET"}}
	for i, o := range []struct {
		name string
		opts NameOptions
	}{
		{"k.example.test", NameOptions{Access: grant.AccessRestricted, Route: route}},
		{"l.example.test", NameOptions{Access: grant.AccessRestricted}},
		{"lk.example.test", NameOptions{Access: grant.AccessRestricted, Route: route}},
		{"o.example.test", NameOptions{Access: grant.AccessOpen}},
		{"p.example.test", NameOptions{Access: grant.AccessRestricted, Route: route}},
	} {
		o.opts.Port = 8080 + i
		if o.opts.Access == grant.AccessOpen {
			o.opts.Port = 9090
		}
		if err := r.AddNameWith(o.name, "blue1", o.opts, 10); err != nil {
			t.Fatalf("%s: %v", o.name, err)
		}
		if o.name != "p.example.test" {
			if err := r.ActivateName(o.name, 11); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := r.AddNameWith("m.example.test", "blue2", NameOptions{Access: grant.AccessRestricted, Port: 7000}, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName("m.example.test", 11); err != nil {
		t.Fatal(err)
	}
	return r
}

// Proves SPEC §6 ("Proposed for phase O"): a credential's own values are checked before it is kept: an identifier of 32 lower-case hex digits, a hash of 32 bytes, a time made, a key's expiry of 0 or after it was made and no payload (O-14), minted or not (O-6), and a link's payload of the rule, expiry after it was made and at most seven days after, 1 to 10 uses, a session of up to seven days, an idle time up to the session, no since yet and never minted.
func TestCheckCredential(t *testing.T) {
	good := func(k CredentialKind) Credential {
		c := Credential{ID: credID('a'), Name: "k.example.test", Kind: k, Hash: hash(t), Made: 100}
		if k == CredentialLink {
			c.Expires, c.Uses, c.Session, c.Idle = 100+grant.CredentialWindow, grant.MaxLinkUses, grant.MaxLinkSession, grant.MaxLinkSession
		}
		return c
	}
	for _, c := range []struct {
		what string
		mut  func(c *Credential)
		kind CredentialKind
		ok   bool
	}{
		{"a good key", func(*Credential) {}, CredentialKey, true},
		{"a good link at every bound", func(*Credential) {}, CredentialLink, true},
		{"a key that expires", func(c *Credential) { c.Expires = 101 }, CredentialKey, true},
		{"a minted key", func(c *Credential) { c.Minted = true }, CredentialKey, true},
		{"a payload of 128 bytes", func(c *Credential) { c.Payload = strings.Repeat("p", 128) }, CredentialLink, true},
		{"a key with a payload", func(c *Credential) { c.Payload = "p" }, CredentialKey, false},
		{"a minted link", func(c *Credential) { c.Minted = true }, CredentialLink, false},
		{"an identifier of 31 digits", func(c *Credential) { c.ID = c.ID[1:] }, CredentialKey, false},
		{"an identifier in upper case", func(c *Credential) { c.ID = strings.ToUpper(credID('a')) }, CredentialKey, false},
		{"a hash of 31 bytes", func(c *Credential) { c.Hash = c.Hash[:42] }, CredentialKey, false},
		{"a hash that is not base64url", func(c *Credential) { c.Hash = strings.Repeat("+", 43) }, CredentialKey, false},
		{"no time made", func(c *Credential) { c.Made = 0 }, CredentialKey, false},
		{"a payload of 129 bytes", func(c *Credential) { c.Payload = strings.Repeat("p", 129) }, CredentialLink, false},
		{"a payload ending with a space", func(c *Credential) { c.Payload = "p " }, CredentialLink, false},
		{"a payload with a control byte", func(c *Credential) { c.Payload = "p\n" }, CredentialLink, false},
		{"a key that expires when made", func(c *Credential) { c.Expires = 100 }, CredentialKey, false},
		{"a key with uses", func(c *Credential) { c.Uses = 1 }, CredentialKey, false},
		{"a key with a since", func(c *Credential) { c.Since = 1 }, CredentialKey, false},
		{"a link past the window", func(c *Credential) { c.Expires++ }, CredentialLink, false},
		{"a link that expires when made", func(c *Credential) { c.Expires = 100 }, CredentialLink, false},
		{"a link of 11 uses", func(c *Credential) { c.Uses = 11 }, CredentialLink, false},
		{"a link of no uses", func(c *Credential) { c.Uses = 0 }, CredentialLink, false},
		{"a session too long", func(c *Credential) { c.Session++; c.Idle = 1 }, CredentialLink, false},
		{"an idle longer than the session", func(c *Credential) { c.Session = 60; c.Idle = 61 }, CredentialLink, false},
		{"a link with a since", func(c *Credential) { c.Since = 1 }, CredentialLink, false},
		{"another kind", func(c *Credential) { c.Kind = "token" }, CredentialKey, false},
	} {
		v := good(c.kind)
		c.mut(&v)
		err := CheckCredential(v)
		if c.ok != (err == nil) || err != nil && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", c.what, err)
		}
		if err != nil && (strings.Contains(err.Error(), v.ID) || strings.Contains(err.Error(), v.Hash)) {
			t.Errorf("%s: the error repeats the input", c.what)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a credential is kept only for an active restricted portal (O-9), a link while the portal holds fewer than 16 links, a key with no smaller number for one portal (O-11), and with an identifier and a hash that are new; the same key again is refused naming the identifier it has (O-12); each refusal changes nothing, and a credential kept makes the gateway pending.
func TestAddCredentialRules(t *testing.T) {
	r := credReg(t)
	clearPending(t, r, "red1")
	for _, c := range []struct {
		what string
		c    Credential
		want error
	}{
		{"no such portal", credKey(t, "nosuch.example.test", credID('1')), ErrNotFound},
		{"a key of an open portal", credKey(t, "o.example.test", credID('1')), ErrInvalid},
		{"a link of an open portal", credLink(t, "o.example.test", credID('1')), ErrInvalid},
		{"a pending portal", credKey(t, "p.example.test", credID('1')), ErrInvalid},
	} {
		if err := r.AddCredential(c.c); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	if pending(t, r, "red1") {
		t.Fatal("a refusal made the gateway pending")
	}
	first := credKey(t, "lk.example.test", credID('1'))
	if err := r.AddCredential(first); err != nil {
		t.Fatal(err)
	}
	if !pending(t, r, "red1") {
		t.Fatal("a new key did not make the gateway pending")
	}
	if err := r.AddCredential(credLink(t, "lk.example.test", credID('2'))); err != nil {
		t.Fatal(err)
	}
	again := credKey(t, "k.example.test", credID('1'))
	if err := r.AddCredential(again); !errors.Is(err, ErrExists) {
		t.Fatalf("the same identifier: %v", err)
	}
	again = credKey(t, "k.example.test", credID('3'))
	again.Hash = first.Hash
	err := r.AddCredential(again)
	var taken *KeyTaken
	if !errors.Is(err, ErrExists) || !errors.As(err, &taken) || taken.ID != first.ID || taken.Name != first.Name {
		t.Fatalf("the same key again: %v %+v", err, taken)
	}
	if strings.Contains(err.Error(), first.ID) || strings.Contains(err.Error(), first.Hash) {
		t.Fatal("the refusal's text repeats the identifier or the hash")
	}
	// A link whose hash is a key's is refused too, but names nothing.
	sameHash := credLink(t, "l.example.test", credID('4'))
	sameHash.Hash = first.Hash
	if err := r.AddCredential(sameHash); !errors.Is(err, ErrExists) || errors.As(err, &taken) {
		t.Fatalf("a link with a key's hash: %v", err)
	}
	// Seventeen keys of one portal are taken: no smaller number for one
	// portal than for the machine (O-11).
	for i := 0; i < 17; i++ {
		if err := r.AddCredential(credKey(t, "k.example.test", fmt.Sprintf("%032x", 0x1000+i))); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < grant.MaxLinksPerPortal; i++ {
		if err := r.AddCredential(credLink(t, "l.example.test", fmt.Sprintf("%032x", 0x3000+i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.AddCredential(credLink(t, "l.example.test", fmt.Sprintf("%032x", 0x4000))); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "16 links") {
		t.Fatalf("a 17th link: %v", err)
	}
	cs, err := r.Credentials("blue1")
	if err != nil || len(cs) != 35 {
		t.Fatalf("%d %v", len(cs), err)
	}
	// Ascending by portal, then kind, then identifier.
	for i := 1; i < len(cs); i++ {
		a, b := cs[i-1], cs[i]
		if a.Name > b.Name || a.Name == b.Name && (a.Kind > b.Kind || a.Kind == b.Kind && a.ID >= b.ID) {
			t.Fatalf("out of order: %+v then %+v", a, b)
		}
	}
	if got, err := r.PortalCredentials("lk.example.test", CredentialKey); err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], first) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := r.Credentials("nosuch"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a machine's portals hold at most 2,000 keys, all on one portal if so, and apart from them at most 300 links (O-11); the 2,001st key and the 301st link are refused, and another machine's are still taken.
func TestCredentialPool(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	for i := 0; i < 19; i++ {
		name := fmt.Sprintf("k%d.example.test", i)
		if err := r.AddNameWith(name, "blue1", NameOptions{Access: grant.AccessRestricted, Port: 8000 + i}, 10); err != nil {
			t.Fatal(err)
		}
		if err := r.ActivateName(name, 11); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.AddNameWith("m.example.test", "blue2", NameOptions{Access: grant.AccessRestricted, Port: 7000}, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName("m.example.test", 11); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < grant.MaxLinks; i++ {
		if err := r.AddCredential(credLink(t, fmt.Sprintf("k%d.example.test", i/16), fmt.Sprintf("%032x", i))); err != nil {
			t.Fatalf("link %d: %v", i, err)
		}
	}
	if err := r.AddCredential(credLink(t, "k18.example.test", fmt.Sprintf("%032x", 1000))); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "300 links") {
		t.Fatalf("the 301st link: %v", err)
	}
	for i := 0; i < grant.MaxKeys; i++ {
		if err := r.AddCredential(credKey(t, "k0.example.test", fmt.Sprintf("%032x", 10_000+i))); err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
	}
	if err := r.AddCredential(credKey(t, "k18.example.test", fmt.Sprintf("%032x", 1001))); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "2000 keys") {
		t.Fatalf("the 2,001st key: %v", err)
	}
	if err := r.AddCredential(credKey(t, "m.example.test", fmt.Sprintf("%032x", 1002))); err != nil {
		t.Fatalf("another machine's key: %v", err)
	}
	if err := r.AddCredential(credLink(t, "m.example.test", fmt.Sprintf("%032x", 1003))); err != nil {
		t.Fatalf("another machine's link: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a portal's credentials go with it: when it is closed, when its wildcard is, and when its machine is removed; another portal's stay.
func TestCredentialsGoWithTheirPortal(t *testing.T) {
	r := credReg(t)
	for _, c := range []Credential{credKey(t, "k.example.test", credID('1')), credLink(t, "l.example.test", credID('2')), credLink(t, "m.example.test", credID('3'))} {
		if err := r.AddCredential(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.RemoveName("k.example.test", 20); err != nil {
		t.Fatal(err)
	}
	if cs, _ := r.Credentials("blue1"); len(cs) != 1 || cs[0].ID != credID('2') {
		t.Fatalf("%+v", cs)
	}
	if err := r.RemoveBlue("blue1", 21); err != nil {
		t.Fatal(err)
	}
	if cs, _ := r.Credentials("blue2"); len(cs) != 1 || cs[0].ID != credID('3') {
		t.Fatalf("%+v", cs)
	}
	// Under a wildcard: removing the wildcard removes the portal and its keys.
	w := wildReg(t)
	if err := w.AddWildcard(wName, "blue1", 10); err != nil {
		t.Fatal(err)
	}
	if err := w.ActivateName(wName, 11); err != nil {
		t.Fatal(err)
	}
	if err := w.AddFixedWith("x.apps.example.test", NameOptions{Access: grant.AccessRestricted, Port: 8000, Route: &grant.Route{Path: "/", Methods: []string{"GET"}}}, 12); err != nil {
		t.Fatal(err)
	}
	if err := w.AddCredential(credKey(t, "x.apps.example.test", credID('4'))); err != nil {
		t.Fatal(err)
	}
	if err := w.RemoveName(wName, 13); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := w.do(false, func(tx *tx) error { return tx.row(`SELECT count(*) FROM credential`).Scan(&n) }); err != nil || n != 0 {
		t.Fatalf("%d %v", n, err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): RemoveCredentials removes the credentials named, or every one of a kind; an identifier that is not one of the portal's of that kind removes nothing; removing makes the gateway pending.
func TestRemoveCredentials(t *testing.T) {
	r := credReg(t)
	for _, c := range []Credential{credKey(t, "lk.example.test", credID('1')), credKey(t, "lk.example.test", credID('2')), credLink(t, "lk.example.test", credID('3'))} {
		if err := r.AddCredential(c); err != nil {
			t.Fatal(err)
		}
	}
	clearPending(t, r, "red1")
	for _, ids := range [][]string{{credID('3')}, {credID('1'), credID('9')}} {
		if _, err := r.RemoveCredentials("lk.example.test", CredentialKey, ids); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%v: %v", ids, err)
		}
	}
	if cs, _ := r.Credentials("blue1"); len(cs) != 3 || pending(t, r, "red1") {
		t.Fatalf("a refusal removed: %+v", cs)
	}
	if n, err := r.RemoveCredentials("lk.example.test", CredentialKey, []string{credID('2')}); err != nil || n != 1 || !pending(t, r, "red1") {
		t.Fatalf("%d %v", n, err)
	}
	clearPending(t, r, "red1")
	if n, err := r.RemoveCredentials("lk.example.test", CredentialLink, nil); err != nil || n != 1 || !pending(t, r, "red1") {
		t.Fatalf("%d %v", n, err)
	}
	if cs, _ := r.Credentials("blue1"); len(cs) != 1 || cs[0].ID != credID('1') {
		t.Fatalf("%+v", cs)
	}
	if _, err := r.RemoveCredentials("nosuch.example.test", CredentialKey, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): recording a signed grant gives each link it lists that has no since, or one above the grant's serial, the grant's serial as its since, keeps a since already at or below it, and deletes what the signing pruned; another machine's credentials are not touched.
func TestRecordIssuedSettlesCredentials(t *testing.T) {
	r := credReg(t)
	for _, c := range []Credential{credLink(t, "l.example.test", credID('1')), credLink(t, "l.example.test", credID('2')),
		credLink(t, "l.example.test", credID('3')), credKey(t, "k.example.test", credID('4')), credLink(t, "m.example.test", credID('5'))} {
		if err := r.AddCredential(c); err != nil {
			t.Fatal(err)
		}
	}
	record := func(serial int64, links, pruned []string) {
		t.Helper()
		g := IssuedGrant{Blue: "blue1", Issued: iss(t, serial, 100, 1000), Links: links, Pruned: pruned}
		if err := r.RecordIssued("red1", 100, iss(t, serial, 100, 1000), []IssuedGrant{g}); err != nil {
			t.Fatal(err)
		}
	}
	since := func(blue string) map[string]int64 {
		out := map[string]int64{}
		cs, err := r.Credentials(blue)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cs {
			out[c.ID] = c.Since
		}
		return out
	}
	record(50, []string{credID('1'), credID('2'), credID('4'), credID('5')}, nil)
	if got := since("blue1"); got[credID('1')] != 50 || got[credID('2')] != 50 || got[credID('3')] != 0 || got[credID('4')] != 0 {
		t.Fatalf("%v", got)
	}
	if got := since("blue2"); got[credID('5')] != 0 {
		t.Fatalf("another machine's link: %v", got)
	}
	record(60, []string{credID('1'), credID('3')}, []string{credID('2'), credID('5')})
	if got := since("blue1"); got[credID('1')] != 50 || got[credID('3')] != 60 || len(got) != 3 {
		t.Fatalf("%v", got)
	}
	if got := since("blue2"); len(got) != 1 {
		t.Fatalf("another machine's link pruned: %v", got)
	}
	// After the clock is reset, a lower serial lowers since.
	record(40, []string{credID('1'), credID('3')}, nil)
	if got := since("blue1"); got[credID('1')] != 40 || got[credID('3')] != 40 {
		t.Fatalf("%v", got)
	}
}
