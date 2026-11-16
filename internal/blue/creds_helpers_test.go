package blue

import (
	"crypto/rand"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// The tests' admin: the keys and links a test makes are listed in the grants
// the fixture sends, made by the functions the admin calls (key.NewSecret,
// key.NewID, link.NewToken, link.NewID), as the admin lists them (SPEC §6,
// "Proposed for phase N"). Blue itself makes none.

// fixtureCreds are the credentials the fixture lists, by name, and the
// entries it last sent.
type fixtureCreds struct {
	mu      sync.Mutex
	entries []grant.Entry
	keys    map[string][]grant.Key
	links   map[string][]grant.Link
}

// keyMade is a key the test made: its identifier, the key, and its expiry
// (the zero time for none).
type keyMade struct {
	ID      string
	Key     string
	Expires time.Time
}

// linkMade is a link the test made: its identifier, the link, and its
// expiry.
type linkMade struct {
	ID      string
	URL     string
	Expires time.Time
}

// mintKey makes a key as the admin does: its secret and its listing.
func mintKey(t testing.TB, expires int64, payload string) (grant.Key, string) {
	t.Helper()
	sec, err := key.NewSecret(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := key.NewID(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return grant.Key{ID: id, Hash: sec.Hash().Text(), Expires: expires, Payload: payload}, sec.Reveal()
}

// mintLink makes a link as the admin does, first listed by the grant of
// serial since, made at made with the options o: its token and its listing.
func mintLink(t testing.TB, since, made int64, o link.Options) (grant.Link, string) {
	t.Helper()
	o = o.Filled()
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	tok, err := link.NewToken(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := link.NewID(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return grant.Link{
		ID: string(id), Hash: tok.Hash().Text(), Since: since, Expires: made + int64(o.TTL/time.Second),
		Uses: o.Uses, Session: int64(o.Session / time.Second), Idle: int64(o.Idle / time.Second), Payload: o.Payload,
	}, tok.Reveal()
}

// withCreds is entries with the credentials the fixture lists for each.
func (c *fixtureCreds) withCreds(entries []grant.Entry) []grant.Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = append([]grant.Entry(nil), entries...)
	out := append([]grant.Entry(nil), entries...)
	for i := range out {
		e := &out[i]
		if e.Mode.HasKey() && e.Keys == nil && len(c.keys[e.Name]) > 0 {
			e.Keys = slices.Clone(c.keys[e.Name])
		}
		if e.Mode.HasLink() && e.Links == nil && len(c.links[e.Name]) > 0 {
			e.Links = slices.Clone(c.links[e.Name])
		}
	}
	return out
}

// listsCreds reports whether any of entries lists a credential.
func listsCreds(entries []grant.Entry) bool {
	for _, e := range entries {
		if len(e.Keys) > 0 || len(e.Links) > 0 {
			return true
		}
	}
	return false
}

// blueTime is blue's time: the later of its clock and its time floor.
func (f *fixture) blueTime() time.Time {
	return f.blue.impl.timeNow()
}

// resend sends the entries last sent again, with the credentials listed now,
// in a new grant, and waits until blue has accepted it.
func (f *fixture) resend() {
	f.t.Helper()
	f.creds.mu.Lock()
	es := append([]grant.Entry(nil), f.creds.entries...)
	f.creds.mu.Unlock()
	f.sendGrant(es...)
	f.waitAccepted()
}

// waitAccepted waits until blue has accepted the grant last sent.
func (f *fixture) waitAccepted() {
	f.t.Helper()
	testutil.Eventually(f.t, within, "the grant accepted", func() bool { return f.blue.Status().Grant.Serial == f.serial })
}

// makeLink makes a link of host with o, lists it in a new grant and waits
// until blue has taken it up; it returns the link and its token.
func (f *fixture) makeLink(t *testing.T, host string, o link.Options) (linkMade, string) {
	t.Helper()
	now := f.blueTime().Unix()
	l, tok := mintLink(t, f.serial+1, now, o)
	f.creds.mu.Lock()
	if f.creds.links == nil {
		f.creds.links = map[string][]grant.Link{}
	}
	f.creds.links[host] = append(f.creds.links[host], l)
	slices.SortFunc(f.creds.links[host], func(a, b grant.Link) int { return strings.Compare(a.ID, b.ID) })
	f.creds.mu.Unlock()
	f.resend()
	return linkMade{ID: l.ID, URL: "https://" + host + link.Path + "?t=" + tok, Expires: time.Unix(l.Expires, 0)}, tok
}

// makeKey makes a key of host living ttl (0 for no expiry) with payload,
// lists it in a new grant and waits until blue has taken it up.
func (f *fixture) makeKey(t *testing.T, host string, ttl time.Duration, payload string) keyMade {
	t.Helper()
	var expires int64
	if ttl > 0 {
		expires = f.blueTime().Add(ttl).Unix()
	}
	k, sec := mintKey(t, expires, payload)
	f.creds.mu.Lock()
	if f.creds.keys == nil {
		f.creds.keys = map[string][]grant.Key{}
	}
	f.creds.keys[host] = append(f.creds.keys[host], k)
	slices.SortFunc(f.creds.keys[host], func(a, b grant.Key) int { return strings.Compare(a.ID, b.ID) })
	f.creds.mu.Unlock()
	f.resend()
	m := keyMade{ID: k.ID, Key: sec}
	if expires != 0 {
		m.Expires = time.Unix(expires, 0)
	}
	return m
}

// dropLink takes the link id of host out of the listing and sends a new
// grant without it, as the admin's revocation does.
func (f *fixture) dropLink(host, id string) {
	f.t.Helper()
	f.creds.mu.Lock()
	f.creds.links[host] = slices.DeleteFunc(f.creds.links[host], func(l grant.Link) bool { return l.ID == id })
	f.creds.mu.Unlock()
	f.resend()
}

// dropLinks takes every link of host out of the listing and sends a new
// grant without them.
func (f *fixture) dropLinks(host string) {
	f.t.Helper()
	f.forgetLinks(host)
	f.resend()
}

// forgetLinks takes every link of host out of the listing, for the next
// grant sent, as the admin's close does.
func (f *fixture) forgetLinks(host string) {
	f.creds.mu.Lock()
	delete(f.creds.links, host)
	f.creds.mu.Unlock()
}

// forgetKeys takes every key of host out of the listing, for the next grant
// sent.
func (f *fixture) forgetKeys(host string) {
	f.creds.mu.Lock()
	delete(f.creds.keys, host)
	f.creds.mu.Unlock()
}

// dropKey takes the key id of host out of the listing and sends a new grant
// without it.
func (f *fixture) dropKey(host, id string) {
	f.t.Helper()
	f.creds.mu.Lock()
	f.creds.keys[host] = slices.DeleteFunc(f.creds.keys[host], func(k grant.Key) bool { return k.ID == id })
	f.creds.mu.Unlock()
	f.resend()
}
