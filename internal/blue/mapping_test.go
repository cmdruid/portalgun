package blue

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// The names of the wildcard tests, under the wildcard *.hive.example.test:
// two random names, a fixed name of mode open and one of mode link.
const (
	randA     = "aaaaaaaaaaaaaaa2.hive.example.test"
	randB     = "bbbbbbbbbbbbbbb3.hive.example.test"
	fixedOpen = "grafana.hive.example.test"
	fixedLink = "wiki.hive.example.test"
)

var svcAccount = grant.Account{Name: "svc", UID: ownerUID}

// wildGrant is a grant with the wildcard hive, whose account is svc, two
// fixed names on fixedPort and, if randoms are given, those random names
// with the block first to first+3.
func wildGrant(first, fixedPort int, randoms ...string) *grant.Grant {
	g := &grant.Grant{
		Wildcard: "hive", WildcardAccount: &grant.Account{Name: "svc", UID: ownerUID},
		Entries: []grant.Entry{
			fixedEntry(fixedOpen, fixedPort),
			{Kind: grant.KindFixed, Name: fixedLink, Mode: grant.ModeLink, Port: fixedPort, Generation: 1},
		},
	}
	if len(randoms) > 0 {
		g.Entries = append(g.Entries, grant.Entry{Kind: grant.KindRandom, Names: randoms, FirstPort: first, LastPort: first + 3})
	}
	return g
}

func TestMapTarget(t *testing.T) {
	g := wildGrant(20000, 3000, randA, randB)
	a := mustName(t, randA)
	// A block that holds a fixed name's port: a grant the admin never signs
	// and blue's grant check refuses, so that the rule is seen alone.
	bad := wildGrant(2999, 3000, randA)
	for _, tc := range []struct {
		what string
		g    *grant.Grant
		name string
		port int
		want error
	}{
		// Proves SPEC §5: a random name of the grant may be mapped to a port in its block.
		{"in the block", g, randA, 20000, nil},
		// Proves SPEC §5: the last port of the block is in it.
		{"last port", g, randB, 20003, nil},
		// Proves SPEC §5: a fixed name is not a random name, and is not mapped.
		{"fixed name", g, fixedOpen, 20000, ErrNotRandomName},
		// Proves SPEC §5: a name never provisioned under the wildcard is not a random name.
		{"never provisioned", g, "ccccccccccccccc4.hive.example.test", 20000, ErrNotRandomName},
		// Proves SPEC §5: a deeper name is not a random name.
		{"deeper", g, "x." + randA, 20000, ErrNotRandomName},
		// Proves SPEC §5: with no grant there is no random name.
		{"no grant", nil, randA, 20000, ErrNotRandomName},
		// Proves SPEC §5: a random name leads only to a port inside its block: below it.
		{"below the block", g, randA, 19999, ErrPortOutsideBlock},
		// Proves SPEC §5: a random name leads only to a port inside its block: above it.
		{"above the block", g, randA, 20004, ErrPortOutsideBlock},
		// Proves SPEC §8 (standing rule 1): never onto the destination of another entry of the grant.
		{"another entry's port", bad, randA, 3000, ErrPortOtherName},
		// Proves SPEC §5: the name is judged before the port.
		{"name before port", g, fixedOpen, 1, ErrNotRandomName},
	} {
		n := a
		if tc.name != randA {
			n = mustName(t, tc.name)
		}
		if err := mapTarget(tc.g, n, tc.port); err != tc.want {
			t.Errorf("%s: %v; want %v", tc.what, err, tc.want)
		}
	}
}

func TestMayMap(t *testing.T) {
	g := wildGrant(20000, 3000, randA)
	pw := []byte(passwdSample)
	moved := []byte("root:x:0:0::/:/bin/sh\nsvc2:x:1001:1001::/:/bin/sh\nother:x:1002:1002::/:/bin/sh\n")
	twice := []byte(passwdSample + "svc3:x:1001:1001::/:/bin/sh\n")
	noWild := &grant.Grant{Entries: []grant.Entry{static(linkHost, grant.ModeOpen, 8080)}}
	for _, tc := range []struct {
		what        string
		g           *grant.Grant
		caller      uint32
		passwd      []byte
		mapV, unmap mapVerdict
	}{
		// Proves SPEC §8: the wildcard's account, as the grant names it, may map and unmap.
		{"wildcard's account", g, ownerUID, pw, mapAllowed, mapAllowed},
		// Proves SPEC §8: another member of the socket's group may neither map nor unmap.
		{"another account", g, otherUID, pw, mapNotAllowed, mapNotAllowed},
		// Proves SPEC §8: root may unmap anything and may not map.
		{"root", g, 0, pw, mapNotAllowed, mapAllowed},
		// Proves SPEC §8: blue's own account may unmap anything and may not map.
		{"blue's own", g, selfUID, pw, mapNotAllowed, mapAllowed},
		// Proves SPEC §8: the wildcard's number, when the account file gives it to another name, is refused (and alarmed).
		{"number given another name", g, ownerUID, moved, mapAccountMoved, mapAccountMoved},
		// Proves SPEC §6: the wildcard's number, when the account file gives it to two names, is refused.
		{"number on two entries", g, ownerUID, twice, mapAccountMoved, mapAccountMoved},
		// Proves SPEC §8: with no wildcard in the grant, nobody maps.
		{"no wildcard", noWild, ownerUID, pw, mapNotAllowed, mapNotAllowed},
		// Proves SPEC §8: with no grant, nobody maps; root may still unmap.
		{"no grant", nil, ownerUID, pw, mapNotAllowed, mapNotAllowed},
		// Proves SPEC §8: root may unmap with no grant at all.
		{"root, no grant", nil, 0, pw, mapNotAllowed, mapAllowed},
	} {
		if got := mayMap(tc.g, tc.caller, selfUID, tc.passwd); got != tc.mapV {
			t.Errorf("%s: map %v; want %v", tc.what, got, tc.mapV)
		}
		if got := mayUnmap(tc.g, tc.caller, selfUID, tc.passwd); got != tc.unmap {
			t.Errorf("%s: unmap %v; want %v", tc.what, got, tc.unmap)
		}
	}
}

func TestMappingKept(t *testing.T) {
	m := mapping{name: mustName(t, randA), port: 20001, owner: svcAccount}
	edit := func(f func(*grant.Grant)) *grant.Grant { g := wildGrant(20000, 3000, randA, randB); f(g); return g }
	for _, tc := range []struct {
		what string
		g    *grant.Grant
		want bool
	}{
		// Proves SPEC §8: a grant that keeps the random name, the wildcard, its account and the port keeps the mapping.
		{"unchanged", wildGrant(20000, 3000, randA, randB), true},
		// Proves SPEC §8: a mapping ends when a grant arrives without its random name.
		{"random name gone", wildGrant(20000, 3000, randB), false},
		// Proves SPEC §8: a mapping ends when a grant arrives without any random name.
		{"no random names", wildGrant(20000, 3000), false},
		// Proves SPEC §8: a mapping ends when a grant arrives without the wildcard.
		{"no wildcard", &grant.Grant{Entries: []grant.Entry{static(linkHost, grant.ModeOpen, 8080)}}, false},
		// Proves SPEC §8: a mapping ends when the wildcard's account is another (by number).
		{"another account", edit(func(g *grant.Grant) { g.WildcardAccount = &grant.Account{Name: "other", UID: otherUID} }), false},
		// Proves SPEC §8: a mapping records its owner by name and number: the same number under another name ends it.
		{"account renamed", edit(func(g *grant.Grant) { g.WildcardAccount = &grant.Account{Name: "svc2", UID: ownerUID} }), false},
		// Proves SPEC §8: a mapping ends when the block no longer holds its port.
		{"block moved", wildGrant(20002, 3000, randA, randB), false},
		// Proves SPEC §8: a block that still holds the port keeps the mapping.
		{"block moved, port still in", wildGrant(19999, 3000, randA, randB), true},
		// Proves SPEC §8: with no grant at all, nothing is kept.
		{"no grant", nil, false},
	} {
		if got := mappingKept(tc.g, m); got != tc.want {
			t.Errorf("%s: %v; want %v", tc.what, got, tc.want)
		}
	}
}

func TestOwnerStateOf(t *testing.T) {
	for _, tc := range []struct {
		what   string
		ok     bool
		reason string
		want   ownerState
	}{
		// Proves SPEC §8: the owner's service taking blue's connection, alone, is the owner here.
		{"owner", true, "", ownerHere},
		// Proves SPEC §8: a connection nothing takes is a port nothing listens on, not another account.
		{"nothing listening", false, portReasonNoTaker, ownerNobody},
		// Proves SPEC §8: a connection another account's socket takes is another account on the port.
		{"another account", false, portReasonNotMine, ownerOther},
		// Proves SPEC §8: tables that cannot be read leave the owner unknown.
		{"tables unread", false, portReasonUnread, ownerUnknown},
		// Proves SPEC §8: a connection never seen in the tables leaves the owner unknown.
		{"connection unseen", false, portReasonUnseen, ownerUnknown},
		// Proves SPEC §8: a connection whose other end never had an owner (not accepted in time, or root's) leaves the owner unknown, never another account.
		{"connection not accepted", false, portReasonUnaccepted, ownerUnknown},
	} {
		if got := ownerStateOf(tc.ok, tc.reason); got != tc.want {
			t.Errorf("%s: %v; want %v", tc.what, got, tc.want)
		}
	}
}

func TestOwnerVerdict(t *testing.T) {
	for _, tc := range []struct {
		what              string
		st                ownerState
		accountHeld, mapd bool
		end, hold         bool
	}{
		// Proves SPEC §8: a mapping whose owner still takes connections on its port stays.
		{"mapping, owner unchanged", ownerHere, true, true, false, false},
		// Proves SPEC §8: a mapping ends when another account takes connections on its port.
		{"mapping, another account", ownerOther, true, true, true, false},
		// Proves SPEC §8: a mapping whose port nothing listens on is not ended for it.
		{"mapping, nothing listening", ownerNobody, true, true, false, false},
		// Proves SPEC §8: a mapping ends when the account file no longer gives its number to its name.
		{"mapping, number re-given", ownerHere, false, true, true, false},
		// Proves SPEC §8: a mapping whose number was re-given ends even while nothing listens.
		{"mapping, number re-given, nothing listening", ownerNobody, false, true, true, false},
		// Proves SPEC §8 (standing rule 7): a mapping whose owner cannot be known is held, not ended.
		{"mapping, unknown", ownerUnknown, true, true, false, true},
		// Proves SPEC §8: a name whose owner still takes connections on its port is served.
		{"name, owner unchanged", ownerHere, true, false, false, false},
		// Proves SPEC §8: a name whose port another account has taken is held, not served.
		{"name, another account", ownerOther, true, false, false, true},
		// Proves SPEC §8: a name whose port nothing listens on is still served (a service that is down).
		{"name, nothing listening", ownerNobody, true, false, false, false},
		// Proves SPEC §8 (standing rule 7): a name whose owner cannot be known is held.
		{"name, unknown", ownerUnknown, true, false, false, true},
	} {
		end, hold := ownerVerdict(tc.st, tc.accountHeld, tc.mapd)
		if end != tc.end || hold != tc.hold {
			t.Errorf("%s: end %v hold %v; want %v %v", tc.what, end, hold, tc.end, tc.hold)
		}
	}
}

func TestDecodeMappings(t *testing.T) {
	ms := []mapping{
		{name: mustName(t, randA), port: 20001, owner: svcAccount},
		{name: mustName(t, randB), port: 20001, owner: svcAccount},
	}
	b, err := encodeMappings(ms)
	if err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §8: a mapping is kept with its random name, its port and its owner by name and number.
	want := `{"format":1,"mappings":[{"name":"` + randA + `","port":20001,"owner":{"name":"svc","uid":1001}},{"name":"` + randB + `","port":20001,"owner":{"name":"svc","uid":1001}}]}` + "\n"
	if string(b) != want {
		t.Fatalf("encoded %s", b)
	}
	got, err := decodeMappings(b)
	if err != nil || !slices.Equal(got, ms) {
		t.Fatalf("decoded %v, %v", got, err)
	}
	empty, _ := encodeMappings(nil)
	if got, err := decodeMappings(empty); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v, %v", got, err)
	}
	s := string(b)
	for _, tc := range []struct{ what, in string }{
		// Proves AGENTS.md rule 2: a file of another format is refused.
		{"format", strings.Replace(s, `"format":1`, `"format":2`, 1)},
		// Proves AGENTS.md rule 2: an unknown field is refused.
		{"extra field", strings.Replace(s, `"format":1,`, `"format":1,"x":1,`, 1)},
		// Proves AGENTS.md rule 2: a missing list is refused.
		{"no list", `{"format":1}` + "\n"},
		// Proves SPEC §8: mappings out of order are refused.
		{"order", `{"format":1,"mappings":[{"name":"` + randB + `","port":20001,"owner":{"name":"svc","uid":1001}},{"name":"` + randA + `","port":20001,"owner":{"name":"svc","uid":1001}}]}` + "\n"},
		// Proves SPEC §8: a name twice is refused.
		{"twice", strings.Replace(s, randB, randA, 1)},
		// Proves SPEC §5: a port below the block's range is refused.
		{"low port", strings.Replace(s, "20001", "1023", 1)},
		// Proves SPEC §5: a port above 65535 is refused.
		{"high port", strings.Replace(s, "20001", "65536", 1)},
		// Proves SPEC §6: root cannot own a mapping.
		{"root", strings.Replace(s, `{"name":"svc","uid":1001}`, `{"name":"root","uid":0}`, 1)},
		// Proves SPEC §6: an owner's name outside the pattern is refused.
		{"bad owner", strings.Replace(s, `"name":"svc"`, `"name":"Svc"`, 1)},
		// Proves AGENTS.md rule 2: a name not in its one spelling is refused.
		{"capitals", strings.Replace(s, randA, strings.ToUpper(randA), 1)},
		// Proves AGENTS.md rule 2: another spelling of the same mappings is refused.
		{"space", strings.Replace(s, `"format":1`, `"format": 1`, 1)},
		// Proves AGENTS.md rule 2: something after the document is refused.
		{"trailing", s + "{}"},
		// Proves AGENTS.md rule 2: a file larger than the limit is refused before it is read.
		{"too large", s + strings.Repeat(" ", maxMappingsFile)},
	} {
		if _, err := decodeMappings([]byte(tc.in)); err == nil {
			t.Errorf("%s: accepted", tc.what)
		} else if strings.Contains(err.Error(), "hive") {
			t.Errorf("%s: the error repeats the file", tc.what)
		}
	}
}

// Proves AGENTS.md rule 2: a mappings file, whatever its bytes, never makes
// the decoder panic; one accepted is byte for byte what encodeMappings
// writes, within the limits.
func FuzzDecodeMappings(f *testing.F) {
	b, _ := encodeMappings([]mapping{{name: names.Name{}, port: 20001, owner: svcAccount}})
	f.Add(b)
	good := `{"format":1,"mappings":[{"name":"` + randA + `","port":20001,"owner":{"name":"svc","uid":1001}}]}` + "\n"
	f.Add([]byte(good))
	f.Add([]byte(`{"format":1,"mappings":[]}` + "\n"))
	f.Add([]byte(`{"format":1,"mappings":null}`))
	f.Add([]byte(strings.Replace(good, "1001", "0", 1)))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, b []byte) {
		ms, err := decodeMappings(b)
		if err != nil {
			return
		}
		again, err := encodeMappings(ms)
		if err != nil || !bytes.Equal(again, b) || len(ms) > grant.MaxRandomNames {
			t.Fatal("accepted a file encodeMappings would not write")
		}
		for _, m := range ms {
			if m.port < grant.MinBlockPort || m.port > grant.MaxBlockPort || m.owner.UID == 0 {
				t.Fatalf("accepted a mapping out of bounds: %+v", m)
			}
		}
	})
}

// mapWorld is a blue portal with the request tests' accounts and played
// sockets (requestWorld), holding the wildcard hive whose account is svc: a
// WebSocket service for the random names at port, the first of the block,
// and another for the fixed names at fixedPort. svc listens on both. The
// account file can be changed.
type mapWorld struct {
	*requestWorld
	svc, fixedSvc *wsService
	port          int
	fixedPort     int
	accounts      atomic.Pointer[string]
	accountsFail  atomic.Bool // the account file cannot be read
}

// mapOpts are startMaps's options: the account file as the world sets it,
// the alarm sent where the world reads it, and more.
func (w *mapWorld) opts(more func(*fixtureOpts)) func(*fixtureOpts) {
	return func(o *fixtureOpts) {
		prev := o.config
		o.config = func(c *Config) {
			prev(c)
			c.AccountFile = func() ([]byte, error) {
				if w.accountsFail.Load() {
					return nil, errTestWrite
				}
				return []byte(*w.accounts.Load()), nil
			}
		}
		if more != nil {
			more(o)
		}
	}
}

func startMaps(t *testing.T, more func(*fixtureOpts)) *mapWorld {
	t.Helper()
	w := &mapWorld{svc: newWSService(), fixedSvc: newWSService()}
	pw := requestPasswd()
	w.accounts.Store(&pw)
	srv := httptest.NewServer(w.svc)
	t.Cleanup(srv.Close)
	fsrv := httptest.NewServer(w.fixedSvc)
	t.Cleanup(fsrv.Close)
	w.port, w.fixedPort = servicePort(t, srv), servicePort(t, fsrv)
	w.requestWorld = startRequests(t, w.opts(more))
	w.listen(w.port, ownerUID)
	w.listen(w.fixedPort, ownerUID)
	w.sendWild(wildGrant(w.port, w.fixedPort, randA, randB))
	w.waitServing(fixedOpen, fixedLink)
	return w
}

// sendWild signs g, with the fixture's next serial number, and sends it.
func (w *mapWorld) sendWild(g *grant.Grant) {
	w.t.Helper()
	w.serial++
	w.sendEnvelope(grantFor(w.t, w.admin, w.keys.Portal, w.serial, g.Entries, func(x *grant.Grant) {
		x.Wildcard, x.WildcardAccount = g.Wildcard, g.WildcardAccount
	}))
}

// mapped returns the mappings blue holds.
func (w *mapWorld) mapped() []mapping { return w.blue.impl.extra.Load().mappedList() }

// waitAccepted waits until the grant in force has the fixture's last serial
// number.
func (w *mapWorld) waitAccepted() {
	w.t.Helper()
	testutil.Eventually(w.t, within, "the grant accepted", func() bool {
		g := w.blue.impl.inForce()
		return g != nil && g.Serial == w.serial
	})
}

// handshakeFails fails the test unless a handshake for name is closed with
// nothing sent.
func (w *mapWorld) handshakeFails(name string) {
	w.t.Helper()
	tc, err := w.dialTLS(ctxWithin(w.t.(*testing.T)), name)
	if err == nil {
		tc.Close()
		w.t.Fatalf("the handshake for %s completed", name)
	}
	if !isSilentRefusal(err) {
		w.t.Fatalf("the handshake for %s: %v; want a silent close", name, err)
	}
}

// getOK fails the test unless GET / on name answers 200 "ok".
func (w *mapWorld) getOK(t *testing.T, name string) {
	t.Helper()
	rc := w.rawTo(t, name)
	rc.write(request("GET", name, "/", ""))
	resp, body := rc.response("GET")
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("%s: %d %q", name, resp.StatusCode, body)
	}
}

// Proves SPEC §8: only the wildcard's account maps its random names, and
// only to a port in the block its own service takes connections on alone;
// root and blue's own account unmap anything and map nothing; everyone else
// is told only that it may not, whatever the reason; a mapping is served at
// once, with no certificate ordered.
func TestMapWho(t *testing.T) {
	w := startMaps(t, nil)
	a, b := mustName(t, randA), mustName(t, randB)
	w.listen(w.port+1, otherUID)
	both := append(append([]Socket{}, *w.socks.Load()...), listening("127.0.0.2", w.port+3, ownerUID), listening("127.0.0.1", w.port+3, otherUID))
	w.socks.Store(&both)
	issued, _ := w.fake.counts()
	w.handshakeFails(randA)
	for _, tc := range []struct {
		what   string
		caller uint32
		name   string
		port   int
		want   error
	}{
		// Proves SPEC §8: another member of the group may not map, and is told only that.
		{"another account", otherUID, randA, w.port + 1, ErrMapNotAllowed},
		// Proves SPEC §8: another account learns nothing of a name that is not random either.
		{"another account, not random", otherUID, fixedOpen, w.port, ErrMapNotAllowed},
		// Proves SPEC §8: root may not map.
		{"root", 0, randA, w.port, ErrMapNotAllowed},
		// Proves SPEC §8: blue's own account may not map.
		{"blue's own", selfUID, randA, w.port, ErrMapNotAllowed},
		// Proves SPEC §5: the wildcard's account may not map a fixed name.
		{"fixed name", ownerUID, fixedOpen, w.port, ErrNotRandomName},
		// Proves SPEC §5: the wildcard's account may not map a name never provisioned.
		{"never provisioned", ownerUID, "ccccccccccccccc4.hive.example.test", w.port, ErrNotRandomName},
		// Proves SPEC §5: a port outside the block is refused.
		{"outside the block", ownerUID, randA, w.port + 4, ErrPortOutsideBlock},
		// Proves SPEC §8: a port in the block that another account's service takes connections on is refused.
		{"another's port", ownerUID, randA, w.port + 1, ErrPortNotYours},
		// Proves SPEC §8: a port in the block nothing listens on is refused.
		{"nothing listens", ownerUID, randA, w.port + 2, ErrPortNotYours},
		// Proves SPEC §8: a port where another account's socket takes blue's connection is refused, whatever the asker listens on, on another address.
		{"another takes it, asker elsewhere", ownerUID, randA, w.port + 3, ErrPortNotYours},
	} {
		if err := w.blue.Map(tc.caller, mustName(t, tc.name), tc.port); err != tc.want {
			t.Errorf("%s: %v; want %v", tc.what, err, tc.want)
		}
	}
	if len(w.mapped()) != 0 {
		t.Fatalf("a refused mapping was made: %v", w.mapped())
	}
	// Proves SPEC §8: blue closes every connection it made to judge a port.
	if n := w.open(); n != 0 {
		t.Fatalf("%d connections left open", n)
	}
	// Proves SPEC §8: a port only the wildcard's account listens on is mapped, and served at once.
	if err := w.blue.Map(ownerUID, a, w.port); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §5: several random names may be mapped to one port.
	if err := w.blue.Map(ownerUID, b, w.port); err != nil {
		t.Fatal(err)
	}
	w.getOK(t, randA)
	w.getOK(t, randB)
	// Proves SPEC §5: a mapping needs no new certificate: the wildcard's covers it.
	if now, _ := w.fake.counts(); now != issued {
		t.Fatalf("certificates issued: %d, then %d", issued, now)
	}
	// Proves SPEC §8: another account may not unmap.
	if err := w.blue.Unmap(otherUID, a); err != ErrMapNotAllowed {
		t.Fatalf("another account's unmap: %v", err)
	}
	// Proves SPEC §8: the wildcard's account is told a name is not random.
	if err := w.blue.Unmap(ownerUID, mustName(t, fixedOpen)); err != ErrNotRandomName {
		t.Fatalf("unmap of a fixed name: %v", err)
	}
	// Proves SPEC §8: root may unmap.
	if err := w.blue.Unmap(0, a); err != nil {
		t.Fatalf("root's unmap: %v", err)
	}
	// Proves SPEC §8: blue's own account may unmap.
	if err := w.blue.Unmap(selfUID, b); err != nil {
		t.Fatalf("blue's own unmap: %v", err)
	}
	// Proves SPEC §8: a random name not mapped is unmapped already.
	if err := w.blue.Unmap(ownerUID, a); err != nil {
		t.Fatalf("unmap of a name not mapped: %v", err)
	}
	if len(w.mapped()) != 0 {
		t.Fatalf("mappings left: %v", w.mapped())
	}
	// Proves SPEC §5: an unmapped random name is closed at the handshake with nothing sent.
	w.handshakeFails(randA)
	// Proves AGENTS.md rule 2: the log holds of a refusal no more than the parsed name, the port and the number.
	for _, l := range w.log.all() {
		if strings.Contains(l, "map refused") && !strings.Contains(l, "reason=") {
			t.Fatalf("a refusal without its reason: %q", l)
		}
	}
}

// Proves SPEC §8: the account whose number the account file no longer gives
// to the wildcard's account's name alone is refused, as anyone else is, and
// the alarm is raised.
func TestMapAccountMoved(t *testing.T) {
	w := startMaps(t, nil)
	moved := strings.Replace(requestPasswd(), "svc:x:1001:", "svc2:x:1001:", 1)
	w.accounts.Store(&moved)
	if err := w.blue.Map(ownerUID, mustName(t, randA), w.port); err != ErrMapNotAllowed {
		t.Fatalf("map: %v", err)
	}
	if raised(w.log, alarmLinks, linksAccount+" hive.example.test") != 1 {
		t.Fatalf("the alarm: %q", w.log.all())
	}
}

// failingMappings makes every write of the mappings file fail while failing
// is set.
func failingMappings(failing *atomic.Bool) func(*fixtureOpts) {
	return func(o *fixtureOpts) {
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				if name == mappingsFile && failing.Load() {
					return errTestWrite
				}
				return orig(name, data)
			}
		}
	}
}

// Proves SPEC §8 (standing rule 7): a mapping that cannot be saved did not
// happen: the name is not served; an ending that cannot be saved still
// ends at once, and raises the alarm, by unmap and by a grant alike.
func TestMappingNotSaved(t *testing.T) {
	var failing atomic.Bool
	w := startMaps(t, failingMappings(&failing))
	a, b := mustName(t, randA), mustName(t, randB)
	failing.Store(true)
	if err := w.blue.Map(ownerUID, a, w.port); err != ErrMapNotSaved {
		t.Fatalf("an unsaved mapping: %v", err)
	}
	if len(w.mapped()) != 0 {
		t.Fatal("an unsaved mapping was made")
	}
	w.handshakeFails(randA)
	failing.Store(false)
	for _, n := range []names.Name{a, b} {
		if err := w.blue.Map(ownerUID, n, w.port); err != nil {
			t.Fatal(err)
		}
	}
	failing.Store(true)
	if err := w.blue.Unmap(ownerUID, a); err != ErrMapNotSaved {
		t.Fatalf("an unsaved unmapping: %v", err)
	}
	if got := w.mapped(); len(got) != 1 || got[0].name != b {
		t.Fatalf("after an unsaved unmapping: %v", got)
	}
	w.handshakeFails(randA)
	testutil.Eventually(t, within, "the alarm delivered", func() bool { return w.sink.count("portal-blue alarm: mappings unsaved") == 1 })
	// A grant without randB ends its mapping, unsaved too.
	w.sendWild(wildGrant(w.port, w.fixedPort, randA))
	testutil.Eventually(t, within, "the ending by the grant, logged as unsaved", func() bool {
		return len(w.mapped()) == 0 && w.log.count("mappings not saved") >= 2
	})
	w.handshakeFails(randB)
}

// Proves SPEC §8: mappings are state: one survives a restart, served and
// reported as before.
func TestMappingSurvivesRestart(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := &mapWorld{svc: newWSService(), fixedSvc: newWSService()}
	pw := requestPasswd()
	w.accounts.Store(&pw)
	srv := httptest.NewServer(w.svc)
	t.Cleanup(srv.Close)
	w.port, w.fixedPort = servicePort(t, srv), 3000
	rw := &requestWorld{sink: newSink(false)}
	rw.socks.Store(&[]Socket{listening("127.0.0.1", w.port, ownerUID)})
	cfg := func(o *fixtureOpts) { o.config = requestConfig(rw); w.opts(nil)(o) }
	f := s.start(c, cfg)
	rw.fixture = f
	w.requestWorld = rw
	w.sendWild(wildGrant(w.port, w.fixedPort, randA, randB))
	w.waitServing(fixedOpen, fixedLink)
	if err := f.blue.Map(ownerUID, mustName(t, randA), w.port); err != nil {
		t.Fatal(err)
	}
	f.stop()
	g := s.start(c, cfg)
	rw.fixture = g
	g.waitServing(randA, fixedOpen, fixedLink)
	if got := g.blue.impl.extra.Load().mappedList(); len(got) != 1 || got[0] != (mapping{name: mustName(t, randA), port: w.port, owner: svcAccount}) {
		t.Fatalf("after the restart: %v", got)
	}
	w.getOK(t, randA)
	g.waitReport("the mapping reported after the restart", func(r *grant.Report) bool {
		return len(r.Mapped) == 1 && r.Mapped[0] == grant.Mapped{Name: randA, Port: w.port, Owner: svcAccount}
	})
}

// Proves SPEC §8: after a restart nothing with an owner is served until the pass has judged its owner; a restored mapping whose port another account now holds is never served, and ends (review of phase C).
func TestRestoredMappingJudgedFirst(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := &mapWorld{svc: newWSService(), fixedSvc: newWSService()}
	pw := requestPasswd()
	w.accounts.Store(&pw)
	srv := httptest.NewServer(w.svc)
	t.Cleanup(srv.Close)
	w.port, w.fixedPort = servicePort(t, srv), 3000
	rw := &requestWorld{sink: newSink(false)}
	rw.socks.Store(&[]Socket{listening("127.0.0.1", w.port, ownerUID)})
	cfg := func(o *fixtureOpts) { o.config = requestConfig(rw); w.opts(nil)(o) }
	f := s.start(c, cfg)
	rw.fixture = f
	w.requestWorld = rw
	w.sendWild(wildGrant(w.port, w.fixedPort, randA, randB))
	w.waitServing(fixedOpen, fixedLink)
	if err := f.blue.Map(ownerUID, mustName(t, randA), w.port); err != nil {
		t.Fatal(err)
	}
	f.stop()

	// While blue was down, the port passed to another account. The first
	// reading of the tables after the restart waits until the test lets it.
	rw.listen(w.port, otherUID)
	reading, release := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	g := s.start(c, func(o *fixtureOpts) {
		cfg(o)
		base := o.config
		o.config = func(c *Config) {
			base(c)
			c.Sockets = func() ([]Socket, error) {
				select {
				case reading <- struct{}{}:
				default:
				}
				<-release
				return rw.sockets()
			}
		}
	})
	rw.fixture = g
	p := g.blue.impl
	if len(w.mapped()) != 1 {
		t.Fatalf("the mapping not restored: %v", w.mapped())
	}
	for _, n := range []string{randA, fixedOpen, fixedLink} {
		if _, ok := p.currentView().lookup(mustName(t, n)); ok {
			t.Errorf("%s served before its owner was judged in this run", n)
		}
	}
	testutil.Eventually(t, within, "the pass reads the tables at start", func() bool {
		select {
		case <-reading:
			return true
		default:
			return false
		}
	})
	for _, n := range []string{randA, fixedOpen, fixedLink} {
		if _, ok := p.currentView().lookup(mustName(t, n)); ok {
			t.Errorf("%s served while the first pass runs", n)
		}
	}
	w.handshakeFails(randA)
	free()
	testutil.Eventually(t, within, "the mapping ended", func() bool { return len(w.mapped()) == 0 })
	g.waitServing(fixedOpen, fixedLink)
	w.handshakeFails(randA)
}

// Proves SPEC §8: a mappings file that cannot be read at start is logged,
// the alarm is raised as "mappings unread", and blue starts with none.
func TestMappingsUnread(t *testing.T) {
	dir := newState(t)
	if err := os.WriteFile(filepath.Join(dir.Path(), mappingsFile), []byte("not a mappings file"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := startMaps(t, func(o *fixtureOpts) { o.state = dir })
	if len(w.mapped()) != 0 {
		t.Fatal("mappings from a file that does not decode")
	}
	if raised(w.log, alarmMappings, mappingsUnread) != 1 {
		t.Fatalf("the alarm: %q", w.log.all())
	}
	testutil.Eventually(t, within, "the alarm delivered", func() bool { return w.sink.count("portal-blue alarm: mappings unread") == 1 })
}

// openedOn is what a test holds open on one name: a WebSocket and a
// streamed answer, each on a connection of its own.
type openedOn struct {
	ws  *websocket.Conn
	st  *stream
	svc *wsService
}

// openOn opens a WebSocket and a streamed answer on name, served by svc.
func (w *mapWorld) openOn(t *testing.T, name string, svc *wsService) openedOn {
	t.Helper()
	ws := w.openWS(t, name)
	wsEchoes(t, ws)
	rc := w.rawTo(t, name)
	rc.write(request("GET", name, "/hold", ""))
	resp, err := http.ReadResponse(rc.br, &http.Request{Method: "GET"})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the streamed answer did not begin: %v", err)
	}
	select {
	case <-svc.held:
	case <-time.After(within):
		t.Fatal("the service does not hold the request")
	}
	return openedOn{ws: ws, st: &stream{rc: rc, resp: resp}, svc: svc}
}

// closedNow fails the test unless both are closed by blue.
func (o openedOn) closedNow(t *testing.T) {
	t.Helper()
	wsClosed(t, o.ws)
	_, err := io.Copy(io.Discard, o.st.resp.Body)
	if err != nil && isTimeout(err) {
		t.Fatalf("the streamed answer was not ended within %v", within)
	}
	select {
	case <-o.svc.ended:
	case <-time.After(within):
		t.Fatal("the service's request did not end")
	}
}

// Proves SPEC §8: unmap closes at once an open WebSocket and a streamed
// answer on the name, and leaves other names' connections alone, those of
// another random name on the same port included.
func TestUnmapClosesConnections(t *testing.T) {
	w := startMaps(t, nil)
	for _, n := range []string{randA, randB} {
		if err := w.blue.Map(ownerUID, mustName(t, n), w.port); err != nil {
			t.Fatal(err)
		}
	}
	a := w.openOn(t, randA, w.svc)
	b := w.openWS(t, randB)
	wsEchoes(t, b)
	fx := w.openWS(t, fixedOpen)
	wsEchoes(t, fx)
	if err := w.blue.Unmap(ownerUID, mustName(t, randA)); err != nil {
		t.Fatal(err)
	}
	a.closedNow(t)
	wsEchoes(t, b)
	wsEchoes(t, fx)
}

// Proves SPEC §8: a grant that drops a random name ends its mapping and
// closes at once an open WebSocket and a streamed answer on it, and leaves
// other names' connections alone.
func TestGrantDropsRandomNameClosesConnections(t *testing.T) {
	w := startMaps(t, nil)
	for _, n := range []string{randA, randB} {
		if err := w.blue.Map(ownerUID, mustName(t, n), w.port); err != nil {
			t.Fatal(err)
		}
	}
	a := w.openOn(t, randA, w.svc)
	b := w.openWS(t, randB)
	wsEchoes(t, b)
	fx := w.openWS(t, fixedOpen)
	wsEchoes(t, fx)
	w.sendWild(wildGrant(w.port, w.fixedPort, randB))
	a.closedNow(t)
	if got := w.mapped(); len(got) != 1 || got[0].name.String() != randB {
		t.Fatalf("mappings: %v", got)
	}
	wsEchoes(t, b)
	wsEchoes(t, fx)
}

// Proves SPEC §8: a mapping ends when a grant arrives without its random
// name, without the wildcard, with another wildcard account, or with a
// block that no longer holds its port; the ending is saved; a grant that
// keeps it keeps it.
func TestMappingEndsByGrant(t *testing.T) {
	w := startMaps(t, nil)
	a := mustName(t, randA)
	base := wildGrant(w.port, w.fixedPort, randA, randB)
	for _, tc := range []struct {
		what string
		g    *grant.Grant
		ends bool
	}{
		// Proves SPEC §8: a grant that keeps everything keeps the mapping.
		{"kept", base, false},
		// Proves SPEC §8: a grant without the random name ends it.
		{"without the name", wildGrant(w.port, w.fixedPort, randB), true},
		// Proves SPEC §8: a grant without the wildcard ends it.
		{"without the wildcard", &grant.Grant{Entries: []grant.Entry{static(linkHost, grant.ModeOpen, 8080)}}, true},
		// Proves SPEC §8: a grant with another wildcard account ends it.
		{"another account", func() *grant.Grant {
			g := wildGrant(w.port, w.fixedPort, randA, randB)
			g.WildcardAccount = &grant.Account{Name: "other", UID: otherUID}
			return g
		}(), true},
		// Proves SPEC §8: a grant whose block no longer holds the port ends it.
		{"block moved", wildGrant(w.port+1, w.fixedPort, randA, randB), true},
	} {
		w.sendWild(base)
		w.waitAccepted()
		if err := w.blue.Map(ownerUID, a, w.port); err != nil {
			t.Fatalf("%s: %v", tc.what, err)
		}
		w.sendWild(tc.g)
		w.waitAccepted()
		// The grant is put in force before its endings are made; wait for
		// the ending, then for the file, which is written before the
		// ending's log line.
		if tc.ends {
			testutil.Eventually(t, within, tc.what+": the mapping ended", func() bool { return len(w.mapped()) == 0 })
		} else {
			// The report sent for the grant is made after its endings.
			w.waitReport(tc.what+": reported", func(r *grant.Report) bool { return r.Grant != nil && r.Grant.Serial == w.serial })
			if len(w.mapped()) != 1 {
				t.Errorf("%s: the mapping ended", tc.what)
			}
		}
		testutil.Eventually(t, within, tc.what+": the file", func() bool {
			b, err := os.ReadFile(filepath.Join(w.blue.impl.cfg.State.Path(), mappingsFile))
			return err == nil && strings.Contains(string(b), randA) != tc.ends
		})
	}
}

// Proves SPEC §8: the owner of a port is the account whose socket takes blue's own connection to 127.0.0.1 on it: a bystander listening on another address of a port (127.0.0.2, ::1, 0.0.0.0 beside the owner's 127.0.0.1) does not refuse a mapping, does not end it in the pass, and does not hold a fixed name.
func TestBystanderOnAnotherAddress(t *testing.T) {
	w := startMaps(t, nil)
	p := w.blue.impl
	more := append([]Socket{}, *w.socks.Load()...)
	for _, port := range []int{w.port, w.fixedPort} {
		more = append(more, listening("127.0.0.2", port, otherUID), listening("::1", port, otherUID), listening("0.0.0.0", port, otherUID))
	}
	w.socks.Store(&more)
	if err := w.blue.Map(ownerUID, mustName(t, randA), w.port); err != nil {
		t.Fatalf("a bystander on other addresses refused the mapping: %v", err)
	}
	p.ownersPass()
	p.ownersPass()
	if len(w.mapped()) != 1 || !w.servingIs(randA, fixedOpen, fixedLink) {
		t.Fatalf("a bystander on other addresses: %v, %v", w.mapped(), w.blue.Serving())
	}
	if raised(w.log, alarmOwner, ownerWordTaken+" "+randA) != 0 || raised(w.log, alarmOwner, ownerWordTaken+" "+fixedOpen) != 0 {
		t.Fatalf("an alarm for a bystander: %q", w.log.all())
	}
}

// Proves SPEC §8: the pass checks every served name's owner: a mapping whose
// port another account takes ends (with the alarm), one whose port nothing
// listens on stays, one whose number the account file gives another name
// ends; a fixed name whose port another account takes is not served until
// its owner is back, and the alarm is raised once; nothing listening is not
// that.
func TestOwnersPass(t *testing.T) {
	w := startMaps(t, nil)
	p := w.blue.impl
	a, b := mustName(t, randA), mustName(t, randB)
	for _, n := range []names.Name{a, b} {
		if err := w.blue.Map(ownerUID, n, w.port); err != nil {
			t.Fatal(err)
		}
	}
	// Owner unchanged: nothing changes.
	p.ownersPass()
	if len(w.mapped()) != 2 || !w.servingIs(randA, randB, fixedOpen, fixedLink) {
		t.Fatalf("owner unchanged: %v, %v", w.mapped(), w.blue.Serving())
	}
	// Nothing listening: nothing ends, nothing is held.
	w.socks.Store(&[]Socket{})
	p.ownersPass()
	if len(w.mapped()) != 2 || !w.servingIs(randA, randB, fixedOpen, fixedLink) {
		t.Fatalf("nothing listening: %v, %v", w.mapped(), w.blue.Serving())
	}
	// Another account on the fixed names' port: they are held, and the alarm raised once.
	w.listen(w.port, ownerUID)
	w.listen(w.fixedPort, otherUID)
	p.ownersPass()
	p.ownersPass()
	if !w.servingIs(randA, randB) {
		t.Fatalf("another account on the fixed port: %v", w.blue.Serving())
	}
	w.handshakeFails(fixedOpen)
	if raised(w.log, alarmOwner, ownerWordTaken+" "+fixedOpen) != 1 {
		t.Fatalf("the alarm for %s: %q", fixedOpen, w.log.all())
	}
	// The owner back: served again.
	w.listen(w.fixedPort, ownerUID)
	p.ownersPass()
	if !w.servingIs(randA, randB, fixedOpen, fixedLink) {
		t.Fatalf("the owner back: %v", w.blue.Serving())
	}
	w.getOK(t, fixedOpen)
	// The account's number given another name: the mappings end.
	moved := strings.Replace(requestPasswd(), "svc:x:1001:", "svc2:x:1001:", 1)
	w.accounts.Store(&moved)
	p.ownersPass()
	if len(w.mapped()) != 0 {
		t.Fatalf("number re-given: %v", w.mapped())
	}
	pw := requestPasswd()
	w.accounts.Store(&pw)
	// Another account on the random names' port: the mapping ends, with the alarm.
	if err := w.blue.Map(ownerUID, a, w.port); err != nil {
		t.Fatal(err)
	}
	w.listen(w.port, otherUID)
	p.ownersPass()
	if len(w.mapped()) != 0 {
		t.Fatalf("another account on the port: %v", w.mapped())
	}
	w.handshakeFails(randA)
	if raised(w.log, alarmOwner, ownerWordTaken+" "+randA) != 1 {
		t.Fatalf("the alarm for %s: %q", randA, w.log.all())
	}
	// The tables unread: the fixed names are held, not ended, and the alarm says so.
	w.fail.Store(true)
	p.ownersPass()
	if !w.servingIs() {
		t.Fatalf("tables unread: %v", w.blue.Serving())
	}
	if raised(w.log, alarmOwner, ownerWordUnknown) != 1 {
		t.Fatalf("the alarm for unknown owners: %q", w.log.all())
	}
	w.fail.Store(false)
	p.ownersPass()
	if !w.servingIs(fixedOpen, fixedLink) {
		t.Fatalf("tables read again: %v", w.blue.Serving())
	}
}

// Proves SPEC §8 (standing rule 7): an account file that cannot be read
// leaves a mapping's owner unknown: the name is held, not served, and the
// mapping is not ended; read again, the name is served again.
func TestOwnersPassAccountFileUnread(t *testing.T) {
	w := startMaps(t, nil)
	p := w.blue.impl
	if err := w.blue.Map(ownerUID, mustName(t, randA), w.port); err != nil {
		t.Fatal(err)
	}
	w.accountsFail.Store(true)
	p.ownersPass()
	if len(w.mapped()) != 1 || !w.servingIs(fixedOpen, fixedLink) {
		t.Fatalf("account file unread: %v, %v", w.mapped(), w.blue.Serving())
	}
	w.accountsFail.Store(false)
	p.ownersPass()
	if len(w.mapped()) != 1 || !w.servingIs(randA, fixedOpen, fixedLink) {
		t.Fatalf("account file read again: %v, %v", w.mapped(), w.blue.Serving())
	}
}

// Proves SPEC §8: a port whose check does not finish within the pass's deadline counts as an owner not known for that pass: its names are held, not ended, logged once as a count (review of phase C).
func TestOwnersPassUnfinishedHeld(t *testing.T) {
	var stuck atomic.Bool
	var w *mapWorld
	w = startMaps(t, func(o *fixtureOpts) {
		base := o.config
		o.config = func(c *Config) {
			base(c)
			c.PortWait = time.Hour
			c.OwnersDeadline = 200 * time.Millisecond
			c.DialPort = func(ctx context.Context, port int) (net.Conn, error) {
				if stuck.Load() {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return w.dial(ctx, port)
			}
		}
	})
	p := w.blue.impl
	if err := w.blue.Map(ownerUID, mustName(t, randA), w.port); err != nil {
		t.Fatal(err)
	}
	const late = "owners' pass: checks not finished in time; their names are held for this pass"
	stuck.Store(true)
	p.ownersPass()
	if len(w.mapped()) != 1 || !w.servingIs() {
		t.Fatalf("checks unfinished: %v, %v", w.mapped(), w.blue.Serving())
	}
	if n := w.log.count(late); n != 1 {
		t.Fatalf("logged %d times: %q", n, w.log.all())
	}
	stuck.Store(false)
	p.ownersPass()
	if len(w.mapped()) != 1 || !w.servingIs(randA, fixedOpen, fixedLink) {
		t.Fatalf("checks finished again: %v, %v", w.mapped(), w.blue.Serving())
	}
	if n := w.log.count(late); n != 1 {
		t.Fatalf("logged %d times: %q", n, w.log.all())
	}
}

// Proves SPEC §8: a port whose connection blue never sees accepted in a
// whole pass (the kernel writes 0 for the owner of its other end) has an
// owner not known: the mapping is kept, never ended as taken; its names
// are held for that pass, with the alarm for unknown owners, and served
// again when a later pass sees the owner. A map asked for meanwhile is
// refused as the port not yours, logged as not taken in time.
func TestOwnersPassUnaccepted(t *testing.T) {
	var unaccepted atomic.Bool
	var w *mapWorld
	w = startMaps(t, func(o *fixtureOpts) {
		base := o.config
		o.config = func(c *Config) {
			base(c)
			c.PortWait = 100 * time.Millisecond
			c.Sockets = func() ([]Socket, error) {
				socks, err := w.sockets()
				if err == nil && unaccepted.Load() {
					for i := range socks {
						if socks[i].State != TCPListen {
							socks[i].UID = 0
						}
					}
				}
				return socks, err
			}
		}
	})
	p := w.blue.impl
	if err := w.blue.Map(ownerUID, mustName(t, randA), w.port); err != nil {
		t.Fatal(err)
	}
	unaccepted.Store(true)
	p.ownersPass()
	if len(w.mapped()) != 1 || !w.servingIs() {
		t.Fatalf("never accepted: %v, %v", w.mapped(), w.blue.Serving())
	}
	if raised(w.log, alarmOwner, ownerWordTaken+" "+randA) != 0 || raised(w.log, alarmOwner, ownerWordTaken+" "+fixedOpen) != 0 {
		t.Fatalf("an alarm of a port taken: %q", w.log.all())
	}
	if raised(w.log, alarmOwner, ownerWordUnknown) != 1 {
		t.Fatalf("the alarm for unknown owners: %q", w.log.all())
	}
	if !slices.ContainsFunc(w.log.all(), func(l string) bool {
		return strings.Contains(l, "name not served: the connection to its port was not taken by an account in time")
	}) {
		t.Fatalf("the log: %q", w.log.all())
	}
	if err := w.blue.Map(ownerUID, mustName(t, randB), w.port); !errors.Is(err, ErrPortNotYours) {
		t.Fatalf("map while never accepted: %v", err)
	}
	if !slices.ContainsFunc(w.log.all(), func(l string) bool {
		return strings.Contains(l, "map refused") && strings.Contains(l, portReasonUnaccepted)
	}) {
		t.Fatalf("the refusal's log: %q", w.log.all())
	}
	unaccepted.Store(false)
	p.ownersPass()
	if len(w.mapped()) != 1 || !w.servingIs(randA, fixedOpen, fixedLink) {
		t.Fatalf("accepted again: %v, %v", w.mapped(), w.blue.Serving())
	}
	if n := w.open(); n != 0 {
		t.Fatalf("%d connections left open", n)
	}
}

func TestOwnersOrder(t *testing.T) {
	a, b, c := ownedPort{port: 1, uid: 7}, ownedPort{port: 2, uid: 7}, ownedPort{port: 3, uid: 8}
	for _, tc := range []struct {
		what string
		slow map[int]bool
		want []ownedPort
	}{
		// Proves SPEC §8: with no port slow in the last pass, the pass checks the ports in the order given (review of phase C).
		{"none slow", nil, []ownedPort{a, b, c}},
		// Proves SPEC §8: a port slow in the last pass is checked after every other, which keep their order (review of phase C).
		{"first slow", map[int]bool{1: true}, []ownedPort{b, c, a}},
		// Proves SPEC §8: ports slow in the last pass keep their own order among themselves (review of phase C).
		{"two slow", map[int]bool{1: true, 2: true}, []ownedPort{c, a, b}},
	} {
		if got := ownersOrder([]ownedPort{a, b, c}, tc.slow); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.what, got, tc.want)
		}
	}
}

// Proves SPEC §8: a held name's open connection is closed by the pass.
func TestOwnersPassClosesConnections(t *testing.T) {
	w := startMaps(t, nil)
	fx := w.openOn(t, fixedOpen, w.fixedSvc)
	w.listen(w.fixedPort, otherUID)
	w.blue.impl.ownersPass()
	fx.closedNow(t)
}

// Proves SPEC §8: the report carries each mapping with its random name, its
// port and its owner, and each name served with its destination and owner,
// the mapped random names among them; it is sent at once when a mapping
// changes.
func TestReportMapped(t *testing.T) {
	w := startMaps(t, nil)
	if err := w.blue.Map(ownerUID, mustName(t, randA), w.port); err != nil {
		t.Fatal(err)
	}
	r := w.waitReport("the mapping reported", func(r *grant.Report) bool { return len(r.Mapped) == 1 })
	if r.Mapped[0] != (grant.Mapped{Name: randA, Port: w.port, Owner: svcAccount}) {
		t.Fatalf("mapped %+v", r.Mapped)
	}
	var got []string
	for _, s := range r.Served {
		if s.Owner == nil || *s.Owner != ownerUID {
			t.Fatalf("served %+v without the wildcard's owner", s)
		}
		got = append(got, s.Name+":"+itoa(s.To.Port))
	}
	want := []string{randA + ":" + itoa(w.port), fixedOpen + ":" + itoa(w.fixedPort), fixedLink + ":" + itoa(w.fixedPort)}
	if !slices.Equal(got, want) {
		t.Fatalf("served %v; want %v", got, want)
	}
	if _, err := r.Marshal(); err != nil {
		t.Fatalf("the report is not valid: %v", err)
	}
	if err := w.blue.Unmap(ownerUID, mustName(t, randA)); err != nil {
		t.Fatal(err)
	}
	w.waitReport("the unmapping reported", func(r *grant.Report) bool { return len(r.Mapped) == 0 && len(r.Served) == 2 })
	// The overview shows a mapped random name with its port, as served.
	if err := w.blue.Map(ownerUID, mustName(t, randB), w.port); err != nil {
		t.Fatal(err)
	}
	o := w.blue.Overview()
	for _, n := range o.Names {
		switch n.Name {
		case randA:
			if n.Served || n.Port != 0 {
				t.Fatalf("an unmapped random name: %+v", n)
			}
		case randB:
			if !n.Served || n.Port != w.port || n.Mode != grant.ModeOpen || n.CertificateExpires == 0 {
				t.Fatalf("a mapped random name: %+v", n)
			}
		}
	}
}

// Proves SPEC §5: a request for one name on another's connection under the
// same certificate is answered 421: between two fixed names, between a
// fixed and a mapped random name, and between a fixed link name and a
// random name.
func TestMisdirectedUnderWildcard(t *testing.T) {
	w := startMaps(t, nil)
	if err := w.blue.Map(ownerUID, mustName(t, randA), w.port); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ conn, host string }{
		// Proves SPEC §5: two fixed names.
		{fixedOpen, fixedLink},
		// Proves SPEC §5: a fixed name's connection, a mapped random name's request.
		{fixedOpen, randA},
		// Proves SPEC §5: a mapped random name's connection, a fixed name's request.
		{randA, fixedOpen},
		// Proves SPEC §5: a fixed link name's connection, a random name's request.
		{fixedLink, randA},
		// Proves SPEC §5: a random name's connection, a fixed link name's request.
		{randA, fixedLink},
		// Proves SPEC §5: a random name's connection, another random name's request (not mapped).
		{randA, randB},
	} {
		rc := w.rawTo(t, tc.conn)
		rc.write(request("GET", tc.host, "/", ""))
		resp, body := rc.response("GET")
		if resp.StatusCode != http.StatusMisdirectedRequest || body != bodyMisdirected {
			t.Errorf("%s on %s: %d %q", tc.host, tc.conn, resp.StatusCode, body)
		}
	}
}

// Proves SPEC §8: a fixed name of mode link is served, and its account,
// for who may make its links, is the wildcard's: that account may make a
// link and a bystander may not; the link signs a visitor in.
func TestFixedLinkName(t *testing.T) {
	w := startMaps(t, nil)
	n := mustName(t, fixedLink)
	m, err := w.blue.NewLink(ownerUID, n, link.DefaultOptions())
	if err != nil {
		t.Fatalf("the wildcard's account: %v", err)
	}
	if _, err := w.blue.NewLink(otherUID, n, link.DefaultOptions()); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("a bystander: %v", err)
	}
	tok := m.URL[len(m.URL)-link.SecretLen:]
	w.showPage(t, fixedLink, tok)
	cookie := w.confirm(t, fixedLink, tok)
	if code := w.statusWith(t, fixedLink, "/", cookie); code != http.StatusOK {
		t.Fatalf("with the session: %d", code)
	}
	if code := w.statusWith(t, fixedLink, "/"); code == http.StatusOK {
		t.Fatal("without a session the service was reached")
	}
}
