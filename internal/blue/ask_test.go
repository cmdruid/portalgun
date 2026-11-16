package blue

import (
	cryptorand "crypto/rand"
	"errors"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	pending "github.com/cmdruid/portalgun/internal/request"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// askRoute is a valid route for a mode with key access.
func askRoute() *grant.Route {
	return &grant.Route{Path: "/", Methods: []string{"GET"}, MaxBody: 1 << 20}
}

// startWildRequests is startRequests with a grant whose wildcard, hive, is
// svc's (wildAcct), and that holds an unlisted portal (doorFixed) of
// other's (doorAcct).
func startWildRequests(t *testing.T) *requestWorld {
	t.Helper()
	w := startRequests(t, nil)
	w.sendAccepted(t, []grant.Entry{static(linkHost, grant.ModeLink, 8080), doorEntry(grant.ModeLink, 8080, &doorAcct)}, asFormat(&wildAcct))
	return w
}

// Proves SPEC §6 ("Proposed for phase M"): Ask refuses in this order: an
// account that may not ask or a mode that is none of the four; an unlisted
// portal with public access; a route missing, unwanted or not valid; a name
// that may not be asked for; an unlisted portal with no wildcard; a port or
// socket that may not be asked for; a socket not named after the account;
// a destination the asker does not serve; a name or destination already
// asked for. Each row has one fault, or two to show which wins.
func TestAskRefusalOrder(t *testing.T) {
	wild := startWildRequests(t)
	bare := startRequests(t, nil)
	for _, w := range []*requestWorld{wild, bare} {
		w.listen(8080, ownerUID)
		w.listen(8081, otherUID)
		w.listen(80, ownerUID)
	}
	// One request is pending in the wildcard's world: svc's, on 8080.
	if _, err := wild.blue.Ask(ownerUID, AskSpec{Name: mustName(t, "taken.example.test"), Port: 8080, Mode: grant.ModeLink}); err != nil {
		t.Fatal(err)
	}
	named := func(s string) names.Name { return mustName(t, s) }
	bad := &grant.Route{Path: "no slash", Methods: []string{"GET"}}
	for _, tc := range []struct {
		what   string
		w      *requestWorld
		caller uint32
		spec   AskSpec
		want   error
	}{
		// Proves SPEC §6 ("Proposed for phase M"): an account that may not ask is refused first.
		{"root", wild, 0, AskSpec{Name: named("a.example.test"), Port: 8080, Mode: grant.ModeLink}, ErrRequestNotAllowed},
		{"self", wild, selfUID, AskSpec{Port: 8080, Mode: grant.ModeKey, Route: askRoute()}, ErrRequestNotAllowed},
		// Proves SPEC §6 ("Proposed for phase M"): not allowed wins over an unlisted portal with public access.
		{"not allowed and unlisted public", wild, 1500, AskSpec{Port: 8080, Mode: grant.ModeOpen}, ErrRequestNotAllowed},
		// Proves SPEC §6 ("Proposed for phase M"): a mode that is none of the four is refused.
		{"mode", wild, ownerUID, AskSpec{Name: named("a.example.test"), Port: 8080, Mode: "static"}, ErrRequestMode},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal with public access is refused.
		{"unlisted public", wild, ownerUID, AskSpec{Port: 8080, Mode: grant.ModeOpen}, ErrRequestUnlistedPublic},
		// Proves SPEC §6 ("Proposed for phase M"): unlisted public wins over a route not wanted, and over no wildcard.
		{"unlisted public and route", wild, ownerUID, AskSpec{Port: 8080, Mode: grant.ModeOpen, Route: askRoute()}, ErrRequestUnlistedPublic},
		{"unlisted public and no wildcard", bare, ownerUID, AskSpec{Port: 8080, Mode: grant.ModeOpen}, ErrRequestUnlistedPublic},
		// Proves SPEC §6 ("Proposed for phase M"): a route missing for key access, present without it, or not valid, is refused.
		{"route missing", wild, ownerUID, AskSpec{Name: named("a.example.test"), Port: 8080, Mode: grant.ModeKey}, ErrRequestRoute},
		{"route unwanted", wild, ownerUID, AskSpec{Name: named("a.example.test"), Port: 8080, Mode: grant.ModeLink, Route: askRoute()}, ErrRequestRoute},
		{"route not valid", wild, ownerUID, AskSpec{Name: named("a.example.test"), Port: 8080, Mode: grant.ModeLinkKey, Route: bad}, ErrRequestRoute},
		// Proves SPEC §6 ("Proposed for phase M"): a route fault wins over a name that may not be asked for.
		{"route and name", wild, ownerUID, AskSpec{Name: named("x.a.example.test"), Port: 8080, Mode: grant.ModeKey}, ErrRequestRoute},
		// Proves SPEC §6 ("Proposed for phase M"): a name that may not be asked for is refused, as before.
		{"name deeper", wild, ownerUID, AskSpec{Name: named("x.a.example.test"), Port: 8080, Mode: grant.ModeLink}, ErrRequestName},
		{"name served", wild, ownerUID, AskSpec{Name: named(linkHost), Port: 8080, Mode: grant.ModeLink}, ErrRequestName},
		// Proves SPEC §6 ("Proposed for phase M"): [R-13] a chosen name of an unlisted portal's shape is refused, held or not, under the zone or under the wildcard.
		{"door shape held", wild, ownerUID, AskSpec{Name: named(doorFixed), Port: 8080, Mode: grant.ModeLink}, ErrRequestName},
		{"door shape free", wild, ownerUID, AskSpec{Name: named(missingDoor), Port: 8080, Mode: grant.ModeLink}, ErrRequestName},
		{"door shape under the zone", wild, ownerUID, AskSpec{Name: named("abcdefghijklmnopqrstuvwxyz.example.test"), Port: 8080, Mode: grant.ModeLink}, ErrRequestName},
		// Proves SPEC §6 ("Proposed for phase M"): a name fault wins over a port that may not be asked for.
		{"name and port", wild, ownerUID, AskSpec{Name: named("x.a.example.test"), Port: 80, Mode: grant.ModeLink}, ErrRequestName},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal with no wildcard in the grant last accepted is refused.
		{"no wildcard", bare, ownerUID, AskSpec{Port: 8080, Mode: grant.ModeLink}, ErrRequestNoWildcard},
		// Proves SPEC §6 ("Proposed for phase M"): no wildcard wins over a port, or a socket, that may not be asked for.
		{"no wildcard and port", bare, ownerUID, AskSpec{Port: 80, Mode: grant.ModeLink}, ErrRequestNoWildcard},
		{"no wildcard and socket", bare, ownerUID, AskSpec{Socket: "other", Mode: grant.ModeLink}, ErrRequestNoWildcard},
		// Proves SPEC §6 ("Proposed for phase M"): a port outside 1024 to 65535, or none, is refused.
		{"port 80", wild, ownerUID, AskSpec{Name: named("a.example.test"), Port: 80, Mode: grant.ModeLink}, ErrRequestPort},
		{"no destination", wild, ownerUID, AskSpec{Name: named("a.example.test"), Mode: grant.ModeLink}, ErrRequestPort},
		// Proves SPEC §6 ("Proposed for phase M"): a socket name not valid, or given with a port, is refused.
		{"socket not valid", wild, ownerUID, AskSpec{Name: named("a.example.test"), Socket: "Svc_", Mode: grant.ModeLink}, ErrRequestSocket},
		{"socket and port", wild, ownerUID, AskSpec{Name: named("a.example.test"), Socket: "svc", Port: 8080, Mode: grant.ModeLink}, ErrRequestSocket},
		// Proves SPEC §6 ("Proposed for phase M"): a socket not valid wins over one not named after the account.
		{"socket not valid and not named", wild, ownerUID, AskSpec{Name: named("a.example.test"), Socket: "other-", Mode: grant.ModeLink}, ErrRequestSocket},
		// Proves SPEC §6 ("Proposed for phase M"): [R-10] a socket not named after the asker's account is refused, and wins over ownership.
		{"socket not named", wild, ownerUID, AskSpec{Name: named("a.example.test"), Socket: "other", Mode: grant.ModeLink}, ErrSocketNotNamed},
		// Proves SPEC §6 ("Proposed for phase M"): a socket the asker's process does not serve is refused (here: the directory of sockets does not pass).
		{"socket not yours", wild, ownerUID, AskSpec{Name: named("a.example.test"), Socket: "svc-api", Mode: grant.ModeLink}, ErrSocketNotYours},
		// Proves SPEC §6 ("Proposed for phase M"): a port another account serves is refused.
		{"port not yours", wild, ownerUID, AskSpec{Name: named("a.example.test"), Port: 8081, Mode: grant.ModeLink}, ErrPortNotYours},
		// Proves SPEC §6 ("Proposed for phase M"): ownership wins over a name already asked for.
		{"not yours and asked", wild, otherUID, AskSpec{Name: named("taken.example.test"), Port: 8080, Mode: grant.ModeLink}, ErrPortNotYours},
		// Proves SPEC §6 ("Proposed for phase M"): a name already asked for is refused, whoever asks.
		{"name asked", wild, otherUID, AskSpec{Name: named("taken.example.test"), Port: 8081, Mode: grant.ModeLink}, ErrNameAskedFor},
		// Proves SPEC §6 ("Proposed for phase M"): one pending request per account for each destination.
		{"destination asked", wild, ownerUID, AskSpec{Name: named("fresh.example.test"), Port: 8080, Mode: grant.ModeOpen}, ErrNameAskedFor},
		{"destination asked, unlisted", wild, ownerUID, AskSpec{Port: 8080, Mode: grant.ModeKey, Route: askRoute()}, ErrNameAskedFor},
	} {
		id, err := tc.w.blue.Ask(tc.caller, tc.spec)
		if err != tc.want || id != "" {
			t.Errorf("%s: %q, %v; want %v", tc.what, id, err, tc.want)
		}
	}
	if n := len(wild.pending()); n != 1 {
		t.Fatalf("%d pending; want the one made", n)
	}
	if n := len(bare.pending()); n != 0 {
		t.Fatalf("%d pending in the world with no wildcard", n)
	}
	// Proves AGENTS.md rule 2: the log holds neither the route nor a socket name that is not valid.
	for _, l := range append(wild.log.all(), bare.log.all()...) {
		if strings.Contains(l, "Svc_") || strings.Contains(l, "no slash") {
			t.Fatalf("the log repeats what was sent: %q", l)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): [R-10] a socket an account asks
// for is named after it, "<account>" or "<account>-<more>", and not after
// an account of the account file whose name is longer than the asker's.
func TestSocketNamedFor(t *testing.T) {
	accounts := []string{"root", "www", "www-data", "notes", "notes-api-v2"}
	for _, tc := range []struct {
		asker, socket string
		ok            bool
	}{
		// Proves SPEC §6 ("Proposed for phase M"): [R-10] the account's own name, or it, "-" and more, may be asked for.
		{"www", "www", true},
		{"www", "www-x", true},
		{"www-data", "www-data", true},
		{"www-data", "www-data-x", true},
		{"notes", "notes-api", true},
		{"notes", "notes-api-v", true},
		// Proves SPEC §6 ("Proposed for phase M"): a socket named after a longer account's name is refused to the shorter account.
		{"www", "www-data", false},
		{"www", "www-data-x", false},
		{"notes", "notes-api-v2", false},
		{"notes", "notes-api-v2-x", false},
		// Proves SPEC §6 ("Proposed for phase M"): [R-10] a socket not named after the asker is refused.
		{"www-data", "www", false},
		{"www-data", "www-x", false},
		{"www", "wwwx", false},
		{"www", "notes", false},
		{"www", "", false},
		{"", "www", false},
	} {
		if got := socketNamedFor(tc.asker, tc.socket, accounts); got != tc.ok {
			t.Errorf("%q asking for %q: %v; want %v", tc.asker, tc.socket, got, tc.ok)
		}
	}
	// Proves SPEC §6 ("Proposed for phase M"): the names judged are every entry's of the account file.
	got := accountNames([]byte("root:x:0:0::/:/bin/sh\n\nwww-data:x:33:33::/:/bin/false\n:x:1:1\nbroken\nwww:x:1001:1001::/:/bin/sh"))
	if want := []string{"root", "www-data", "www"}; !slices.Equal(got, want) {
		t.Errorf("accountNames: %q; want %q", got, want)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): blue applies socketNamedFor with
// the machine's account file, before the ownership check: svc may not ask
// for svc-data while an account svc-data exists, and svc-data may.
func TestAskSocketOfLongerAccount(t *testing.T) {
	const dataUID = 1003
	w := startRequests(t, func(o *fixtureOpts) {
		inner := o.config
		o.config = func(c *Config) {
			inner(c)
			c.AccountFile = func() ([]byte, error) {
				return []byte(requestPasswd() + "svc-data:x:1003:1003::/:/bin/sh\n"), nil
			}
		}
	})
	named := mustName(t, "a.example.test")
	for _, tc := range []struct {
		what   string
		caller uint32
		socket string
		want   error
	}{
		// Proves SPEC §6 ("Proposed for phase M"): a socket named after a longer account is refused with the naming refusal, before ownership.
		{"svc for svc-data", ownerUID, "svc-data", ErrSocketNotNamed},
		{"svc for svc-data-x", ownerUID, "svc-data-x", ErrSocketNotNamed},
		// Proves SPEC §6 ("Proposed for phase M"): the asker's own names pass the naming rule (and here fail ownership: nothing serves them).
		{"svc for svc-api", ownerUID, "svc-api", ErrSocketNotYours},
		{"svc-data for svc-data", dataUID, "svc-data", ErrSocketNotYours},
		{"svc-data for svc-data-x", dataUID, "svc-data-x", ErrSocketNotYours},
	} {
		id, err := w.blue.Ask(tc.caller, AskSpec{Name: named, Socket: tc.socket, Mode: grant.ModeLink})
		if err != tc.want || id != "" {
			t.Errorf("%s: %q, %v; want %v", tc.what, id, err, tc.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): [R-13] the wildcard's account
// asking for a chosen name of an unlisted portal's shape is told the same,
// and the log says the same, whether or not the grant holds that portal; a
// chosen name of another shape under the wildcard is made.
func TestAskDoorShapeSameAnswer(t *testing.T) {
	w := startWildRequests(t)
	w.listen(8080, ownerUID)
	answer := func(n string) (string, error) {
		before := len(w.log.all())
		_, err := w.blue.Ask(ownerUID, AskSpec{Name: mustName(t, n), Port: 8080, Mode: grant.ModeLink})
		// Other work of blue (a report being sent) may log in the same
		// moment: only the refusal's own lines are compared.
		var l []string
		for _, line := range w.log.all()[before:] {
			if strings.Contains(line, "request refused") {
				l = append(l, line)
			}
		}
		if len(l) != 1 {
			t.Fatalf("%s: logged %q", n, l)
		}
		return strings.Replace(l[0], n, "NAME", 1), err
	}
	heldLog, heldErr := answer(doorFixed)
	freeLog, freeErr := answer(missingDoor)
	if heldErr != ErrRequestName || freeErr != heldErr || freeLog != heldLog {
		t.Fatalf("held: %v %q; free: %v %q", heldErr, heldLog, freeErr, freeLog)
	}
	if _, err := w.blue.Ask(ownerUID, AskSpec{Name: mustName(t, "chosen.hive.example.test"), Port: 8080, Mode: grant.ModeLink}); err != nil {
		t.Fatalf("a chosen name under the wildcard: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the fifth request of an account
// is refused, and a request for a destination already asked for is refused
// as such even then; an unlisted request is made with its id, mode and
// route, and the report that follows carries it.
func TestAskMadeAndLimits(t *testing.T) {
	w := startWildRequests(t)
	for p := 8080; p <= 8085; p++ {
		w.listen(p, ownerUID)
	}
	id, err := w.blue.Ask(ownerUID, AskSpec{Port: 8080, Mode: grant.ModeLinkKey, Route: askRoute()})
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(id) {
		t.Fatalf("%q, %v", id, err)
	}
	q := w.waitReport("the unlisted request in a report", func(r *grant.Report) bool { return len(r.Requests) == 1 }).Requests[0]
	if q.ID != id || q.Name != "" || q.Port != 8080 || q.Socket != "" || q.Mode != grant.ModeLinkKey ||
		q.Route == nil || q.Route.Path != "/" || q.Account != wildAcct {
		t.Fatalf("reported %+v", q)
	}
	for p := 8081; p <= 8083; p++ {
		if _, err := w.blue.Ask(ownerUID, AskSpec{Name: mustName(t, "p"+itoa(p)+".example.test"), Port: p, Mode: grant.ModeLink}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.blue.Ask(ownerUID, AskSpec{Name: mustName(t, "fifth.example.test"), Port: 8084, Mode: grant.ModeLink}); err != ErrTooManyRequests {
		t.Fatalf("the fifth: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): already asked for wins over the limits.
	if _, err := w.blue.Ask(ownerUID, AskSpec{Name: mustName(t, "fifth.example.test"), Port: 8081, Mode: grant.ModeLink}); err != ErrNameAskedFor {
		t.Fatalf("the fifth, to a destination asked for: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): cancel by id withdraws the
// caller's own request, or anyone's for root and blue's own account;
// another account's id gets the very answer, and log line, of an id that
// does not exist, and the id sent is not logged.
func TestCancelRequestByID(t *testing.T) {
	w := startWildRequests(t)
	w.listen(8080, ownerUID)
	w.listen(8081, otherUID)
	mine, err := w.blue.Ask(ownerUID, AskSpec{Port: 8080, Mode: grant.ModeLink})
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := w.blue.Ask(otherUID, AskSpec{Port: 8081, Mode: grant.ModeLink})
	if err != nil {
		t.Fatal(err)
	}
	missing := strings.Repeat("0", 32)
	lastLine := func(f func() error) (string, error) {
		err := f()
		l := w.log.all()
		return l[len(l)-1], err
	}
	l1, e1 := lastLine(func() error { return w.blue.CancelRequestByID(otherUID, mine) })
	l2, e2 := lastLine(func() error { return w.blue.CancelRequestByID(otherUID, missing) })
	if e1 != ErrNoSuchRequest || e2 != e1 || l1 != l2 {
		t.Fatalf("another's: %v %q; none: %v %q", e1, l1, e2, l2)
	}
	if strings.Contains(l1, mine) || strings.Contains(l2, missing) {
		t.Fatal("the id sent was logged")
	}
	if len(w.pending()) != 2 {
		t.Fatal("a refused withdrawal withdrew")
	}
	if err := w.blue.CancelRequestByID(ownerUID, mine); err != nil {
		t.Fatalf("the asker's: %v", err)
	}
	if err := w.blue.CancelRequestByID(ownerUID, mine); err != ErrNoSuchRequest {
		t.Fatalf("again: %v", err)
	}
	if err := w.blue.CancelRequestByID(0, theirs); err != nil {
		t.Fatalf("root's: %v", err)
	}
	third, err := w.blue.Ask(otherUID, AskSpec{Port: 8081, Mode: grant.ModeLink})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.blue.CancelRequestByID(selfUID, third); err != nil {
		t.Fatalf("blue's own account's: %v", err)
	}
	w.lastHas("a report without the withdrawn requests")
}

// Proves SPEC §6 ("Proposed for phase M"): a grant whose unlisted portal
// carries a request's id, owned by the account that asked, drops that
// request; one whose id is on a portal of another account's is kept, and
// logged once, by its id alone, however many grants carry it; a request
// for a name the grant holds is dropped as before.
func TestGrantDropsRequestByID(t *testing.T) {
	w := startWildRequests(t)
	w.listen(8080, ownerUID)
	w.listen(8081, otherUID)
	w.listen(8082, otherUID)
	w.listen(8083, ownerUID)
	svcID, err := w.blue.Ask(ownerUID, AskSpec{Port: 8080, Mode: grant.ModeLink})
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := w.blue.Ask(otherUID, AskSpec{Port: 8081, Mode: grant.ModeLink})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.blue.Ask(otherUID, AskSpec{Name: mustName(t, "named.example.test"), Port: 8082, Mode: grant.ModeOpen}); err != nil {
		t.Fatal(err)
	}
	keep, err := w.blue.Ask(ownerUID, AskSpec{Name: mustName(t, "keep.example.test"), Port: 8083, Mode: grant.ModeOpen})
	if err != nil {
		t.Fatal(err)
	}
	// svc's request on svc's portal; other's request on a portal of svc's.
	a := doorEntry(grant.ModeLink, 8080, &wildAcct)
	a.Request = svcID
	b := doorEntry(grant.ModeLink, 8081, &wildAcct)
	b.Name, b.Request = missingDoor, otherID
	entries := []grant.Entry{static(linkHost, grant.ModeLink, 8080), static("named.example.test", grant.ModeOpen, 8081), a, b}
	const kept = "request kept: the grant holds its identifier on another account's portal"
	w.sendAccepted(t, entries, asFormat(&wildAcct))
	testutil.Eventually(t, within, "the requests dropped", func() bool { return w.log.count(kept) == 1 })
	l := w.pending()
	if len(l) != 2 || !slices.ContainsFunc(l, func(q grant.Request) bool { return q.ID == otherID }) ||
		!slices.ContainsFunc(l, func(q grant.Request) bool { return q.ID == keep }) {
		t.Fatalf("pending after the grant: %+v", l)
	}
	if !logged(w.log, "request dropped: the grant holds its portal", "request="+svcID) ||
		!logged(w.log, "request dropped: the grant holds the name", "name=named.example.test") {
		t.Fatalf("the drops are not logged: %q", w.log.all())
	}
	for _, line := range w.log.all() {
		if strings.Contains(line, kept) && (line != "WARN "+kept+" request="+otherID) {
			t.Fatalf("the kept request logged with more than its id: %q", line)
		}
	}
	w.sendAccepted(t, entries, asFormat(&wildAcct))
	w.waitReport("the second grant reported", func(r *grant.Report) bool { return r.Grant != nil && r.Grant.Serial == w.serial })
	if n := w.log.count(kept); n != 1 {
		t.Fatalf("the kept request logged %d times", n)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a format-2 report with sixteen
// pending requests at their largest, of every new shape, is valid and
// within the report's size.
func TestReportLargestRequests(t *testing.T) {
	s := pending.NewStore()
	route := &grant.Route{Path: "/" + strings.Repeat("p", grant.MaxRoutePath-1),
		Methods: []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}, MaxBody: grant.MaxRouteBody}
	now := time.Unix(1_800_000_000, 0)
	rand := cryptorand.Reader
	for a := range 4 {
		name := "a" + strings.Repeat("b", 28) + "-" + itoa(a)
		acct := grant.Account{Name: name, UID: uint32(3000 + a)}
		for i := range 4 {
			spec := pending.Spec{Mode: grant.ModeLinkKey, Route: route}
			switch i {
			case 0:
				spec.Port = 65535 - a
			case 1:
				spec.Socket = (name + "-" + strings.Repeat("s", 63))[:63]
			default:
				spec.Name = mustName(t, strings.Repeat("n", 61)+itoa(a)+itoa(i)+"."+strings.Repeat("z", 60)+".example.test")
				spec.Port = 60000 + 10*a + i
			}
			if _, err := s.AddSpec(acct, spec, now, rand); err != nil {
				t.Fatalf("request %d of %s: %v", i, name, err)
			}
		}
	}
	r := makeReport(reportInput{portalKey: newUnit(t).keys.Portal.String(), now: now.Unix(), mem: memory{StateCreated: 1}, requests: s.List()})
	b, err := r.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if r.Format != 2 || len(r.Requests) != pending.MaxPending || len(b) > grant.MaxReport {
		t.Fatalf("format %d, %d requests, %d bytes", r.Format, len(r.Requests), len(b))
	}
	if _, err := grant.ParseReport(b); err != nil {
		t.Fatalf("ParseReport: %v", err)
	}
}

// sockWorld is a blue with the real directory of sockets of this test's
// account (testSockets) and the kernel's answers about Unix sockets, which
// the test may replace (kernel).
type sockWorld struct {
	*fixture
	socks  *testSockets
	kernel atomic.Pointer[func(uint32, time.Duration) (UnixSocket, error)]
	asked  atomic.Int64 // questions asked of the kernel about Unix sockets
}

// startSockWorld starts the world with blue as this test's account (whose
// directory of sockets then passes), or, with asker, as account 900, this
// test's account being the account "notes" that asks; the directory, which
// then cannot pass as 900's, is taken as passed.
func startSockWorld(t *testing.T, asker bool) *sockWorld {
	t.Helper()
	if _, err := kernelUnixPeer(time.Now)(1, peerAskLimit); errors.Is(err, errPeerAsk) {
		t.Skipf("the kernel cannot be asked here: %v", err)
	}
	w := &sockWorld{socks: newTestSockets(t)}
	if asker && (w.socks.me == 0 || w.socks.me == selfUID) {
		t.Skip("this test's account cannot ask")
	}
	real := kernelUnixPeer(time.Now)
	w.fixture = startFixture(t, fixtureOpts{config: func(c *Config) {
		w.socks.config(c)
		c.AccountsEvery = time.Hour
		c.ReportSoon = 10 * time.Millisecond
		c.UnixPeerOf = func(ino uint32, limit time.Duration) (UnixSocket, error) {
			w.asked.Add(1)
			if f := w.kernel.Load(); f != nil {
				return (*f)(ino, limit)
			}
			return real(ino, limit)
		}
		if asker {
			me := strconv.Itoa(int(w.socks.me))
			c.UID = func() uint32 { return selfUID }
			c.AccountFile = func() ([]byte, error) {
				return []byte("root:x:0:0:root:/root:/bin/sh\nblue:x:900:900::/:/bin/false\nnotes:x:" + me + ":" + me + "::/:/bin/sh\n"), nil
			}
		}
	}})
	if asker {
		w.blue.impl.sockDir.Store(&socketDir{ok: true, gid: w.socks.gid})
	}
	testutil.Eventually(t, within, "the directory of sockets judged", func() bool {
		d := w.blue.impl.sockDir.Load()
		return d != nil && d.ok
	})
	return w
}

// played makes the kernel's answer about the socket that accepted blue's
// connection edited by edit, the question about blue's own end as the
// kernel gives it.
func (w *sockWorld) played(edit func(*UnixSocket)) {
	real := kernelUnixPeer(time.Now)
	var mine atomic.Uint32
	f := func(ino uint32, limit time.Duration) (UnixSocket, error) {
		u, err := real(ino, limit)
		if mine.CompareAndSwap(0, ino) {
			return u, err
		}
		if err == nil && ino != mine.Load() {
			edit(&u)
		}
		return u, err
	}
	w.kernel.Store(&f)
}

// firstConnection reports whether the next connection ln accepts is the
// test's own: none was made before it (blue's would be queued first).
func firstConnection(t *testing.T, s *testSockets, ln *net.UnixListener, name string) bool {
	t.Helper()
	got := acceptOne(ln)
	c, err := net.Dial("unix", s.path(name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("mark")); err != nil {
		t.Fatal(err)
	}
	c.Close()
	return string(<-got) == "mark"
}

// Proves SPEC §6 ("Proposed for phase M"), against the kernel of this
// machine: socketYours is the serving path's check of a socket with the
// asker as its owner. A socket of the asker's, accepted by its process,
// passes with nothing written; every other case is refused with the
// serving path's own reason: accepted by another account or by root, the
// file another account's, a link, the directory failing its check, a
// kernel too slow, nothing listening, the wrong mode.
func TestSocketYours(t *testing.T) {
	w := startSockWorld(t, false)
	me := w.socks.me
	p := w.blue.impl
	ln := w.socks.listen(t, "svc", 0o660)

	// Proves SPEC §6 ("Proposed for phase M"): the asker's socket, accepted by its process, passes, and nothing is written on the connection.
	got := acceptOne(ln)
	if ok, why := p.socketYours("svc", me); !ok {
		t.Fatalf("refused: %s", why)
	}
	if b := <-got; len(b) != 0 {
		t.Fatalf("blue wrote %d bytes", len(b))
	}
	for _, tc := range []struct {
		what string
		edit func(*UnixSocket)
		why  string
	}{
		// Proves SPEC §6 ("Proposed for phase M"): the file the asker's but accepted by another account's process is refused.
		{"another account", func(u *UnixSocket) { u.UID = 65000 }, ownedReasonNotYours},
		// Proves SPEC §6 ("Proposed for phase M"): accepted by root is refused.
		{"root", func(u *UnixSocket) { u.UID = 0 }, ownedReasonNotYours},
	} {
		w.played(tc.edit)
		got := acceptOne(ln)
		if ok, why := p.socketYours("svc", me); ok || why != tc.why {
			t.Errorf("%s: %v, %q; want %q", tc.what, ok, why, tc.why)
		}
		if b := <-got; len(b) != 0 {
			t.Errorf("%s: blue wrote %d bytes", tc.what, len(b))
		}
	}
	// Proves SPEC §6 ("Proposed for phase M"): a kernel too slow to answer refuses.
	slow := func(uint32, time.Duration) (UnixSocket, error) { return UnixSocket{}, os.ErrDeadlineExceeded }
	w.kernel.Store(&slow)
	got = acceptOne(ln)
	if ok, why := p.socketYours("svc", me); ok || why != ownedReasonKernelSlow {
		t.Errorf("kernel slow: %v, %q", ok, why)
	}
	if b := <-got; len(b) != 0 {
		t.Errorf("kernel slow: blue wrote %d bytes", len(b))
	}
	w.kernel.Store(nil)

	// Refused before any connection: the file is judged first.
	asked := w.asked.Load()
	// Proves SPEC §6 ("Proposed for phase M"): a socket file of another account's is refused.
	if ok, why := p.socketYours("svc", 65000); ok || why != sockReasonNotYours {
		t.Errorf("another's file: %v, %q", ok, why)
	}
	// Proves SPEC §6 ("Proposed for phase M"): a symbolic link is refused.
	if err := os.Symlink(w.socks.path("svc"), w.socks.path("svc-link")); err != nil {
		t.Fatal(err)
	}
	if ok, why := p.socketYours("svc-link", me); ok || why != sockReasonNotSocket {
		t.Errorf("a link: %v, %q", ok, why)
	}
	// Proves SPEC §6 ("Proposed for phase M"): a socket open to others, or closed to blue's group, is refused.
	w.socks.listen(t, "svc-open", 0o666)
	w.socks.listen(t, "svc-closed", 0o600)
	if ok, why := p.socketYours("svc-open", me); ok || why != sockReasonOpenToOthers {
		t.Errorf("mode 0666: %v, %q", ok, why)
	}
	if ok, why := p.socketYours("svc-closed", me); ok || why != sockReasonClosedToBlue {
		t.Errorf("mode 0600: %v, %q", ok, why)
	}
	// Proves SPEC §6 ("Proposed for phase M"): no socket of the name is refused.
	if ok, why := p.socketYours("svc-absent", me); ok || why != sockReasonMissing {
		t.Errorf("absent: %v, %q", ok, why)
	}
	// Proves SPEC §6 ("Proposed for phase M"): the directory of sockets failing its check refuses every socket.
	passed := p.sockDir.Load()
	p.sockDir.Store(&socketDir{reason: "x"})
	if ok, why := p.socketYours("svc", me); ok || why != sockReasonDir {
		t.Errorf("directory: %v, %q", ok, why)
	}
	p.sockDir.Store(passed)
	if w.asked.Load() != asked {
		t.Error("the kernel was asked about a socket refused at its file")
	}
	if !firstConnection(t, w.socks, ln, "svc") {
		t.Error("blue connected to a socket it refused at its file")
	}
	// Proves SPEC §6 ("Proposed for phase M"): a socket file with nothing listening is refused.
	quiet := w.socks.listen(t, "svc-quiet", 0o660)
	quiet.SetUnlinkOnClose(false)
	quiet.Close()
	if ok, why := p.socketYours("svc-quiet", me); ok || why != ownedReasonNoTaker {
		t.Errorf("nothing listening: %v, %q", ok, why)
	}
	// Proves SPEC §6 ("Proposed for phase M"): a socket whose group is not the directory's is refused.
	var otherGID uint32
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if uint32(g) != w.socks.gid {
			otherGID = uint32(g)
			break
		}
	}
	if otherGID == 0 {
		t.Skip("this account has no second group to give a socket")
	}
	w.socks.listen(t, "svc-group", 0o660)
	if err := os.Chown(w.socks.path("svc-group"), -1, int(otherGID)); err != nil {
		t.Fatal(err)
	}
	if ok, why := p.socketYours("svc-group", me); ok || why != sockReasonGroup {
		t.Errorf("another group: %v, %q", ok, why)
	}
}

// Proves SPEC §6 ("Proposed for phase M"), against the kernel of this
// machine: an account asks for a socket named after it (`notes`,
// `notes-api`) that its process serves, and the request is made with
// nothing written on the connection; a socket not named after it
// (`notesapi`, `other`), or not a valid name (`notes-`), is refused before
// any connection is made; a socket the account's file but another's process
// is refused with the one reason "socket not yours", the precise cause in
// blue's log alone.
func TestAskSocket(t *testing.T) {
	w := startSockWorld(t, true)
	me := w.socks.me
	notes := w.socks.listen(t, "notes", 0o660)
	api := w.socks.listen(t, "notes-api", 0o660)

	// Proves SPEC §6 ("Proposed for phase M"): [R-10] a socket named exactly after the account is asked for.
	got := acceptOne(notes)
	id, err := w.blue.Ask(me, AskSpec{Name: mustName(t, "a.example.test"), Socket: "notes", Mode: grant.ModeLink})
	if err != nil {
		t.Fatalf("notes: %v", err)
	}
	if b := <-got; len(b) != 0 {
		t.Fatalf("blue wrote %d bytes", len(b))
	}
	// Proves SPEC §6 ("Proposed for phase M"): [R-10] a socket named after the account and "-" and more is asked for.
	got = acceptOne(api)
	if _, err := w.blue.Ask(me, AskSpec{Name: mustName(t, "b2.example.test"), Socket: "notes-api", Mode: grant.ModeKey, Route: askRoute()}); err != nil {
		t.Fatalf("notes-api: %v", err)
	}
	<-got
	l := w.blue.MyRequests(me)
	if len(l) != 2 || !slices.ContainsFunc(l, func(q grant.Request) bool { return q.ID == id && q.Socket == "notes" && q.Port == 0 }) {
		t.Fatalf("pending: %+v", l)
	}
	w.waitReport("the socket requests reported", func(r *grant.Report) bool { return len(r.Requests) == 2 })

	asked := w.asked.Load()
	for _, tc := range []struct {
		socket string
		want   error
	}{
		// Proves SPEC §6 ("Proposed for phase M"): [R-10] a socket that only begins with the account's name is refused before any connection.
		{"notesapi", ErrSocketNotNamed},
		// Proves SPEC §6 ("Proposed for phase M"): [R-10] another account's name is refused before any connection.
		{"other", ErrSocketNotNamed},
		// Proves SPEC §6 ("Proposed for phase M"): [R-10] the account's name and "-" alone is not a socket's name, refused before any connection.
		{"notes-", ErrRequestSocket},
	} {
		var ln *net.UnixListener
		if tc.socket != "notes-" {
			ln = w.socks.listen(t, tc.socket, 0o660)
		}
		if _, err := w.blue.Ask(me, AskSpec{Name: mustName(t, "c.example.test"), Socket: tc.socket, Mode: grant.ModeLink}); err != tc.want {
			t.Errorf("%s: %v; want %v", tc.socket, err, tc.want)
		}
		if ln != nil && !firstConnection(t, w.socks, ln, tc.socket) {
			t.Errorf("%s: blue connected", tc.socket)
		}
	}
	if w.asked.Load() != asked {
		t.Error("the kernel was asked about a socket refused by its name")
	}

	// Proves SPEC §6 ("Proposed for phase M"): the account's socket file, accepted by another account's process, is "socket not yours"; the log says why.
	w.played(func(u *UnixSocket) { u.UID = 65000 })
	got = acceptOne(notes)
	if _, err := w.blue.Ask(me, AskSpec{Name: mustName(t, "d.example.test"), Socket: "notes", Mode: grant.ModeOpen}); err != ErrSocketNotYours {
		t.Fatalf("accepted by another: %v", err)
	}
	if b := <-got; len(b) != 0 {
		t.Fatalf("blue wrote %d bytes", len(b))
	}
	if !logged(w.log, "request refused", "socket=notes", "reason="+ownedReasonNotYours) {
		t.Fatalf("the log does not say why: %q", w.log.all())
	}
	if ErrSocketNotYours.Error() != "blue: the socket is not yours" {
		t.Fatal("the asker's answer names a cause")
	}
}
