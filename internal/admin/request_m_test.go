package admin

import (
	"crypto/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/registry"
)

// unlistedReq is a format-2 request with no name: an unlisted portal of
// account web:1002 with key access to the socket web-api, over GET and POST
// on /api.
func unlistedReq(n int) grant.Request {
	return grant.Request{
		ID: reqID(n), Socket: "web-api", Mode: grant.ModeKey,
		Route:   &grant.Route{Path: "/api", Methods: []string{"GET", "POST"}, MaxBody: 1 << 20},
		Account: grant.Account{Name: "web", UID: 1002}, Made: 1_799_999_000 + int64(n),
	}
}

const (
	reasonOtherOwner = "another name of this machine with another account leads to this destination"
	reasonOpenShare  = "an open name and a name that is not open cannot lead to one destination"
	reasonFull       = "this machine already holds the most names a machine may (40)"
	reasonRouteGiven = "a route is given exactly when the mode has key"
	reasonRouteRule  = "a route is a plain path, one or more of DELETE GET HEAD OPTIONS PATCH POST PUT, and a body of 0 to 16 MiB"
)

// Proves SPEC §6 ("Proposed for phase M"): a request is judged by the rules `open` applies to the same portal, with one fixed reason for each refusal: an unlisted request needs the machine's wildcard, access that is not public, the options of an unlisted portal of the request's account, a socket named after that account, a port outside the random block, a destination it may share, room for one more name, and never an approval before; a named request is judged as before, with its socket and route; a chosen name under the wildcard never has an unlisted portal's shape.
func TestJudgeRequestPhaseM(t *testing.T) {
	door, err := names.RandomLabel(rand.Reader, names.DoorNameLen)
	if err != nil {
		t.Fatal(err)
	}
	web := &grant.Account{Name: "web", UID: 1002}
	svc := &grant.Account{Name: "svc", UID: 1001}
	base := requestFacts{Zone: testZone, Now: judgeNow, Wildcard: true}
	facts := func(f func(f *requestFacts)) requestFacts {
		out := base
		if f != nil {
			f(&out)
		}
		return out
	}
	unl := func(f func(q *grant.Request)) grant.Request {
		q := unlistedReq(1)
		if f != nil {
			f(&q)
		}
		return q
	}
	named := func(name string, f func(q *grant.Request)) grant.Request {
		q := unlistedReq(1)
		q.Name = name
		if f != nil {
			f(&q)
		}
		return q
	}
	under := func(f *requestFacts) { a := *web; f.Under = &a }
	rows := []struct {
		name string
		q    grant.Request
		f    requestFacts
		want string
	}{
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request with key access to a socket named after its account can be approved.
		{"unlisted socket key", unl(nil), base, ""},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request to a port with link access can be approved.
		{"unlisted port link", unl(func(q *grant.Request) { q.Socket, q.Port, q.Mode, q.Route = "", 8080, grant.ModeLink, nil }), base, ""},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request already approved is not valid: "the request was approved already".
		{"approved", unl(nil), facts(func(f *requestFacts) { f.Approved = true }), reasonApproved},
		// Proves SPEC §6 ("Proposed for phase M"): a lapsed unlisted request has lapsed before anything else.
		{"lapsed", unl(func(q *grant.Request) { q.Made = judgeNow - 7*86400 }), facts(func(f *requestFacts) { f.Approved = true }), reasonLapsed},
		// Proves SPEC §6 ("Proposed for phase M"): an identifier used before for other content is refused first.
		{"reused", unl(nil), facts(func(f *requestFacts) { f.Reused = true }), reasonReused},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request on a machine with no wildcard is not valid.
		{"no wildcard", unl(nil), facts(func(f *requestFacts) { f.Wildcard = false }), reasonNoWildcard},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request with public access is not valid, in the words of open.
		{"unlisted public", unl(func(q *grant.Request) { q.Mode, q.Route = grant.ModeOpen, nil }), base, msgUnlistedPublic},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request's account must be a valid account (CheckOptions with the request's account).
		{"unlisted root", unl(func(q *grant.Request) { q.Account = grant.Account{Name: "root", UID: 1002}; q.Socket = "root" }), base, acctReason},
		// Proves SPEC §6 ("Proposed for phase M"): key access without a route is not valid.
		{"key without route", unl(func(q *grant.Request) { q.Route = nil }), base, reasonRouteGiven},
		// Proves SPEC §6 ("Proposed for phase M"): a route without key access is not valid.
		{"route without key", unl(func(q *grant.Request) { q.Mode = grant.ModeLink }), base, reasonRouteGiven},
		// Proves SPEC §6 ("Proposed for phase M"): a route whose path is not plain is not valid.
		{"route path", unl(func(q *grant.Request) { q.Route = &grant.Route{Path: "api", Methods: []string{"GET"}} }), base, reasonRouteRule},
		// Proves SPEC §6 ("Proposed for phase M"): a route with a method no route allows is not valid.
		{"route method", unl(func(q *grant.Request) { q.Route = &grant.Route{Path: "/a", Methods: []string{"TRACE"}} }), base, reasonRouteRule},
		// Proves SPEC §6 ("Proposed for phase M"): a route whose methods are not in ascending order is not valid, so the methods shown are the methods signed, in their order.
		{"route order", unl(func(q *grant.Request) { q.Route = &grant.Route{Path: "/a", Methods: []string{"POST", "GET"}} }), base, reasonRoute},
		// Proves SPEC §6 ("Proposed for phase M"): a route whose body limit is over 16 MiB is not valid.
		{"route body", unl(func(q *grant.Request) { q.Route.MaxBody = grant.MaxRouteBody + 1 }), base, reasonRouteRule},
		// Proves SPEC §6 ("Proposed for phase M"): a socket name that is not valid is not valid.
		{"socket name", unl(func(q *grant.Request) { q.Socket = "Web_api" }), base, "a socket's name is one label of lower-case letters, digits and hyphens, at most 63 bytes"},
		// Proves SPEC §6 ("Proposed for phase M", R-10): an unlisted request's socket must be named after the asking account.
		{"socket of another", unl(func(q *grant.Request) { q.Socket = "svc-api" }), base, reasonSocketNamed},
		// Proves SPEC §6 ("Proposed for phase M", R-10): a socket named after a longer account's prefix is not the account's.
		{"socket prefix", unl(func(q *grant.Request) { q.Socket = "webby" }), base, reasonSocketNamed},
		// Proves SPEC §6 ("Proposed for phase M"): a request with both a port and a socket is not valid.
		{"port and socket", unl(func(q *grant.Request) { q.Port = 8080 }), base, "a name leads to exactly one of a port and a socket"},
		// Proves SPEC §6 ("Proposed for phase M"): a port inside the wildcard's random port block is not valid.
		{"in block", unl(func(q *grant.Request) { q.Socket, q.Port = "", 20005 }), facts(func(f *requestFacts) { f.BlockFirst, f.BlockLast = 20000, 20010 }), reasonInBlock},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request may share a destination with a name of the same account.
		{"shares with own", unl(nil), facts(func(f *requestFacts) {
			f.Dests = []destFact{{Kind: registry.KindStatic, Mode: grant.ModeLink, Owner: web}}
		}), ""},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request may not share a destination with a name of another account.
		{"shares with other", unl(nil), facts(func(f *requestFacts) {
			f.Dests = []destFact{{Kind: registry.KindFixed, Mode: grant.ModeLink, Owner: svc}}
		}), reasonOtherOwner},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request may not share a destination with an open name.
		{"shares with open", unl(nil), facts(func(f *requestFacts) {
			f.Dests = []destFact{{Kind: registry.KindStatic, Mode: grant.ModeOpen, Owner: web}}
		}), reasonOpenShare},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request on a machine that holds 40 names is not valid.
		{"full", unl(nil), facts(func(f *requestFacts) { f.Held = grant.MaxNames }), reasonFull},
		// Proves SPEC §6 ("Proposed for phase M"): a named request to a socket with key access and a route can be approved.
		{"named socket key", named("notes.example.test", nil), base, ""},
		// Proves SPEC §6 ("Proposed for phase M", R-10): a named request's socket must be named after the asking account.
		{"named socket of another", named("notes.example.test", func(q *grant.Request) { q.Socket = "svc" }), base, reasonSocketNamed},
		// Proves SPEC §6 ("Proposed for phase M"): a named request may not share a destination with a name of another account.
		{"named shares", named("notes.example.test", nil), facts(func(f *requestFacts) {
			f.Dests = []destFact{{Kind: registry.KindStatic, Mode: grant.ModeKey, Owner: svc}}
		}), reasonOtherOwner},
		// Proves SPEC §6 ("Proposed for phase M"): a named request's route is judged as open judges it.
		{"named route", named("notes.example.test", func(q *grant.Request) { q.Route = nil }), base, reasonRouteGiven},
		// Proves SPEC §6 ("Proposed for phase M"): a named request still breaks a rule of a name before it exists.
		{"named exists", named("notes.example.test", nil), facts(func(f *requestFacts) { f.Exists = true }), msgNameExists},
		// Proves SPEC §6 ("Proposed for phase M"): a chosen name under the wildcard, of the wildcard's account, to a socket with a route can be approved.
		{"under socket key", named("notes.apps.example.test", nil), facts(under), ""},
		// Proves SPEC §6 ("Proposed for phase M", R-10): a chosen name under the wildcard leads to a socket named after the account.
		{"under socket of another", named("notes.apps.example.test", func(q *grant.Request) { q.Socket = "svc-x" }), facts(under), reasonSocketNamed},
		// Proves SPEC §6 ("Proposed for phase M", R-13): a chosen name under the wildcard with an unlisted portal's shape is not valid.
		{"under door shaped", named(door+".apps.example.test", nil), facts(under), reasonDoorShaped},
		// Proves SPEC §6 ("Proposed for phase M", R-13): the same answer whether or not such a portal exists.
		{"under door shaped exists", named(door+".apps.example.test", nil), facts(func(f *requestFacts) { under(f); f.Exists = true }), reasonDoorShaped},
		// Proves SPEC §6 ("Proposed for phase M"): a chosen name under the wildcard may not share a destination with another account's name.
		{"under shares", named("notes.apps.example.test", nil), facts(func(f *requestFacts) {
			under(f)
			f.Dests = []destFact{{Kind: registry.KindFixed, Mode: grant.ModeKey, Owner: svc}}
		}), reasonOtherOwner},
		// Proves SPEC §6 ("Proposed for phase M"): a chosen name under the wildcard on a full machine is not valid.
		{"under full", named("notes.apps.example.test", nil), facts(func(f *requestFacts) { under(f); f.Held = grant.MaxNames }), reasonFull},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			if got := judgeRequest(row.q, row.f); got != row.want {
				t.Fatalf("got %q, want %q", got, row.want)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase M"): requests prints, tab-separated, <machine>/<id8>, the name or `unlisted`, `port <n>` or `socket <name>`, the access, `<METHODS> <path>` or `-`, <account>:<uid> and the time made, each value from the report cleaned.
func TestRequestLineShapes(t *testing.T) {
	q := unlistedReq(1)
	made := "made " + rfc3339(q.Made)
	named := req(2, "notes.example.test", grant.ModeLink, 8080, "svc", 1001)
	both := unlistedReq(3)
	both.Name, both.Mode = "notes.example.test", grant.ModeLinkKey
	both.Route = &grant.Route{Path: "/", Methods: []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}, MaxBody: 0}
	for _, row := range []struct {
		q    grant.Request
		want string
	}{
		{q, "b1/10000000\tunlisted\tsocket web-api\tkey\tGET,POST /api\tweb:1002\t" + made},
		{named, "b1/20000000\tnotes.example.test\tport 8080\tlink\t-\tsvc:1001\tmade " + rfc3339(named.Made)},
		{both, "b1/30000000\tnotes.example.test\tsocket web-api\tlink+key\tDELETE,GET,HEAD,OPTIONS,PATCH,POST,PUT /\tweb:1002\tmade " + rfc3339(both.Made)},
	} {
		if got := requestLine("b1", row.q, ""); got != row.want {
			t.Errorf("got  %q\nwant %q", got, row.want)
		}
	}
	// Hostile values in every new field are cleaned and stay in their column.
	bad := unlistedReq(1)
	bad.Socket = "web\x1b[2J\tx"
	bad.Route = &grant.Route{Path: "/a\n\x07b\tc", Methods: []string{"GE\rT", "PO\x00ST"}, MaxBody: 1}
	bad.Account.Name = "w\x1beb"
	line := requestLine("b1", bad, "")
	for i := 0; i < len(line); i++ {
		if line[i] != '\t' && (line[i] < 0x20 || line[i] > 0x7e) {
			t.Fatalf("%q", line)
		}
	}
	if f := strings.Split(line, "\t"); len(f) != 7 {
		t.Fatalf("%d fields: %q", len(f), line)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): approve shows every field that will be signed before it asks, each cleaned: where the portal leads, the route, the body limit in bytes and the longest life of a key for key access, and for an unlisted request that a random name will be made.
func TestApprovalLinesShowEverySignedField(t *testing.T) {
	q := unlistedReq(1)
	want := []string{
		"machine: b1",
		"request: " + q.ID + ", made " + rfc3339(q.Made),
		"account: web (1002)",
		"leads to: socket web-api",
		"portal: unlisted (a random name will be made)",
		"access: key",
		"route: GET,POST /api",
		"body limit: 1048576 bytes",
		"longest key life: keys never expire",
	}
	if got := approvalLines("b1", q, 0); !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	if got := approvalLines("b1", q, 90*86400); got[8] != "longest key life: 90d" {
		t.Fatalf("%q", got[8])
	}
	if got := approvalLines("b1", q, 5400); got[8] != "longest key life: 1h30m0s" {
		t.Fatalf("%q", got[8])
	}
	bad := q
	bad.Socket = "web\x1b[2J"
	bad.Route = &grant.Route{Path: "/a\n\x07b", Methods: []string{"GE\rT"}, MaxBody: 1}
	for _, line := range approvalLines("b1", bad, 0) {
		for i := 0; i < len(line); i++ {
			if line[i] < 0x20 || line[i] > 0x7e {
				t.Fatalf("%q", line)
			}
		}
	}
}

// reqWorld is a fmtWorld whose machine b1 reports the requests qs in a
// report of format 2, and the operator has run `requests`.
func reqWorld(t *testing.T, gateway2 bool, qs ...grant.Request) *fmtWorld {
	t.Helper()
	w := newFmtWorld(t, false)
	if gateway2 {
		w.gatewayReads2()
	}
	w.clk.Advance(time.Second)
	w.refresh("b1", func(r *grant.Report) { r.Format = 2; r.Requests = append([]grant.Request{}, qs...) })
	w.must(0, "requests")
	return w
}

// againM makes red relay a newer format-2 report of b1 holding qs.
func (w *fmtWorld) againM(qs ...grant.Request) {
	w.t.Helper()
	w.again(func(r *grant.Report) { r.Format = 2; r.Requests = append([]grant.Request{}, qs...) })
}

// Proves SPEC §6 ("Proposed for phase M"): approving an unlisted request for a socket with key access makes a random name under the wildcard exactly as open does, of the request's account, prints `opened <name>` and what open prints with the next-step line naming the request's account, and signs a format-2 grant whose unlisted entry carries the request's account, the request's identifier, its socket, its route and the longest life given; closing it puts the grant back in format 1.
func TestApproveUnlistedSocketKey(t *testing.T) {
	q := unlistedReq(1)
	w := reqWorld(t, true, q)
	if got := lines(w.must(0, "requests").out); !slices.Equal(got, []string{requestLine("b1", q, "")}) {
		t.Fatalf("%q", got)
	}
	r := w.must(0, "approve", "b1/"+reqID(1)[:8], "--key-max-ttl", "90d", "--yes")
	t.Logf("approve printed:\n%s", r.out)
	out := lines(r.out)
	shown := approvalLines("b1", q, 90*86400)
	if !slices.Equal(out[:len(shown)], shown) {
		t.Fatalf("%q", r.out)
	}
	opened, ok := strings.CutPrefix(out[len(shown)], "opened ")
	if !ok || out[len(shown)+1] != opened || !strings.HasSuffix(opened, ".apps.example.test") {
		t.Fatalf("%q", r.out)
	}
	label, _, _ := strings.Cut(opened, ".")
	if !names.IsRandomLabel(label, names.DoorNameLen) {
		t.Fatalf("not an unlisted name: %q", opened)
	}
	if got := lastLines(r.out, 1)[0]; got != "Next, on b1 as web: portal-blue key new "+opened {
		t.Fatalf("%q", got)
	}
	if !strings.Contains(r.out, "the account web makes one with `portal-blue key new "+opened+"`") {
		t.Fatalf("the access note: %q", r.out)
	}
	g, _ := w.lastGrant("b1")
	if g.Format != 2 || g.LowestFormat() != 2 || g.OldestFormat != 1 {
		t.Fatalf("format %d", g.Format)
	}
	var e *grant.Entry
	for i := range g.Entries {
		if g.Entries[i].Name == opened {
			e = &g.Entries[i]
		}
	}
	if e == nil || !e.Door || e.Account == nil || *e.Account != q.Account || e.Request != q.ID ||
		e.Socket != "web-api" || e.Port != 0 || e.Mode != grant.ModeKey || e.KeyMaxTTL != 90*86400 ||
		e.Route == nil || e.Route.Path != "/api" || !slices.Equal(e.Route.Methods, []string{"GET", "POST"}) || e.Route.MaxBody != 1<<20 {
		t.Fatalf("entry %+v", e)
	}
	w.withReg(func(reg *registry.Registry) {
		acts, err := reg.Actions(1)
		if err != nil || len(acts) != 1 || !strings.Contains(acts[0].Text, "open "+opened+" on b1 by approval of request "+q.ID) {
			t.Fatalf("%+v %v", acts, err)
		}
	})
	// Closed, nothing else needs format 2: the grant is format 1 again.
	w.clk.Advance(time.Second)
	w.must(0, "close", opened)
	if g, _ := w.lastGrant("b1"); g.Format != 1 {
		t.Fatalf("format %d after close", g.Format)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): without --key-max-ttl the keys of a portal approved from a request never expire, as with open.
func TestApproveKeysNeverExpireByDefault(t *testing.T) {
	w := reqWorld(t, true, unlistedReq(1))
	r := w.must(0, "approve", "b1/"+reqID(1), "--yes")
	if !strings.Contains(r.out, "\nlongest key life: keys never expire\n") {
		t.Fatalf("%q", r.out)
	}
	g, _ := w.lastGrant("b1")
	for _, e := range g.Entries {
		if e.Request == reqID(1) && e.KeyMaxTTL != 0 {
			t.Fatalf("%+v", e)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): --key-max-ttl is a usage error, with a fixed text and nothing changed, for a request whose access has no key, and one that is not a duration is a usage error before anything is read.
func TestApproveKeyTTLNeedsKey(t *testing.T) {
	link := unlistedReq(1)
	link.Mode, link.Route = grant.ModeLink, nil
	w := reqWorld(t, true, link)
	before := w.snapshot()
	r := w.run("approve", "b1/"+reqID(1), "--key-max-ttl", "90d", "--yes")
	if r.code != exitUsage || r.out != "" || r.err != "portalgun: "+msgTTLNeedsKey+"\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	for _, bad := range []string{"0d", "x", "1.5s", "-1h"} {
		r = w.run("approve", "b1/"+reqID(1), "--key-max-ttl", bad, "--yes")
		if r.code != exitUsage || r.out != "" || r.err != "portalgun: "+msgBadTTL+"\n" {
			t.Fatalf("%s: %d %q %q", bad, r.code, r.out, r.err)
		}
	}
	if after := w.snapshot(); after != before {
		t.Fatalf("changed: %+v %+v", before, after)
	}
	w.must(0, "approve", "b1/"+reqID(1), "--yes")
}

// Proves SPEC §6 ("Proposed for phase M", B-7, R-2): an unlisted request is refused with open's words, before its lines are shown and with nothing recorded, signed or pushed, while the gateway is not known to read format 2.
func TestApproveUnlistedFormatRefusal(t *testing.T) {
	w := reqWorld(t, false, unlistedReq(1))
	w.refused(msgGatewayOld, "approve", "b1/"+reqID(1), "--yes")
	w.gatewayReads2()
	w.clk.Advance(time.Second)
	w.refresh("b1", func(r *grant.Report) { r.Format = 2; r.Requests = []grant.Request{unlistedReq(1)} })
	w.must(0, "approve", "b1/"+reqID(1), "--yes")
}

// Proves SPEC §6 ("Proposed for phase M", R-3): a named request under the wildcard, to a socket with key access and a route, is approved as open makes the same portal, with no request identifier on its entry, and the grant stays format 1 when nothing else needs 2.
func TestApproveNamedSocketRoute(t *testing.T) {
	q := unlistedReq(1)
	q.Name, q.Socket, q.Account = "notes.apps.example.test", "svc-notes", grant.Account{Name: "svc", UID: 1001}
	w := reqWorld(t, false, q)
	r := w.must(0, "approve", "b1/"+reqID(1), "--yes")
	for _, want := range []string{"leads to: socket svc-notes\n", "portal: notes.apps.example.test\n", "route: GET,POST /api\n", "body limit: 1048576 bytes\n"} {
		if !strings.Contains(r.out, want) {
			t.Fatalf("no %q in %q", want, r.out)
		}
	}
	if strings.Contains(r.out, "opened ") {
		t.Fatalf("%q", r.out)
	}
	if got := lastLines(r.out, 1)[0]; got != "Next, on b1 as svc: portal-blue key new notes.apps.example.test" {
		t.Fatalf("%q", got)
	}
	g, _ := w.lastGrant("b1")
	if g.Format != 1 {
		t.Fatalf("format %d", g.Format)
	}
	for _, e := range g.Entries {
		if e.Name == "notes.apps.example.test" && (e.Request != "" || e.Account != nil || e.Socket != "svc-notes" || e.Route == nil || e.Route.Path != "/api") {
			t.Fatalf("%+v", e)
		}
	}
	w.withReg(func(reg *registry.Registry) {
		n, err := reg.GetName("notes.apps.example.test")
		if err != nil || n.RequestID != "" {
			t.Fatalf("%+v %v", n, err)
		}
	})
}

// Proves SPEC §6 ("Proposed for phase M"): what approve signs is what requests listed: a newer report that carries the same identifier with any field changed (the socket, the route's path, a method changed, added or removed, the body limit, a name given or taken away) is refused as an identifier used for another request, with nothing changed.
func TestApproveBindsEveryNewField(t *testing.T) {
	namedQ := unlistedReq(2)
	namedQ.Name = "notes.example.test"
	for _, row := range []struct {
		name string
		from grant.Request
		mut  func(q *grant.Request)
	}{
		{"socket", unlistedReq(1), func(q *grant.Request) { q.Socket = "web-other" }},
		{"socket to port", unlistedReq(1), func(q *grant.Request) { q.Socket, q.Port = "", 8080 }},
		{"route path", unlistedReq(1), func(q *grant.Request) { q.Route.Path = "/admin" }},
		{"method changed", unlistedReq(1), func(q *grant.Request) { q.Route.Methods = []string{"GET", "PUT"} }},
		{"method added", unlistedReq(1), func(q *grant.Request) { q.Route.Methods = []string{"DELETE", "GET", "POST"} }},
		{"method removed", unlistedReq(1), func(q *grant.Request) { q.Route.Methods = []string{"GET"} }},
		{"body limit", unlistedReq(1), func(q *grant.Request) { q.Route.MaxBody = 1<<20 + 1 }},
		{"access", unlistedReq(1), func(q *grant.Request) { q.Mode = grant.ModeLinkKey }},
		{"name given", unlistedReq(1), func(q *grant.Request) { q.Name = "notes.example.test" }},
		{"name taken away", namedQ, func(q *grant.Request) { q.Name = "" }},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := reqWorld(t, true, row.from)
			changed := row.from
			changed.Route = &grant.Route{Path: row.from.Route.Path, Methods: slices.Clone(row.from.Route.Methods), MaxBody: row.from.Route.MaxBody}
			row.mut(&changed)
			w.againM(changed)
			w.refused(msgReqNotValid+reasonReused, "approve", "b1/"+changed.ID, "--yes")
			if got := lines(w.must(0, "requests").out); !slices.Equal(got, []string{requestLine("b1", changed, reasonReused)}) {
				t.Fatalf("%q", got)
			}
			w.refused(msgReqNotValid+reasonReused, "approve", "b1/"+changed.ID, "--yes")
		})
	}
}

// Proves SPEC §6 ("Proposed for phase M"): an unlisted request approved once cannot be approved again while the machine keeps listing it: requests marks it and approve refuses it, with nothing changed.
func TestApproveUnlistedOnce(t *testing.T) {
	q := unlistedReq(1)
	w := reqWorld(t, true, q)
	w.must(0, "approve", "b1/"+reqID(1), "--yes")
	w.againM(q)
	if got := lines(w.must(0, "requests").out); !slices.Equal(got, []string{requestLine("b1", q, reasonApproved)}) {
		t.Fatalf("%q", got)
	}
	w.refused(msgReqNotValid+reasonApproved, "approve", "b1/"+reqID(1), "--yes")
}

// Proves SPEC §6 ("Proposed for phase M"): an unlisted request is approved only from the machine's newest report: one older than a report already seen is refused, and a request of another machine never resolves under this one.
func TestApproveUnlistedStaleAndOtherMachine(t *testing.T) {
	q := unlistedReq(1)
	w := reqWorld(t, true, q)
	old := w.entries["b1"].report
	w.againM()
	w.must(0, "requests")
	w.entries["b1"].report = old
	w.refused(strings.TrimSuffix(strings.TrimPrefix(wantNotNewest, "portalgun: "), "\n"), "approve", "b1/"+reqID(1), "--yes")

	w = reqWorld(t, true)
	w.clk.Advance(time.Second)
	w.refresh("b2", func(r *grant.Report) { r.Format = 2; r.Requests = []grant.Request{q} })
	w.must(0, "requests")
	w.refused(msgNoRequest, "approve", "b1/"+reqID(1), "--yes")
}

// Proves SPEC §6 ("Proposed for phase M"): dismiss hides an unlisted request by <machine>/<id>, and a newer report that still holds it does not bring it back.
func TestDismissUnlisted(t *testing.T) {
	q := unlistedReq(1)
	w := reqWorld(t, true, q)
	if d := w.must(0, "dismiss", "b1/"+reqID(1)[:8]); d.out != "request "+q.ID+" dismissed\n" {
		t.Fatalf("%q", d.out)
	}
	w.againM(q)
	if r := w.must(0, "requests"); r.out != "" {
		t.Fatalf("%q", r.out)
	}
}

// Proves SPEC §6 ("Proposed for phase M", R-3): a grant needs format 2 when an unlisted portal records a request, and an entry of a format-2 grant carries the request's identifier; in format 1 no entry does.
func TestGrantCarriesRequest(t *testing.T) {
	a := &grant.Account{Name: "svc", UID: 1001}
	w := registry.Name{Name: wildName, Kind: registry.KindWildcard, Account: a}
	d := registry.Name{Name: "d.apps.example.test", Kind: registry.KindFixed, Door: true, Mode: grant.ModeLink, Port: 81, Account: a, RequestID: reqID(1)}
	if !needsFormat2([]registry.Name{w, d}) {
		t.Fatal("a request on an unlisted portal of the wildcard's account needs no format 2")
	}
	plain := d
	plain.RequestID = ""
	if needsFormat2([]registry.Name{w, plain}) {
		t.Fatal("format 2 with no request")
	}
	entries, _, _ := grantEntries([]registry.Name{w, d}, true)
	if len(entries) != 1 || entries[0].Request != reqID(1) {
		t.Fatalf("%+v", entries)
	}
	entries, _, _ = grantEntries([]registry.Name{w, d}, false)
	if entries[0].Request != "" {
		t.Fatalf("%+v", entries)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): whatever a report's request holds, requests prints it on one line of printable ASCII in its columns, approve's lines are printable ASCII, and judging it never fails and never repeats it.
func FuzzRequestShown(f *testing.F) {
	f.Add("", "web-api", 0, "key", "/api", "GET,POST", int64(1<<20), "web", uint32(1002))
	f.Add("a\x1b[2J.example.test", "", 8080, "link", "", "", int64(0), "s\tv", uint32(0))
	f.Fuzz(func(t *testing.T, name, socket string, port int, mode, path, methods string, body int64, acct string, uid uint32) {
		q := grant.Request{ID: reqID(1), Name: name, Port: port, Socket: socket, Mode: grant.Mode(mode),
			Account: grant.Account{Name: acct, UID: uid}, Made: judgeNow - 60}
		if path != "" || methods != "" {
			q.Route = &grant.Route{Path: path, Methods: strings.Split(methods, ","), MaxBody: body}
		}
		line := requestLine("b1", q, "x")
		if n := len(strings.Split(line, "\t")); n != 8 {
			t.Fatalf("%d columns: %q", n, line)
		}
		for _, l := range append(approvalLines("b1", q, 0), line) {
			for i := 0; i < len(l); i++ {
				if l[i] != '\t' && (l[i] < 0x20 || l[i] > 0x7e) {
					t.Fatalf("%q", l)
				}
			}
		}
		why := judgeRequest(q, requestFacts{Zone: testZone, Now: judgeNow, Wildcard: true})
		for _, s := range []string{name, socket, path, acct} {
			// Fixed texts are printable: a value with a byte that is not
			// can only be found in the reason by being repeated.
			if strings.ContainsFunc(s, func(c rune) bool { return c < 0x20 || c > 0x7e }) && strings.Contains(why, s) {
				t.Fatalf("the reason %q repeats %q", why, s)
			}
		}
	})
}
