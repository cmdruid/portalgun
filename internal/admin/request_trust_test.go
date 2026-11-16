package admin

import (
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// Proves SPEC §6 ("Proposed for phase M"): a prefix that once named a request of a machine never names another: a request dismissed, replaced by one whose identifier starts alike and brought back, is not approved by the prefix requests showed, with or without --yes; requests shows as many digits as tell the two apart; and a dismissed request is approved by its full identifier only.
func TestApprovePrefixNeverSwapped(t *testing.T) {
	evil := unlistedReq(1)
	evil.ID = "abcd1234" + strings.Repeat("e", 24)
	evil.Route = &grant.Route{Path: "/", Methods: []string{"DELETE", "GET", "POST", "PUT"}, MaxBody: 16 << 20}
	benign := unlistedReq(2)
	benign.ID = "abcd1234" + strings.Repeat("0", 24)
	w := reqWorld(t, true, evil) // listed once
	w.must(0, "dismiss", "b1/"+evil.ID)
	w.againM(benign)
	if got := w.must(0, "requests").out; got != "b1/abcd12340\tunlisted\tsocket web-api\tkey\tGET,POST /api\tweb:1002\tmade 2027-01-15T07:43:22Z\n" {
		t.Fatalf("requests printed %q", got)
	}
	w.againM(evil) // the machine swaps them back
	const many = "refused: the identifier given starts more than one request of the machine; give more of it"
	w.refused(many, "approve", "b1/abcd1234", "--yes")
	w.refused(many, "dismiss", "b1/abcd1234")
	before := w.snapshot()
	if r := w.runIn("y\n", "approve", "b1/abcd1234"); r.code != exitFail || r.out != "" || r.err != "portalgun: "+many+"\n" {
		t.Fatalf("asked: %d %q %q", r.code, r.out, r.err)
	}
	if w.snapshot() != before {
		t.Fatal("changed")
	}
	const dismissed = "refused: that request was dismissed; a dismissed request is approved only by its full identifier"
	w.refused(dismissed, "approve", "b1/abcd1234e", "--yes")
	w.refused(dismissed, "approve", "b1/abcd1234"+strings.Repeat("e", 23), "--yes")
	if g, _ := w.lastGrant("b1"); g != nil {
		for _, e := range g.Entries {
			if e.Request != "" {
				t.Fatalf("signed request %s", e.Request)
			}
		}
	}
	// The full identifier of a request listed before it was dismissed still
	// approves it.
	r := w.must(0, "approve", "b1/"+evil.ID, "--yes")
	if !strings.Contains(r.out, "\nroute: DELETE,GET,POST,PUT /\n") || !strings.Contains(r.out, "\nopened ") {
		t.Fatalf("%q", r.out)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a request's prefix names it only among the requests of that machine: one that starts no identifier remembered for the machine or in its report is none.
func TestApprovePrefixNamesNoForgottenRequest(t *testing.T) {
	q := unlistedReq(1)
	w := reqWorld(t, true, q)
	w.refused("refused: the machine's newest report holds no such request", "approve", "b1/10000001", "--yes")
}

// Proves SPEC §6 ("Proposed for phase M"): a route's path is shown whole, so two routes that differ only after 200 characters never show alike, in requests or in what approve prints.
func TestRouteShownWhole(t *testing.T) {
	a, b := unlistedReq(1), unlistedReq(1)
	p := "/" + strings.Repeat("a", 199)
	a.Route = &grant.Route{Path: p + "/public", Methods: []string{"GET"}}
	b.Route = &grant.Route{Path: p + "/admin", Methods: []string{"GET"}}
	if grant.CheckRoute(a.Mode, a.Route) != nil || grant.CheckRoute(b.Mode, b.Route) != nil {
		t.Fatal("routes not valid")
	}
	if got := strings.Split(requestLine("b1", a, ""), "\t")[4]; got != "GET "+p+"/public" {
		t.Fatalf("%q", got)
	}
	if got := approvalLines("b1", b, 0)[6]; got != "route: GET "+p+"/admin" {
		t.Fatalf("%q", got)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): every field approve signs is shown in full for the largest value each may have: an account name of 32 characters, a socket of 63, a name of 253, a path of 256, every method and the largest body limit.
func TestApprovalLinesLargestValues(t *testing.T) {
	acct := strings.Repeat("a", 32)
	socket := acct + "-" + strings.Repeat("s", 30)
	name := strings.Repeat(strings.Repeat("n", 62)+".", 3) + strings.Repeat("e", 59) + ".test"
	path := "/" + strings.Repeat("p", 253) + `"]`
	q := grant.Request{
		ID: "0123456789abcdef0123456789abcdef", Name: name, Socket: socket, Mode: grant.ModeLinkKey,
		Route:   &grant.Route{Path: path, Methods: []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}, MaxBody: 16 << 20},
		Account: grant.Account{Name: acct, UID: 4294967295}, Made: 1_799_999_001,
	}
	if _, err := names.Parse(name); err != nil || len(name) != 253 || len(socket) != 63 || len(path) != 256 ||
		!grant.ValidSocketName(socket) || !grant.SocketNamedAfter(socket, acct) || grant.ValidAccount(q.Account) != nil ||
		grant.CheckRoute(q.Mode, q.Route) != nil {
		t.Fatalf("not the largest valid values: %v", err)
	}
	want := []string{
		"machine: b1",
		"request: 0123456789abcdef0123456789abcdef, made 2027-01-15T07:43:21Z",
		"account: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa (4294967295)",
		"leads to: socket aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ssssssssssssssssssssssssssssss",
		"portal: " + strings.Repeat("n", 62) + "." + strings.Repeat("n", 62) + "." + strings.Repeat("n", 62) + "." + strings.Repeat("e", 59) + ".test",
		"access: link+key",
		"route: DELETE,GET,HEAD,OPTIONS,PATCH,POST,PUT /" + strings.Repeat("p", 253) + `"]`,
		"body limit: 16777216 bytes",
		"longest key life: 3650d",
	}
	if got := approvalLines("b1", q, 3650*86400); !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	row := "b1/01234567\t" + strings.Repeat("n", 62) + "." + strings.Repeat("n", 62) + "." + strings.Repeat("n", 62) + "." + strings.Repeat("e", 59) + ".test" +
		"\tsocket aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ssssssssssssssssssssssssssssss\tlink+key\tDELETE,GET,HEAD,OPTIONS,PATCH,POST,PUT /" + strings.Repeat("p", 253) + `"]` +
		"\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:4294967295\tmade 2027-01-15T07:43:21Z"
	if got := requestLine("b1", q, ""); got != row {
		t.Fatalf("got  %q\nwant %q", got, row)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a request approved once is never approved again for that machine, also after the portal it made is closed, for an unlisted request and a named one alike.
func TestApproveNeverAgainAfterClose(t *testing.T) {
	q := unlistedReq(1)
	w := reqWorld(t, true, q)
	r := w.must(0, "approve", "b1/"+q.ID, "--yes")
	opened, ok := strings.CutPrefix(lines(r.out)[9], "opened ")
	if !ok {
		t.Fatalf("%q", r.out)
	}
	w.must(0, "close", opened)
	w.againM(q)
	if got := w.must(0, "requests").out; !strings.HasSuffix(got, "\tnot valid: the request was approved already\n") {
		t.Fatalf("%q", got)
	}
	w.refused("refused: the request is not valid: the request was approved already", "approve", "b1/"+q.ID, "--yes")

	named := req(2, "notes.example.test", grant.ModeLink, 9191, "svc", 1001)
	w = reqWorld(t, true, named)
	w.must(0, "approve", "b1/"+named.ID, "--yes")
	w.must(0, "close", "notes.example.test")
	w.againM(named)
	if got := w.must(0, "requests").out; !strings.HasSuffix(got, "\tnot valid: the request was approved already\n") {
		t.Fatalf("%q", got)
	}
	w.refused("refused: the request is not valid: the request was approved already", "approve", "b1/"+named.ID, "--yes")
}

// Proves SPEC §6 ("Proposed for phase M"): when the answer to approve's question is not read from a terminal, what approve prints next begins on a line of its own.
func TestApproveAnswerEndsTheLine(t *testing.T) {
	q := unlistedReq(1)
	w := reqWorld(t, true, q)
	r := w.runIn("y\n", "approve", "b1/"+q.ID[:8])
	if r.code != exitOK {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	out := lines(r.out)
	if len(out) < 11 || out[9] != "Sign and publish? [y/N] " || !strings.HasPrefix(out[10], "opened ") {
		t.Fatalf("%q", r.out)
	}
	w = reqWorld(t, true, q)
	r = w.runIn("n\n", "approve", "b1/"+q.ID[:8])
	if r.code != exitFail || !strings.HasSuffix(r.out, "longest key life: keys never expire\nSign and publish? [y/N] \n") || r.err != "not approved\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
}
