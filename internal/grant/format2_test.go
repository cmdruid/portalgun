package grant

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// format2Grant is a valid format-2 grant: a chosen name and an unlisted
// portal under the wildcard, the unlisted portal with an account and a
// request id of its own, beside static names and random names.
func format2Grant(t testing.TB) *Grant {
	g := validGrant(t)
	g.Format = 2
	g.Entries = []Entry{
		{Kind: KindFixed, Name: "a.w.example.test", Mode: ModeLink, Port: 8080, Generation: 1},
		{Kind: KindFixed, Name: doorLabel1 + ".w.example.test", Mode: ModeKey, Port: 8090, KeyGeneration: 1,
			Route: &Route{Path: "/", Methods: []string{"POST"}}, Door: true,
			Account: &Account{Name: "dave", UID: 1003}, Request: hexID(9)},
		{Kind: KindStatic, Name: "app.example.test", Mode: ModeOpen, Port: 3000, Account: &Account{Name: "alice", UID: 1000}},
		{Kind: KindFixed, Name: "b.w.example.test", Mode: ModeOpen, Port: 8081},
		{Kind: KindStatic, Name: "web.example.test", Mode: ModeLink, Port: 3001, Generation: 4},
		{Kind: KindRandom, Names: []string{rname1 + ".w.example.test", rname2 + ".w.example.test"}, FirstPort: 20000, LastPort: 20010},
	}
	return g
}

// issuerFormat2Grant is a valid format-2 grant whose wildcard has an issuer
// of its own and no account: each unlisted portal carries its own.
func issuerFormat2Grant(t testing.TB) *Grant {
	g := issuerGrant(t)
	g.Format = 2
	g.WildcardAccount = nil
	g.Entries[0].Account = &Account{Name: "dave", UID: 1003}
	g.Entries[0].Request = hexID(1)
	g.Entries[2].Account = &Account{Name: "erin", UID: 1004}
	return g
}

// Proves SPEC §6 ("Proposed for phase M"): a format-2 grant carries an
// unlisted portal's own account and request id, a wildcard with an issuer of
// its own may have no account, and a format-2 grant keeps oldest_format 1.
func TestFormat2GrantAccepted(t *testing.T) {
	for _, g := range []*Grant{format2Grant(t), issuerFormat2Grant(t)} {
		p, err := g.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(p), `{"format":2,"oldest_format":1,`) {
			t.Fatalf("payload: %s", p)
		}
		if !strings.Contains(string(p), `"door":true,"request":"`) {
			t.Fatalf("request id not written: %s", p)
		}
		back, err := ParseGrant(p)
		if err != nil {
			t.Fatal(err)
		}
		again, err := back.Marshal()
		if err != nil || !bytes.Equal(again, p) {
			t.Fatalf("round trip changed the grant: %v", err)
		}
	}
	if strings.Contains(string(canonical(issuerFormat2Grant(t))), "wildcard_account") {
		t.Fatal("an absent wildcard account is written")
	}
}

func TestFormat2GrantRefusals(t *testing.T) {
	door := 1 // the unlisted entry of format2Grant
	rows := []grantRow{
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted entry carries an account of its own.
		{"unlisted without account", func(g *Grant) { g.Entries[door].Account = nil }, false, ruleDoorNoAccount},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted entry's mode is not open.
		{"unlisted open", func(g *Grant) {
			e := &g.Entries[door]
			e.Mode, e.KeyGeneration, e.Route = ModeOpen, 0, nil
		}, false, ruleDoorOpen},
		// Proves SPEC §6 ("Proposed for phase M"): a chosen name under the wildcard carries no account of its own.
		{"chosen with account", func(g *Grant) { g.Entries[0].Account = &Account{Name: "dave", UID: 1003} }, false, ruleChosenAccount},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted entry's account is valid as any account.
		{"unlisted account uid 0", func(g *Grant) { g.Entries[door].Account.UID = 0 }, false, ruleAccountUID},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted entry's account name follows the pattern.
		{"unlisted account name", func(g *Grant) { g.Entries[door].Account.Name = "Dave" }, false, ruleAccountName},
		// Proves SPEC §6 ("Proposed for phase M"): a wildcard has an account unless it has an issuer of its own.
		{"wildcard without account or issuer", func(g *Grant) { g.WildcardAccount = nil }, false, ruleWildcardNoAcctIssuer},
		// Proves SPEC §6 ("Proposed for phase M"): a wildcard account without a wildcard is still refused.
		{"wildcard account without wildcard", func(g *Grant) {
			g.Wildcard = ""
			g.Entries = []Entry{g.Entries[2], g.Entries[4]}
		}, false, ruleWildcardAcctNone},
		// Proves SPEC §6 ("Proposed for phase M"): a request id is 32 lower-case hex digits (upper case).
		{"request upper case", func(g *Grant) { g.Entries[door].Request = strings.ToUpper(hexID(0xabc)) }, false, ruleRequestID},
		// Proves SPEC §6 ("Proposed for phase M"): a request id is 32 lower-case hex digits (too short).
		{"request short", func(g *Grant) { g.Entries[door].Request = hexID(1)[1:] }, false, ruleRequestID},
		// Proves SPEC §6 ("Proposed for phase M"): a request id is 32 lower-case hex digits (not hex).
		{"request not hex", func(g *Grant) { g.Entries[door].Request = strings.Repeat("g", 32) }, false, ruleRequestID},
		// Proves SPEC §6 ("Proposed for phase M"): a request id is on unlisted entries only (a static entry).
		{"request on static", func(g *Grant) { g.Entries[2].Request = hexID(2) }, false, ruleEntryRequestPlace},
		// Proves SPEC §6 ("Proposed for phase M"): a request id is on unlisted entries only (a chosen name).
		{"request on chosen", func(g *Grant) { g.Entries[0].Request = hexID(2) }, false, ruleEntryRequestPlace},
		// Proves SPEC §6 ("Proposed for phase M"): a request id is on unlisted entries only (the random entry).
		{"request on random", func(g *Grant) { g.Entries[5].Request = hexID(2) }, false, ruleRandomExtra},
		// Proves SPEC §6 ("Proposed for phase M"): a request id never appears twice in a grant.
		{"request twice", func(g *Grant) {
			g.Entries = append(g.Entries[:5:5], Entry{Kind: KindFixed, Name: doorLabel2 + ".w.example.test", Mode: ModeLink, Port: 8091,
				Generation: 1, Door: true, Account: &Account{Name: "erin", UID: 1004}, Request: hexID(9)}, g.Entries[5])
			g.Entries[4], g.Entries[5] = g.Entries[5], g.Entries[4]
		}, false, ruleEntryRequestDup},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			g := format2Grant(t)
			r.mutate(g)
			err := g.Validate()
			wantRefusal(t, err, r.format, r.rule)
			if p, err := g.Marshal(); err == nil || p != nil {
				t.Fatal("Marshal wrote an invalid grant")
			}
			if _, err := ParseGrant(canonical(g)); err == nil {
				t.Fatal("ParseGrant accepted an invalid grant")
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a format-1 grant carrying any
// field or shape of format 2 is refused, under the rule text format 1 has
// always used where there is one.
func TestFormat1RefusesFormat2Shapes(t *testing.T) {
	rows := []struct {
		name   string
		grant  func(t testing.TB) *Grant
		mutate func(g *Grant)
		rule   string
	}{
		// Proves SPEC §6 ("Proposed for phase M"): format 1 refuses an account on an unlisted entry.
		{"unlisted with account", format2Grant, func(g *Grant) { g.Entries[1].Request = "" }, ruleFixedAccount},
		// Proves SPEC §6 ("Proposed for phase M"): format 1 refuses an account on a chosen name.
		{"chosen with account", validGrant, func(g *Grant) { g.Entries[0].Account = &Account{Name: "dave", UID: 1003} }, ruleFixedAccount},
		// Proves SPEC §6 ("Proposed for phase M"): format 1 refuses a request id.
		{"request id", format2Grant, func(g *Grant) { g.Entries[1].Account = nil }, ruleEntryRequestOld},
		// Proves SPEC §6 ("Proposed for phase M"): format 1 refuses a request id on a static entry too.
		{"request id on static", validGrant, func(g *Grant) { g.Entries[1].Request = hexID(1) }, ruleEntryRequestOld},
		// Proves SPEC §6 ("Proposed for phase M"): format 1 refuses a wildcard without an account, even with an issuer.
		{"issuer wildcard without account", issuerGrant, func(g *Grant) { g.WildcardAccount = nil }, ruleWildcardNoAcct},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			g := r.grant(t)
			r.mutate(g)
			g.Format = 1
			wantRefusal(t, g.Validate(), false, r.rule)
			if _, err := ParseGrant(canonical(g)); err == nil {
				t.Fatal("ParseGrant accepted it")
			}
		})
	}
	// Format 1 keeps its own rules: an unlisted portal of mode open without
	// an account of its own is valid in format 1, and not in format 2.
	g := validGrant(t)
	g.Entries[2] = Entry{Kind: KindFixed, Name: doorLabel2 + ".w.example.test", Mode: ModeOpen, Port: 8081, Door: true}
	if err := g.Validate(); err != nil {
		t.Fatalf("format 1 refuses an open unlisted portal: %v", err)
	}
	g.Format = 2
	wantRefusal(t, g.Validate(), false, ruleDoorNoAccount)
}

// Proves SPEC §6 ("Proposed for phase M"): a grant is written in the lowest
// format that can carry it, and format 2 only for a field of format 2.
func TestGrantLowestFormat(t *testing.T) {
	rows := []struct {
		name   string
		grant  func(t testing.TB) *Grant
		mutate func(g *Grant)
		want   int
	}{
		{"format-1 grant", validGrant, func(*Grant) {}, 1},
		{"format-1 grant with an unlisted portal", issuerGrant, func(*Grant) {}, 1},
		{"a static entry's account", validGrant, func(g *Grant) { g.Entries[1].Account = &Account{Name: "x", UID: 5} }, 1},
		{"no wildcard", validGrant, func(g *Grant) { g.Wildcard, g.WildcardAccount, g.Entries = "", nil, []Entry{} }, 1},
		{"format-2 grant", format2Grant, func(*Grant) {}, 2},
		{"unlisted account only", format2Grant, func(g *Grant) { g.Entries[1].Request = "" }, 2},
		{"request only", format2Grant, func(g *Grant) { g.Entries[1].Account = nil }, 2},
		{"wildcard without account", issuerGrant, func(g *Grant) { g.WildcardAccount = nil }, 2},
		{"chosen name with account", validGrant, func(g *Grant) { g.Entries[0].Account = &Account{Name: "x", UID: 5} }, 2},
		{"format field ignored", format2Grant, func(g *Grant) {
			g.Entries[1].Account, g.Entries[1].Request = nil, ""
		}, 1},
	}
	for _, r := range rows {
		g := r.grant(t)
		r.mutate(g)
		if got := g.LowestFormat(); got != r.want {
			t.Errorf("%s: LowestFormat %d, want %d", r.name, got, r.want)
		}
	}
	if (*Grant)(nil).LowestFormat() != 1 {
		t.Error("nil grant")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): MarshalAs writes a grant in the
// format given, keeps oldest_format 1, and leaves the grant as it was; a
// format-1 grant written as format 1 is byte for byte what Marshal writes.
func TestGrantMarshalAs(t *testing.T) {
	g := validGrant(t)
	one, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	as1, err := g.MarshalAs(g.LowestFormat())
	if err != nil || !bytes.Equal(as1, one) {
		t.Fatalf("MarshalAs(1) differs from Marshal: %v", err)
	}
	as2, err := g.MarshalAs(2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(as2, bytes.Replace(one, []byte(`{"format":1,`), []byte(`{"format":2,`), 1)) {
		t.Fatalf("MarshalAs(2) changed more than the format: %s", as2)
	}
	if g.Format != 1 || g.OldestFormat != 1 {
		t.Fatal("MarshalAs changed the grant")
	}
	f2 := format2Grant(t)
	f2.Format = 1
	if _, err := f2.MarshalAs(1); err == nil {
		t.Fatal("a grant needing format 2 was written as format 1")
	}
	p, err := f2.MarshalAs(f2.LowestFormat())
	if err != nil || !strings.HasPrefix(string(p), `{"format":2,"oldest_format":1,`) {
		t.Fatalf("MarshalAs(LowestFormat) of a format-2 grant: %s, %v", p, err)
	}
	if _, err := g.MarshalAs(NewestFormat + 1); err == nil {
		t.Fatal("MarshalAs wrote a format nobody reads")
	}
	if _, err := (*Grant)(nil).MarshalAs(1); err == nil {
		t.Fatal("MarshalAs of nil")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the owner of a static name is its
// account; of a fixed name its own account if it has one, else the
// wildcard's; of a random name the wildcard's.
func TestGrantOwner(t *testing.T) {
	g := format2Grant(t)
	wild := g.WildcardAccount
	rows := []struct {
		name  string
		entry *Entry
		want  *Account
	}{
		{"static with account", &g.Entries[2], g.Entries[2].Account},
		{"static without account", &g.Entries[4], nil},
		{"chosen fixed", &g.Entries[0], wild},
		{"unlisted with account", &g.Entries[1], g.Entries[1].Account},
		{"random", &g.Entries[5], wild},
		{"unknown kind", &Entry{Kind: "other"}, nil},
		{"nil entry", nil, nil},
	}
	for _, r := range rows {
		if got := g.Owner(r.entry); got != r.want {
			t.Errorf("%s: owner %v, want %v", r.name, got, r.want)
		}
	}
	unlisted := &Entry{Kind: KindFixed, Door: true}
	if got := g.Owner(unlisted); got != wild {
		t.Errorf("unlisted without account: %v, want the wildcard's", got)
	}
	ig := issuerFormat2Grant(t)
	if got := ig.Owner(&ig.Entries[0]); got != ig.Entries[0].Account {
		t.Errorf("unlisted under an issuer wildcard: %v", got)
	}
	if got := ig.Owner(&Entry{Kind: KindRandom}); got != nil {
		t.Errorf("random under a wildcard without account: %v", got)
	}
	if (*Grant)(nil).Owner(&g.Entries[0]) != nil {
		t.Error("nil grant")
	}
}

// format2Report is a valid format-2 report holding an old-shaped request, an
// unlisted request on a socket with key access, and a named one with link
// and key on a port.
func format2Report(t testing.TB) *Report {
	r := validReport(t)
	r.Format = 2
	r.Requests = append(r.Requests,
		Request{ID: hexID(4), Port: 0, Socket: "dave-hook", Mode: ModeKey,
			Route:   &Route{Path: "/hook", Methods: []string{"POST"}, MaxBody: 1 << 20},
			Account: Account{Name: "dave", UID: 1003}, Made: 1400},
		Request{ID: hexID(5), Name: "k.example.test", Port: 4000, Mode: ModeLinkKey,
			Route:   &Route{Path: "/", Methods: []string{"GET", "POST"}},
			Account: Account{Name: "dave", UID: 1003}, Made: 1450},
		Request{ID: hexID(6), Port: 4001, Mode: ModeLink, Account: Account{Name: "erin", UID: 1004}, Made: 1500},
	)
	return r
}

// Proves SPEC §6 ("Proposed for phase M"): a format-2 report's requests
// carry sockets, routes, every mode and unlisted portals; a request of the
// old shape is written as format 1 wrote it.
func TestFormat2ReportAccepted(t *testing.T) {
	r := format2Report(t)
	p, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseReport(p)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := back.Marshal(); err != nil || !bytes.Equal(again, p) {
		t.Fatalf("round trip changed the report: %v", err)
	}
	if !strings.Contains(string(p), `{"id":"`+hexID(4)+`","name":"","port":0,"socket":"dave-hook","mode":"key","route":{"path":"/hook","methods":["POST"],"max_body":1048576},`) {
		t.Fatalf("payload: %s", p)
	}
	old, _ := json.Marshal(r.Requests[0])
	want := `{"id":"` + hexID(1) + `","name":"x.example.test","port":2000,"mode":"open","account":{"name":"alice","uid":1000},"made":1100}`
	if string(old) != want {
		t.Fatalf("old-shaped request written as %s", old)
	}
}

func TestFormat2ReportRefusals(t *testing.T) {
	const sock, named = 3, 4 // the socket request and the named key request
	rows := []struct {
		name   string
		mutate func(r *Report)
		rule   string
	}{
		// Proves SPEC §6 ("Proposed for phase M"): a request's socket is named after its account: another account's name is refused.
		{"socket of another account", func(r *Report) { r.Requests[sock].Socket = "erin" }, ruleRequestSocketAccount},
		// Proves SPEC §6 ("Proposed for phase M"): a socket that only starts with the account's name, with no hyphen, is refused.
		{"socket prefix without hyphen", func(r *Report) { r.Requests[sock].Socket = "davehook" }, ruleRequestSocketAccount},
		// Proves SPEC §6 ("Proposed for phase M"): a request's chosen name whose first label has an unlisted portal's shape is refused.
		{"name of an unlisted shape", func(r *Report) { r.Requests[named].Name = "abcdefghijklmnopqrstuvwxyz.w.example.test" }, ruleRequestDoorName},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request with open mode is refused.
		{"unlisted open", func(r *Report) { r.Requests[5].Mode = ModeOpen }, ruleRequestUnlistedOpen},
		// Proves SPEC §6 ("Proposed for phase M"): a request has exactly one of a port and a socket (both).
		{"port and socket", func(r *Report) { r.Requests[sock].Port = 2000 }, ruleRequestDestOne},
		// Proves SPEC §6 ("Proposed for phase M"): a request has exactly one of a port and a socket (neither).
		{"neither port nor socket", func(r *Report) { r.Requests[5].Port = 0 }, ruleRequestPort},
		// Proves SPEC §6 ("Proposed for phase M"): a request's port is from 1024 to 65535.
		{"port 1023", func(r *Report) { r.Requests[named].Port = 1023 }, ruleRequestPort},
		// Proves SPEC §6 ("Proposed for phase M"): a request's socket is a valid socket name.
		{"socket name", func(r *Report) { r.Requests[sock].Socket = "Hook" }, ruleRequestSocket},
		// Proves SPEC §6 ("Proposed for phase M"): a request's socket is a valid socket name (a path).
		{"socket path", func(r *Report) { r.Requests[sock].Socket = "../x" }, ruleRequestSocket},
		// Proves SPEC §6 ("Proposed for phase M"): a request's mode is one of the four.
		{"mode unknown", func(r *Report) { r.Requests[named].Mode = "key,link" }, ruleMode},
		// Proves SPEC §6 ("Proposed for phase M"): a request's name, if given, is a valid name.
		{"name invalid", func(r *Report) { r.Requests[named].Name = "-x.example.test" }, ruleRequestName},
		// Proves SPEC §6 ("Proposed for phase M"): a request with key access has a route.
		{"key without route", func(r *Report) { r.Requests[sock].Route = nil }, ruleRoute},
		// Proves SPEC §6 ("Proposed for phase M"): a request without key access has no route.
		{"link with route", func(r *Report) {
			r.Requests[5].Route = &Route{Path: "/", Methods: []string{"GET"}}
		}, ruleRoute},
		// Proves SPEC §6 ("Proposed for phase M"): a request's route path is a plain path.
		{"route path", func(r *Report) { r.Requests[sock].Route.Path = "/a/../b" }, ruleRoutePath},
		// Proves SPEC §6 ("Proposed for phase M"): a request's route path is at most 256 bytes.
		{"route path 257", func(r *Report) { r.Requests[sock].Route.Path = "/" + strings.Repeat("a", 256) }, ruleRoutePath},
		// Proves SPEC §6 ("Proposed for phase M"): a request's route methods are known, ascending and distinct.
		{"route methods", func(r *Report) { r.Requests[sock].Route.Methods = []string{"POST", "GET"} }, ruleRouteMethods},
		// Proves SPEC §6 ("Proposed for phase M"): a request's route methods are not empty.
		{"route no methods", func(r *Report) { r.Requests[sock].Route.Methods = []string{} }, ruleRouteMethods},
		// Proves SPEC §6 ("Proposed for phase M"): a request's route body limit is from 0 to 16 MiB.
		{"route body", func(r *Report) { r.Requests[sock].Route.MaxBody = MaxRouteBody + 1 }, ruleRouteBody},
		// Proves SPEC §6 ("Proposed for phase M"): format-2 requests keep the limit of four from one uid.
		{"five from one uid", func(r *Report) {
			for i := range r.Requests {
				r.Requests[i].Account = Account{Name: "dave", UID: 1003}
			}
		}, ruleRequestUID},
		// Proves SPEC §6 ("Proposed for phase M"): a format-1 report's request carries no socket.
		{"format 1 socket", func(r *Report) {
			r.Format = 1
			r.Requests = r.Requests[:1]
			r.Requests[0].Port, r.Requests[0].Socket = 0, "alice-hook"
		}, ruleRequestOld},
		// Proves SPEC §6 ("Proposed for phase M"): a format-1 report's request carries no route.
		{"format 1 route", func(r *Report) {
			r.Format = 1
			r.Requests = r.Requests[:1]
			r.Requests[0].Route = &Route{Path: "/", Methods: []string{"GET"}}
		}, ruleRequestOld},
		// Proves SPEC §6 ("Proposed for phase M"): a format-1 report's request names its name.
		{"format 1 unlisted", func(r *Report) {
			r.Format = 1
			r.Requests = r.Requests[:1]
			r.Requests[0].Name, r.Requests[0].Mode = "", ModeLink
		}, ruleRequestName},
		// Proves SPEC §6 ("Proposed for phase M"): a format-1 report's request is of mode open or link.
		{"format 1 key mode", func(r *Report) {
			r.Format = 1
			r.Requests = r.Requests[:1]
			r.Requests[0].Mode = ModeKey
		}, ruleRequestMode},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r := format2Report(t)
			row.mutate(r)
			wantRefusal(t, r.Validate(), false, row.rule)
			if _, err := ParseReport(canonical(r)); err == nil {
				t.Fatal("ParseReport accepted it")
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a request's route has at most 256
// bytes of path and names at most 8 methods. CheckRoute keeps both: if the
// grant's own limits are ever raised, this fails and the request needs
// limits of its own.
func TestRequestRouteLimits(t *testing.T) {
	if MaxRoutePath > 256 {
		t.Fatalf("MaxRoutePath %d: a request's path would exceed 256 bytes", MaxRoutePath)
	}
	if len(routeMethods) > 8 {
		t.Fatalf("%d known methods: a request could name more than 8", len(routeMethods))
	}
	all := &Route{Path: "/" + strings.Repeat("a", 255), Methods: append([]string(nil), routeMethods...), MaxBody: MaxRouteBody}
	if err := CheckRoute(ModeKey, all); err != nil {
		t.Fatalf("the largest route is refused: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): CheckRoute is the grant's route
// rule: a route exactly with key access, and a valid one.
func TestCheckRoute(t *testing.T) {
	ok := &Route{Path: "/v1/", Methods: []string{"GET"}, MaxBody: 0}
	rows := []struct {
		name string
		mode Mode
		r    *Route
		rule string
	}{
		{"key with route", ModeKey, ok, ""},
		{"link,key with route", ModeLinkKey, ok, ""},
		{"open without route", ModeOpen, nil, ""},
		{"link without route", ModeLink, nil, ""},
		{"key without route", ModeKey, nil, ruleRoute},
		{"open with route", ModeOpen, ok, ruleRoute},
		{"bad path", ModeKey, &Route{Path: "v1", Methods: []string{"GET"}}, ruleRoutePath},
		{"unknown method", ModeKey, &Route{Path: "/", Methods: []string{"TRACE"}}, ruleRouteMethods},
		{"negative body", ModeKey, &Route{Path: "/", Methods: []string{"GET"}, MaxBody: -1}, ruleRouteBody},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			err := CheckRoute(r.mode, r.r)
			if r.rule == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			wantRefusal(t, err, false, r.rule)
		})
	}
}

// worstRequests2 returns the 16 largest requests of format 2: a name of 253
// bytes, a socket of 63, the longest mode, and a route whose path is 256
// bytes that JSON writes as two each ('"'), naming every method, with the
// largest body; four for each of four accounts with the longest names.
func worstRequests2() []Request {
	const big = int64(9223372036854775807)
	route := &Route{Path: "/" + strings.Repeat(`"`, MaxRoutePath-1), Methods: append([]string(nil), routeMethods...), MaxBody: MaxRouteBody}
	out := make([]Request, 16)
	for i := range out {
		out[i] = Request{ID: hexID(i + 1), Name: worstStatic(1)[0], Socket: strings.Repeat("a", 32) + "-" + strings.Repeat("s", 30), Mode: ModeLinkKey,
			Route: route, Account: Account{Name: strings.Repeat("a", 32), UID: uint32(4294967290 - i/4)}, Made: big}
	}
	return out
}

// Proves SPEC §6 ("Proposed for phase M"): the largest valid format-2
// report, for a grant of MaxNames static names and 256 random names with 16
// requests at their largest, fits in MaxReport, so blue can always sign it.
//
// It does NOT fit in nine tenths of MaxReport, the margin the format-1
// report keeps (TestWorstReportFitsAtMaxNames): that is a question for the
// owner, reported with step M1 of phase M.
func TestWorstReportFormat2FitsMaxReport(t *testing.T) {
	r := worstReport(t, MaxNames)
	r.Format = 2
	r.Requests = worstRequests2()
	out, err := r.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	t.Logf("worst format-2 report: %d bytes; nine tenths of MaxReport is %d", len(out), MaxReport*9/10)
	if len(out) > MaxReport {
		t.Fatalf("report is %d bytes; more than MaxReport", len(out))
	}
	if _, err := ParseReport(out); err != nil {
		t.Fatalf("ParseReport: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a socket asked for is named
// exactly as its account or as its account, a hyphen and more; and a name
// is of an unlisted portal's shape when its first label is 26 random
// characters.
func TestSocketNamedAfterAndDoorShaped(t *testing.T) {
	for _, tc := range []struct {
		socket, account string
		want            bool
	}{
		{"notes", "notes", true}, {"notes-api", "notes", true}, {"notes-", "notes", false},
		{"notesapi", "notes", false}, {"note", "notes", false}, {"other", "notes", false},
		{"", "", false}, {"x", "", false}, {"notes-notes", "notes", true},
	} {
		if got := SocketNamedAfter(tc.socket, tc.account); got != tc.want {
			t.Errorf("SocketNamedAfter(%q, %q) = %v", tc.socket, tc.account, got)
		}
	}
	for name, want := range map[string]bool{
		"abcdefghijklmnopqrstuvwxyz.w.example.test":  true,
		"abcdefghijklmnopqrstuvwxy.w.example.test":   false,
		"abcdefghijklmnopqrstuvwxyza.w.example.test": false,
		"app.example.test":                           false,
		"not a name":                                 false,
	} {
		if got := DoorShaped(name); got != want {
			t.Errorf("DoorShaped(%q) = %v", name, got)
		}
	}
}
