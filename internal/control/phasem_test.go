package control

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

const (
	routeJSON = `{"path":"/v1/x","methods":["GET","POST"],"max_body":1048576}`
	idB       = "fedcba9876543210fedcba9876543210"
)

// registerSeeds and pendingSeeds seed the fuzz tests.
var registerSeeds = []string{
	`{"request":"register","name":"wiki.example.test","port":8080,"mode":"key","route":` + routeJSON + `}`,
	`{"request":"register","name":"wiki.example.test","socket":"notes","mode":"link,key","route":` + routeJSON + `}`,
	`{"request":"register","socket":"notes","mode":"link"}`,
	`{"request":"register","socket":"notes","mode":"open"}`,
	`{"request":"register","port":8080,"mode":"link"}`,
	`{"request":"register","name":"wiki.example.test","port":8080,"socket":"notes","mode":"link"}`,
	`{"request":"register","name":"wiki.example.test","mode":"link"}`,
	`{"request":"register","name":"wiki.example.test","port":8080,"mode":"key"}`,
	`{"request":"register","name":"wiki.example.test","port":8080,"mode":"link","route":` + routeJSON + `}`,
	`{"request":"register","name":"wiki.example.test","port":8080,"mode":"key","route":{"path":"/a","methods":["POST","GET"],"max_body":1}}`,
	`{"request":"register","name":"wiki.example.test","port":8080,"mode":"key","route":null}`,
	`{"request":"register","name":"","port":8080,"mode":"link"}`,
	`{"request":"register-cancel","id":"` + sampleID + `"}`,
	`{"request":"register-cancel","name":"wiki.example.test","id":"` + sampleID + `"}`,
	`{"request":"register-cancel","id":"` + sampleID + `0"}`,
	`{"request":"register-cancel","id":""}`,
	`{"request":"register-cancel"}`,
}

var pendingSeeds = []string{
	`{"requests":[{"name":"","id":"` + sampleID + `","socket":"notes","mode":"key","route":` + routeJSON + `,"expires":5}]}`,
	`{"requests":[{"name":"a.example.test","id":"` + sampleID + `","port":80,"mode":"link","expires":5},{"name":"a.example.test","id":"` + idB + `","port":81,"mode":"link","expires":5}]}`,
	`{"requests":[{"name":"a.example.test","id":"` + idB + `","port":80,"mode":"link","expires":5},{"name":"a.example.test","id":"` + sampleID + `","port":81,"mode":"link","expires":5}]}`,
	`{"requests":[{"name":"","port":80,"mode":"link","expires":5}]}`,
	`{"requests":[{"name":"a.example.test","port":80,"socket":"s","mode":"link","expires":5}]}`,
	`{"requests":[{"name":"a.example.test","mode":"link","expires":5}]}`,
	`{"requests":[{"name":"a.example.test","port":80,"mode":"key","expires":5}]}`,
}

func route() *grant.Route {
	return &grant.Route{Path: "/v1/x", Methods: []string{"GET", "POST"}, MaxBody: 1 << 20}
}

// Proves SPEC §6 ("Proposed for phase M"): requests of today's shape are
// written and read byte for byte as before.
func TestOldShapesUnchanged(t *testing.T) {
	n := mustName(t, "wiki.example.test")
	for _, tc := range []struct{ got, want string }{
		{string(RegisterRequest(n, 8080, ModeLink)), `{"request":"register","name":"wiki.example.test","port":8080,"mode":"link"}`},
		{string(RegisterRequest(n, 1, ModeOpen)), `{"request":"register","name":"wiki.example.test","port":1,"mode":"open"}`},
		{string(RegisterRequestFor(n, 8080, "", ModeLink, nil)), `{"request":"register","name":"wiki.example.test","port":8080,"mode":"link"}`},
		{string(RegisterCancelRequest(n)), `{"request":"register-cancel","name":"wiki.example.test"}`},
	} {
		if tc.got != tc.want {
			t.Fatalf("wrote %s, want %s", tc.got, tc.want)
		}
		if _, err := ParseRequest([]byte(tc.want)); err != nil {
			t.Fatalf("refused %s", tc.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a register request has exactly
// one of a port and a socket, any of the four modes, a route exactly when
// the mode has key access, and no name only when the mode is not open.
func TestRegisterShapes(t *testing.T) {
	const w = "wiki.example.test"
	for _, tc := range []struct {
		name string
		b    string
		ok   bool
	}{
		{"named port link", `{"request":"register","name":"` + w + `","port":8080,"mode":"link"}`, true},
		{"named port open", `{"request":"register","name":"` + w + `","port":8080,"mode":"open"}`, true},
		{"named socket link", `{"request":"register","name":"` + w + `","socket":"notes","mode":"link"}`, true},
		{"named port key", `{"request":"register","name":"` + w + `","port":8080,"mode":"key","route":` + routeJSON + `}`, true},
		{"named socket link,key", `{"request":"register","name":"` + w + `","socket":"notes-api","mode":"link,key","route":` + routeJSON + `}`, true},
		{"unlisted port link", `{"request":"register","port":8080,"mode":"link"}`, true},
		{"unlisted socket key", `{"request":"register","socket":"notes","mode":"key","route":` + routeJSON + `}`, true},
		{"unlisted open", `{"request":"register","port":8080,"mode":"open"}`, false},
		{"unlisted socket open", `{"request":"register","socket":"notes","mode":"open"}`, false},
		{"port and socket", `{"request":"register","name":"` + w + `","port":8080,"socket":"notes","mode":"link"}`, false},
		{"neither", `{"request":"register","name":"` + w + `","mode":"link"}`, false},
		{"port zero", `{"request":"register","name":"` + w + `","port":0,"mode":"link"}`, false},
		{"port 65536", `{"request":"register","name":"` + w + `","port":65536,"mode":"link"}`, false},
		{"socket upper case", `{"request":"register","name":"` + w + `","socket":"Notes","mode":"link"}`, false},
		{"socket leading hyphen", `{"request":"register","name":"` + w + `","socket":"-notes","mode":"link"}`, false},
		{"socket dot", `{"request":"register","name":"` + w + `","socket":"a.b","mode":"link"}`, false},
		{"socket too long", `{"request":"register","name":"` + w + `","socket":"` + strings.Repeat("a", 64) + `","mode":"link"}`, false},
		{"unknown mode", `{"request":"register","name":"` + w + `","port":8080,"mode":"static"}`, false},
		{"no mode", `{"request":"register","name":"` + w + `","port":8080}`, false},
		{"key without route", `{"request":"register","name":"` + w + `","port":8080,"mode":"key"}`, false},
		{"link,key without route", `{"request":"register","name":"` + w + `","port":8080,"mode":"link,key"}`, false},
		{"link with route", `{"request":"register","name":"` + w + `","port":8080,"mode":"link","route":` + routeJSON + `}`, false},
		{"open with route", `{"request":"register","name":"` + w + `","port":8080,"mode":"open","route":` + routeJSON + `}`, false},
		{"route null", `{"request":"register","name":"` + w + `","port":8080,"mode":"key","route":null}`, false},
		{"route path not plain", `{"request":"register","name":"` + w + `","port":8080,"mode":"key","route":{"path":"/a/../b","methods":["GET"],"max_body":1}}`, false},
		{"route no methods", `{"request":"register","name":"` + w + `","port":8080,"mode":"key","route":{"path":"/a","methods":[],"max_body":1}}`, false},
		{"route methods unsorted", `{"request":"register","name":"` + w + `","port":8080,"mode":"key","route":{"path":"/a","methods":["POST","GET"],"max_body":1}}`, false},
		{"route unknown method", `{"request":"register","name":"` + w + `","port":8080,"mode":"key","route":{"path":"/a","methods":["TRACE"],"max_body":1}}`, false},
		{"route body too large", `{"request":"register","name":"` + w + `","port":8080,"mode":"key","route":{"path":"/a","methods":["GET"],"max_body":16777217}}`, false},
		{"route negative body", `{"request":"register","name":"` + w + `","port":8080,"mode":"key","route":{"path":"/a","methods":["GET"],"max_body":-1}}`, false},
		{"route extra field", `{"request":"register","name":"` + w + `","port":8080,"mode":"key","route":{"path":"/a","methods":["GET"],"max_body":1,"x":1}}`, false},
		{"empty name given", `{"request":"register","name":"","port":8080,"mode":"link"}`, false},
		{"invalid name", `{"request":"register","name":"Wiki.example.test","port":8080,"mode":"link"}`, false},
		{"fields in another order", `{"request":"register","name":"` + w + `","mode":"link","port":8080}`, false},
		{"unknown field", `{"request":"register","name":"` + w + `","port":8080,"mode":"link","uid":0}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := ParseRequest([]byte(tc.b))
			if (err == nil) != tc.ok {
				t.Fatalf("ParseRequest(%s) = %v, accepted=%v", tc.b, err, tc.ok)
			}
			if err != nil {
				return
			}
			if r.Kind != RequestRegister || (r.Port != 0) == (r.Socket != "") {
				t.Fatalf("parsed to %+v", r)
			}
			if again := RegisterRequestFor(r.Name, r.Port, r.Socket, r.Mode, r.Route); !bytes.Equal(again, []byte(tc.b)) {
				t.Fatalf("not the one spelling: %s", again)
			}
		})
	}
	r, err := ParseRequest(RegisterRequestFor(names.Name{}, 0, "notes", ModeKey, route()))
	if err != nil || !r.Name.IsZero() || r.Socket != "notes" || r.Route == nil || r.Route.Path != "/v1/x" || r.Mode != ModeKey {
		t.Fatalf("round trip: %+v %v", r, err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a register-cancel request has
// exactly one of a name and an id of 32 lower-case hexadecimal digits.
func TestRegisterCancelShapes(t *testing.T) {
	for _, tc := range []struct {
		name string
		b    string
		ok   bool
	}{
		{"by name", `{"request":"register-cancel","name":"wiki.example.test"}`, true},
		{"by id", `{"request":"register-cancel","id":"` + sampleID + `"}`, true},
		{"both", `{"request":"register-cancel","name":"wiki.example.test","id":"` + sampleID + `"}`, false},
		{"neither", `{"request":"register-cancel"}`, false},
		{"empty id", `{"request":"register-cancel","id":""}`, false},
		{"empty name", `{"request":"register-cancel","name":""}`, false},
		{"id too long", `{"request":"register-cancel","id":"` + sampleID + `0"}`, false},
		{"id too short", `{"request":"register-cancel","id":"0123"}`, false},
		{"id upper case", `{"request":"register-cancel","id":"0123456789ABCDEF0123456789abcdef"}`, false},
		{"id not hex", `{"request":"register-cancel","id":"g123456789abcdef0123456789abcdef"}`, false},
		{"id with a port", `{"request":"register-cancel","id":"` + sampleID + `","port":1}`, false},
		{"invalid name", `{"request":"register-cancel","name":"Wiki.example.test"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := ParseRequest([]byte(tc.b))
			if (err == nil) != tc.ok {
				t.Fatalf("ParseRequest(%s) = %v", tc.b, err)
			}
			if err == nil && (r.Kind != RequestRegisterCancel || (r.ID == "") == r.Name.IsZero()) {
				t.Fatalf("parsed to %+v", r)
			}
		})
	}
	if got := string(RegisterCancelByIDRequest(sampleID)); got != `{"request":"register-cancel","id":"`+sampleID+`"}` {
		t.Fatalf("wrote %s", got)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a pending answer of an older
// daemon (ascending by name, no ids) still validates and is written back
// byte for byte; an entry may have an id, a socket and a route, and an
// unlisted entry an empty name.
func TestPendingShapes(t *testing.T) {
	old := `{"requests":[{"name":"a.example.test","port":8080,"mode":"open","expires":1800000000},{"name":"b.example.test","port":9000,"mode":"link","expires":1800000100}]}`
	p, err := ParsePending([]byte(old))
	if err != nil || len(p.Requests) != 2 || p.Requests[0].ID != "" {
		t.Fatalf("old answer: %v", err)
	}
	if b, _ := p.Marshal(); string(b) != old {
		t.Fatalf("old answer written as %s", b)
	}
	if b, _ := (&Pending{Requests: []PendingInfo{}}).Marshal(); string(b) != `{"requests":[]}` {
		t.Fatalf("empty answer written as %s", b)
	}
	q := func(mod func(*PendingInfo)) PendingInfo {
		e := PendingInfo{Name: "a.example.test", ID: sampleID, Port: 8080, Mode: ModeLink, Expires: 5}
		if mod != nil {
			mod(&e)
		}
		return e
	}
	for _, tc := range []struct {
		name string
		in   []PendingInfo
		ok   bool
	}{
		{"id and port", []PendingInfo{q(nil)}, true},
		{"socket", []PendingInfo{q(func(e *PendingInfo) { e.Port, e.Socket = 0, "notes" })}, true},
		{"key with route", []PendingInfo{q(func(e *PendingInfo) { e.Mode, e.Route = ModeKey, route() })}, true},
		{"link,key with route", []PendingInfo{q(func(e *PendingInfo) { e.Mode, e.Route = ModeLinkKey, route() })}, true},
		{"unlisted", []PendingInfo{q(func(e *PendingInfo) { e.Name = "" })}, true},
		{"same name, ids ascending", []PendingInfo{q(nil), q(func(e *PendingInfo) { e.ID = idB })}, true},
		{"unlisted before named", []PendingInfo{q(func(e *PendingInfo) { e.Name = "" }), q(nil)}, true},
		{"same name, ids descending", []PendingInfo{q(func(e *PendingInfo) { e.ID = idB }), q(nil)}, false},
		{"same name and id", []PendingInfo{q(nil), q(nil)}, false},
		{"same name, no ids", []PendingInfo{q(func(e *PendingInfo) { e.ID = "" }), q(func(e *PendingInfo) { e.ID = "" })}, false},
		{"names descending", []PendingInfo{q(func(e *PendingInfo) { e.Name = "b.example.test" }), q(nil)}, false},
		{"named after unlisted reversed", []PendingInfo{q(nil), q(func(e *PendingInfo) { e.Name = "" })}, false},
		{"unlisted without id", []PendingInfo{q(func(e *PendingInfo) { e.Name, e.ID = "", "" })}, false},
		{"unlisted open", []PendingInfo{q(func(e *PendingInfo) { e.Name, e.Mode = "", ModeOpen })}, false},
		{"invalid name", []PendingInfo{q(func(e *PendingInfo) { e.Name = "A.example.test" })}, false},
		{"invalid id", []PendingInfo{q(func(e *PendingInfo) { e.ID = "abc" })}, false},
		{"port and socket", []PendingInfo{q(func(e *PendingInfo) { e.Socket = "notes" })}, false},
		{"neither", []PendingInfo{q(func(e *PendingInfo) { e.Port = 0 })}, false},
		{"port too large", []PendingInfo{q(func(e *PendingInfo) { e.Port = 65536 })}, false},
		{"bad socket", []PendingInfo{q(func(e *PendingInfo) { e.Port, e.Socket = 0, "No" })}, false},
		{"key without route", []PendingInfo{q(func(e *PendingInfo) { e.Mode = ModeKey })}, false},
		{"link with route", []PendingInfo{q(func(e *PendingInfo) { e.Route = route() })}, false},
		{"bad route", []PendingInfo{q(func(e *PendingInfo) { e.Mode, e.Route = ModeKey, &grant.Route{Path: "x", Methods: []string{"GET"}} })}, false},
		{"unknown mode", []PendingInfo{q(func(e *PendingInfo) { e.Mode = "static" })}, false},
		{"no expiry", []PendingInfo{q(func(e *PendingInfo) { e.Expires = 0 })}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := (&Pending{Requests: tc.in}).Marshal()
			if (err == nil) != tc.ok {
				t.Fatalf("Marshal = %v", err)
			}
			if err != nil {
				return
			}
			got, err := ParsePending(b)
			if err != nil || len(got.Requests) != len(tc.in) {
				t.Fatalf("ParsePending(%s) = %v", b, err)
			}
		})
	}
	var many []PendingInfo
	for i := 0; i <= MaxPending; i++ {
		e := q(nil)
		e.ID = strings.Repeat("0", 31) + "0123456789abcdef"[i%16:i%16+1]
		if i == MaxPending {
			e.ID = strings.Repeat("1", 32)
		}
		many = append(many, e)
	}
	if _, err := (&Pending{Requests: many[:MaxPending]}).Marshal(); err != nil {
		t.Fatalf("16 entries: %v", err)
	}
	if _, err := (&Pending{Requests: many}).Marshal(); err == nil {
		t.Fatal("17 entries accepted")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a names entry may carry the id
// of the request its portal was granted from; the id is 32 lower-case
// hexadecimal digits, and an older daemon's answer without it is read as
// before.
func TestNamesRequestField(t *testing.T) {
	mk := func(req string) *Names {
		n := sampleNames()
		n.Names[0].Request = req
		return n
	}
	b, err := mk(sampleID).Marshal()
	if err != nil || !strings.Contains(string(b), `"request":"`+sampleID+`"`) {
		t.Fatalf("Marshal = %s, %v", b, err)
	}
	if n, err := ParseNames(b); err != nil || n.Names[0].Request != sampleID {
		t.Fatalf("ParseNames: %v", err)
	}
	for _, bad := range []string{"abc", strings.ToUpper(sampleID), sampleID + "0", "g" + sampleID[1:]} {
		if _, err := mk(bad).Marshal(); err == nil {
			t.Fatalf("accepted request %q", bad)
		}
	}
	old, _ := sampleNames().Marshal()
	if strings.Contains(string(old), `"request"`) {
		t.Fatalf("a name without a request id wrote one: %s", old)
	}
	if _, err := ParseNames(old); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the answer to a register request
// is the request's id, for an unlisted request as for a named one.
func TestRegisteredForUnlisted(t *testing.T) {
	b, err := (&Registered{Registered: sampleID}).Marshal()
	if err != nil || string(b) != `{"registered":"`+sampleID+`"}` {
		t.Fatalf("Marshal = %s, %v", b, err)
	}
	if _, err := ParseRegistered(b); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the new reason words are known
// and are written and read as given.
func TestNewReasonWords(t *testing.T) {
	for _, tc := range []struct{ got, word string }{
		{ReasonUnlistedPublic, "unlisted public"},
		{ReasonRouteNotAllowed, "route not allowed"},
		{ReasonNoWildcard, "no wildcard"},
		{ReasonSocketNotAllowed, "socket not allowed"},
		{ReasonSocketNotYours, "socket not yours"},
		{ReasonSocketNotNamed, "socket not named after your account"},
	} {
		if tc.got != tc.word {
			t.Fatalf("reason is %q, want %q", tc.got, tc.word)
		}
		b, err := (&Refusal{Refused: tc.got}).Marshal()
		if err != nil || string(b) != `{"refused":"`+tc.word+`"}` {
			t.Fatalf("Marshal = %s, %v", b, err)
		}
		if r, err := ParseRefusal(b); err != nil || r.Refused != tc.word {
			t.Fatal(err)
		}
	}
	if _, err := (&Refusal{Refused: "socket not mine"}).Marshal(); err == nil {
		t.Fatal("accepted a reason outside the list")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the largest valid register
// request fits MaxRequest, and the largest pending answer (16 entries, each
// with the longest name, an id, a socket and the largest route) fits
// MaxAnswer.
func TestLargestShapesFit(t *testing.T) {
	// Longest name: labels of 63 bytes up to 253 in all.
	long := strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 61)}, ".")
	n, err := names.Parse(long)
	if err != nil {
		t.Fatal(err)
	}
	// The largest path: 256 bytes of '"', each written as two.
	path := "/" + strings.Repeat(`"`, grant.MaxRoutePath-1)
	if !grant.PlainPath(path) {
		t.Fatal("test path is not plain")
	}
	big := &grant.Route{Path: path, Methods: []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}, MaxBody: grant.MaxRouteBody}
	req := RegisterRequestFor(n, 0, strings.Repeat("a", 63), ModeLinkKey, big)
	if len(req) > MaxRequest {
		t.Fatalf("largest register request is %d bytes, over %d", len(req), MaxRequest)
	}
	if _, err := ParseRequest(req); err != nil {
		t.Fatalf("largest register request refused: %v", err)
	}
	t.Logf("largest register request: %d of %d bytes", len(req), MaxRequest)

	var entries []PendingInfo
	for i := 0; i < MaxPending; i++ {
		entries = append(entries, PendingInfo{
			Name: long, ID: strings.Repeat("0", 31) + "0123456789abcdef"[i:i+1], Socket: strings.Repeat("a", 63),
			Mode: ModeLinkKey, Route: big, Expires: 1 << 40,
		})
	}
	b, err := (&Pending{Requests: entries}).Marshal()
	if err != nil {
		t.Fatalf("largest pending answer: %v", err)
	}
	if _, err := ParsePending(b); err != nil {
		t.Fatal(err)
	}
	t.Logf("largest pending answer: %d of %d bytes", len(b), MaxAnswer)
}
