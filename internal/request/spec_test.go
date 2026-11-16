package request

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

const doorLabelName = "abcdefghijklmnopqrstuvwxyz.w.example.test"

func keyRoute() *grant.Route {
	return &grant.Route{Path: "/hook", Methods: []string{"POST"}, MaxBody: 1 << 20}
}

func other() grant.Account { return grant.Account{Name: "other", UID: 1002} }

func TestAddSpecRefusals(t *testing.T) {
	zero := names.Name{}
	named := mustName(t, "a.example.test")
	rows := []struct {
		name  string
		asker grant.Account
		spec  Spec
		want  error
	}{
		// Proves SPEC §6 ("Proposed for phase M"): a mode other than the four is refused.
		{"mode", svc(), Spec{Name: named, Port: 8080, Mode: "login"}, ErrMode},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request with open mode is refused.
		{"unlisted open", svc(), Spec{Port: 8080, Mode: grant.ModeOpen}, ErrUnlistedOpen},
		// Proves SPEC §6 ("Proposed for phase M"): key access without a route is refused.
		{"key without route", svc(), Spec{Name: named, Port: 8080, Mode: grant.ModeKey}, ErrRoute},
		// Proves SPEC §6 ("Proposed for phase M"): a route without key access is refused.
		{"route without key", svc(), Spec{Name: named, Port: 8080, Mode: grant.ModeLink, Route: keyRoute()}, ErrRoute},
		// Proves SPEC §6 ("Proposed for phase M"): a route that is not valid is refused.
		{"route invalid", svc(), Spec{Name: named, Port: 8080, Mode: grant.ModeKey, Route: &grant.Route{Path: "/a/../b", Methods: []string{"GET"}}}, ErrRoute},
		// Proves SPEC §6 ("Proposed for phase M"): a request for both a port and a socket is refused.
		{"port and socket", svc(), Spec{Name: named, Port: 8080, Socket: "svc", Mode: grant.ModeLink}, ErrDestination},
		// Proves SPEC §6 ("Proposed for phase M"): a request for neither a port nor a socket is refused.
		{"neither", svc(), Spec{Name: named, Mode: grant.ModeLink}, ErrDestination},
		// Proves SPEC §6 ("Proposed for phase M"): a socket name that is not valid is refused.
		{"socket invalid", svc(), Spec{Name: named, Socket: "Svc", Mode: grant.ModeLink}, ErrSocket},
		// Proves SPEC §6 ("Proposed for phase M"): a socket name with a path in it is refused.
		{"socket path", svc(), Spec{Name: named, Socket: "../svc", Mode: grant.ModeLink}, ErrSocket},
		// Proves SPEC §6 ("Proposed for phase M"): a privileged port is refused.
		{"port", svc(), Spec{Name: named, Port: 80, Mode: grant.ModeLink}, ErrPort},
		// Proves SPEC §6 ("Proposed for phase M"): a socket named after another account is refused.
		{"socket of another", svc(), Spec{Name: named, Socket: "other", Mode: grant.ModeLink}, ErrSocketAccount},
		// Proves SPEC §6 ("Proposed for phase M"): a socket that starts with the account's name but no hyphen is refused.
		{"socket prefix", svc(), Spec{Name: named, Socket: "svcx", Mode: grant.ModeLink}, ErrSocketAccount},
		// Proves SPEC §6 ("Proposed for phase M"): a socket named after the account of another asker's prefix is refused.
		{"socket of a longer account", svc(), Spec{Name: named, Socket: "svc2-x", Mode: grant.ModeLink}, ErrSocketAccount},
		// Proves SPEC §6 ("Proposed for phase M"): a chosen name of an unlisted portal's shape is refused.
		{"door shaped name", svc(), Spec{Name: mustName(t, doorLabelName), Port: 8080, Mode: grant.ModeLink}, ErrNameNotAllowed},
		// Proves SPEC §6: root cannot ask.
		{"root", grant.Account{Name: "root", UID: 1005}, Spec{Name: named, Port: 8080, Mode: grant.ModeLink}, ErrAccount},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted request is valid with a port and link access (no name is not an error).
		{"unlisted link ok", svc(), Spec{Name: zero, Port: 8080, Mode: grant.ModeLink}, nil},
		// Proves SPEC §6 ("Proposed for phase M"): a socket named exactly as the account is accepted.
		{"socket exact", svc(), Spec{Name: named, Socket: "svc", Mode: grant.ModeLink}, nil},
		// Proves SPEC §6 ("Proposed for phase M"): a socket named as the account, a hyphen and more, with key access and a route, is accepted.
		{"socket key", svc(), Spec{Name: zero, Socket: "svc-api", Mode: grant.ModeLinkKey, Route: keyRoute()}, nil},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s := NewStore()
			q, err := s.AddSpec(row.asker, row.spec, t0(), &counter{})
			if !errors.Is(err, row.want) && !(row.want == nil && err == nil) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			if err != nil {
				if s.Len() != 0 {
					t.Fatal("refused but stored")
				}
				if strings.Contains(err.Error(), "example") {
					t.Fatal("the error repeats the input")
				}
				return
			}
			if l := s.List(); s.Len() != 1 || l[0].ID != q.ID || l[0].Socket != q.Socket || l[0].Name != q.Name {
				t.Fatalf("stored %v", s.List())
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the same account may not have two
// pending requests for one destination, a port or a socket; another account
// may use the port (a shared destination is the admin's to judge).
func TestOneDestination(t *testing.T) {
	s := NewStore()
	rnd := &counter{}
	add := func(a grant.Account, name string, port int, socket string) error {
		var n names.Name
		if name != "" {
			n = mustName(t, name)
		}
		_, err := s.AddSpec(a, Spec{Name: n, Port: port, Socket: socket, Mode: grant.ModeLink}, t0(), rnd)
		return err
	}
	if err := add(svc(), "a.example.test", 8080, ""); err != nil {
		t.Fatal(err)
	}
	if err := add(svc(), "b.example.test", 8080, ""); !errors.Is(err, ErrNameAsked) {
		t.Fatalf("same port, another name: %v", err)
	}
	if err := add(svc(), "", 8080, ""); !errors.Is(err, ErrNameAsked) {
		t.Fatalf("same port, unlisted: %v", err)
	}
	if err := add(other(), "b.example.test", 8080, ""); err != nil {
		t.Fatalf("another account, same port: %v", err)
	}
	if err := add(svc(), "", 0, "svc"); err != nil {
		t.Fatal(err)
	}
	if err := add(svc(), "c.example.test", 0, "svc"); !errors.Is(err, ErrNameAsked) {
		t.Fatalf("same socket: %v", err)
	}
	if err := add(svc(), "", 0, "svc-b"); err != nil {
		t.Fatalf("another socket: %v", err)
	}
	if err := add(svc(), "a.example.test", 0, "svc-c"); !errors.Is(err, ErrNameAsked) {
		t.Fatalf("same name: %v", err)
	}
	// Two unlisted requests are not the same name.
	if err := add(svc(), "", 9000, ""); err != nil {
		t.Fatalf("second unlisted: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the limits stay with new-shaped
// requests: four for an account, sixteen for a machine.
func TestSpecLimits(t *testing.T) {
	s := NewStore()
	rnd := &counter{}
	for i := range MaxPerAccount {
		if _, err := s.AddSpec(svc(), Spec{Port: 8000 + i, Mode: grant.ModeLink}, t0(), rnd); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddSpec(svc(), Spec{Port: 9000, Mode: grant.ModeLink}, t0(), rnd); !errors.Is(err, ErrAccountFull) {
		t.Fatalf("fifth: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a request's route is copied, so a
// caller changing the route it passed, or a clone, changes nothing stored.
func TestRouteIsCopied(t *testing.T) {
	s := NewStore()
	r := keyRoute()
	q, err := s.AddSpec(svc(), Spec{Port: 8080, Mode: grant.ModeKey, Route: r}, t0(), &counter{})
	if err != nil {
		t.Fatal(err)
	}
	r.Methods[0] = "GET"
	c := s.Clone()
	c.byID[q.ID].Route.Methods[0] = "PUT"
	if got := s.List()[0].Route.Methods[0]; got != "POST" {
		t.Fatalf("stored route changed to %s", got)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a request is withdrawn by its
// identifier by its own account, or by a privileged caller; every miss,
// another account's request included, is the one error.
func TestCancelByID(t *testing.T) {
	fresh := func() (*Store, string) {
		s := NewStore()
		q, err := s.AddSpec(svc(), Spec{Port: 8080, Mode: grant.ModeLink}, t0(), &counter{})
		if err != nil {
			t.Fatal(err)
		}
		return s, q.ID
	}
	rows := []struct {
		name       string
		id         func(string) string
		caller     uint32
		privileged bool
		gone       bool
	}{
		// Proves SPEC §6 ("Proposed for phase M"): the asker can cancel its request by id.
		{"own", func(id string) string { return id }, 1001, false, true},
		// Proves SPEC §6 ("Proposed for phase M"): root and blue's own account can cancel any request by id.
		{"privileged", func(id string) string { return id }, 5, true, true},
		// Proves SPEC §6 ("Proposed for phase M"): another account's id gets the same refusal as a missing one.
		{"another account", func(id string) string { return id }, 1002, false, false},
		// Proves SPEC §6 ("Proposed for phase M"): an id nobody has is refused.
		{"missing", func(string) string { return strings.Repeat("0", 32) }, 1001, false, false},
		// Proves SPEC §6 ("Proposed for phase M"): a name is not an id.
		{"a prefix", func(id string) string { return id[:8] }, 1001, false, false},
	}
	for _, row := range rows {
		s, id := fresh()
		q, err := s.CancelByID(row.id(id), row.caller, row.privileged)
		if row.gone {
			if err != nil || q.ID != id || s.Len() != 0 {
				t.Errorf("%s: %v, %d left", row.name, err, s.Len())
			}
			continue
		}
		if err != ErrNoSuchRequest || s.Len() != 1 || q.ID != "" {
			t.Errorf("%s: %v, %d left", row.name, err, s.Len())
		}
	}
	// Both misses are the very same error.
	s, id := fresh()
	_, e1 := s.CancelByID(id, 1002, false)
	_, e2 := s.CancelByID(strings.Repeat("0", 32), 1002, false)
	if e1 != e2 {
		t.Fatal("a bystander can tell a missing id from another account's")
	}
	// Cancel by name still works as before.
	if _, ok := s.Cancel(mustName(t, "x.example.test"), 1001, false); ok {
		t.Fatal("cancelled a name nobody asked for")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a grant drops a named request
// that holds its name, and any request whose id is on an entry owned by the
// asker; an id on another account's entry is kept and returned.
func TestDropGranted(t *testing.T) {
	rnd := &counter{}
	s := NewStore()
	mk := func(a grant.Account, name string, port int, mode grant.Mode) string {
		var n names.Name
		if name != "" {
			n = mustName(t, name)
		}
		q, err := s.AddSpec(a, Spec{Name: n, Port: port, Mode: mode}, t0(), rnd)
		if err != nil {
			t.Fatal(err)
		}
		return q.ID
	}
	byName := mk(svc(), "a.example.test", 8001, grant.ModeLink)
	unlistedOwn := mk(svc(), "", 8002, grant.ModeLink)
	unlistedOther := mk(other(), "", 8003, grant.ModeLink)
	unlistedStatic := mk(svc(), "", 8004, grant.ModeLink)
	untouched := mk(svc(), "z.example.test", 8005, grant.ModeLink)
	nameAndForeign := mk(other(), "b.example.test", 8006, grant.ModeLink)

	svcAcct, otherAcct := svc(), other()
	g := &grant.Grant{
		WildcardAccount: &svcAcct,
		Entries: []grant.Entry{
			{Kind: grant.KindStatic, Name: "a.example.test", Account: &svcAcct},
			// The wildcard's account on a door without an account of its own: owner svc.
			{Kind: grant.KindFixed, Name: "d1.w.example.test", Door: true, Request: unlistedOwn},
			// The request is other's; the door belongs to svc: kept and returned.
			{Kind: grant.KindFixed, Name: "d2.w.example.test", Door: true, Account: &svcAcct, Request: unlistedOther},
			// The request is svc's; the door is other's: kept and returned.
			{Kind: grant.KindFixed, Name: "d3.w.example.test", Door: true, Account: &otherAcct, Request: unlistedStatic},
			// Held by name, with the id on svc's door: the name drops it, so it is not foreign.
			{Kind: grant.KindStatic, Name: "b.example.test", Account: &otherAcct, Request: nameAndForeign},
		},
	}
	before := s.Len()
	dropped, foreign := s.DropGranted(g)
	ids := func(qs []grant.Request) []string {
		var out []string
		for _, q := range qs {
			out = append(out, q.ID)
		}
		return out
	}
	wantDropped := []string{byName, unlistedOwn, nameAndForeign}
	slices.Sort(wantDropped)
	if !slices.Equal(ids(dropped), wantDropped) {
		t.Fatalf("dropped %v, want %v", ids(dropped), wantDropped)
	}
	wantForeign := []string{unlistedOther, unlistedStatic}
	slices.Sort(wantForeign)
	if !slices.Equal(ids(foreign), wantForeign) {
		t.Fatalf("foreign %v, want %v", ids(foreign), wantForeign)
	}
	if s.Len() != before-len(dropped) {
		t.Fatalf("%d left", s.Len())
	}
	for _, id := range []string{unlistedOther, unlistedStatic, untouched} {
		if _, err := s.CancelByID(id, 0, true); err != nil {
			t.Errorf("%s was not kept", id)
		}
	}
	// A nil grant drops nothing.
	if d, f := s.DropGranted(nil); len(d) != 0 || len(f) != 0 {
		t.Fatal("a nil grant dropped something")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the saved state is version 2
// only while a request needs it, and reads back the same.
func TestEncodeDecodeVersion2(t *testing.T) {
	s := NewStore()
	rnd := &counter{}
	if _, err := s.AddSpec(svc(), Spec{Name: mustName(t, "a.example.test"), Port: 8080, Mode: grant.ModeLink}, t0(), rnd); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.Encode(); !strings.HasPrefix(string(b), `{"version":1,`) {
		t.Fatalf("old shape saved as %s", b)
	}
	if _, err := s.AddSpec(svc(), Spec{Socket: "svc-api", Mode: grant.ModeLinkKey, Route: keyRoute()}, t0(), rnd); err != nil {
		t.Fatal(err)
	}
	b, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"version":2,"requests":[` +
		`{"id":"00000000000000000000000000000001","name":"a.example.test","port":8080,"mode":"link","account":{"name":"svc","uid":1001},"made":1800000000},` +
		`{"id":"00000000000000000000000000000002","name":"","port":0,"socket":"svc-api","mode":"link,key","route":{"path":"/hook","methods":["POST"],"max_body":1048576},"account":{"name":"svc","uid":1001},"made":1800000000}]}`
	if string(b) != want {
		t.Fatalf("encoded %s", b)
	}
	back, err := Decode(b)
	if err != nil || !slices.EqualFunc(back.List(), s.List(), func(a, b grant.Request) bool {
		return a.ID == b.ID && a.Name == b.Name && a.Port == b.Port && a.Socket == b.Socket && a.Mode == b.Mode &&
			(a.Route == nil) == (b.Route == nil) && a.Account == b.Account && a.Made == b.Made
	}) {
		t.Fatalf("round trip: %v", err)
	}
	// The key request is cancelled; the state goes back to version 1.
	back.CancelByID("00000000000000000000000000000002", 1001, false)
	if b, _ := back.Encode(); !strings.HasPrefix(string(b), `{"version":1,`) {
		t.Fatalf("after cancel: %s", b)
	}
}

func TestDecodeVersion2Refusals(t *testing.T) {
	const acct = `"account":{"name":"svc","uid":1001},"made":1800000000}`
	q := func(id, body string) string {
		return `{"id":"` + strings.Repeat("0", 31) + id + `",` + body + acct
	}
	good := q("2", `"name":"","port":0,"socket":"svc-api","mode":"link,key","route":{"path":"/hook","methods":["POST"],"max_body":1},`)
	v2 := func(qs ...string) string { return `{"version":2,"requests":[` + strings.Join(qs, ",") + `]}` }
	if _, err := Decode([]byte(v2(good))); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ what, in string }{
		// Proves SPEC §6 ("Proposed for phase M"): version 2 with only old-shaped requests is not what Encode writes.
		{"v2 old shapes", v2(q("1", `"name":"a.example.test","port":8080,"mode":"link",`))},
		// Proves SPEC §6 ("Proposed for phase M"): version 1 with a socket is refused.
		{"v1 socket", strings.Replace(v2(good), `"version":2`, `"version":1`, 1)},
		// Proves SPEC §6 ("Proposed for phase M"): version 1 with no name is refused.
		{"v1 unlisted", `{"version":1,"requests":[` + q("2", `"name":"","port":8080,"mode":"link",`) + `]}`},
		// Proves SPEC §6 ("Proposed for phase M"): another version is refused.
		{"version 3", strings.Replace(v2(good), `"version":2`, `"version":3`, 1)},
		// Proves SPEC §6 ("Proposed for phase M"): unlisted with open mode is refused.
		{"unlisted open", v2(good, q("3", `"name":"","port":8080,"mode":"open",`))},
		// Proves SPEC §6 ("Proposed for phase M"): key access without a route is refused.
		{"key no route", v2(q("3", `"name":"","port":8080,"mode":"key",`))},
		// Proves SPEC §6 ("Proposed for phase M"): a route without key access is refused.
		{"route no key", v2(good, q("3", `"name":"","port":8080,"mode":"link","route":{"path":"/","methods":["GET"]},`))},
		// Proves SPEC §6 ("Proposed for phase M"): a port and a socket together are refused.
		{"both", v2(q("3", `"name":"","port":8080,"socket":"svc","mode":"link",`))},
		// Proves SPEC §6 ("Proposed for phase M"): neither a port nor a socket is refused.
		{"neither", v2(q("3", `"name":"","port":0,"mode":"link",`))},
		// Proves SPEC §6 ("Proposed for phase M"): a socket of another account's name is refused.
		{"socket of another", v2(q("3", `"name":"","port":0,"socket":"other","mode":"link",`))},
		// Proves SPEC §6 ("Proposed for phase M"): a chosen name of an unlisted portal's shape is refused.
		{"door name", v2(good, q("3", `"name":"`+doorLabelName+`","port":8080,"mode":"link",`))},
		// Proves SPEC §6 ("Proposed for phase M"): a name not in its one spelling is refused.
		{"name capitals", v2(good, q("3", `"name":"A.example.test","port":8080,"mode":"link",`))},
		// Proves SPEC §6: one name asked for twice is refused.
		{"name twice", v2(good, q("3", `"name":"a.example.test","port":8080,"mode":"link",`), q("4", `"name":"a.example.test","port":8081,"mode":"link",`))},
		// Proves SPEC §6 ("Proposed for phase M"): an unknown field in a route is refused.
		{"route field", strings.Replace(v2(good), `"max_body":1`, `"max_body":1,"x":1`, 1)},
		// Proves SPEC §6 ("Proposed for phase M"): methods out of order are refused.
		{"methods", strings.Replace(v2(good), `["POST"]`, `["POST","GET"]`, 1)},
	} {
		if _, err := Decode([]byte(row.in)); err != ErrState {
			t.Errorf("%s: %v", row.what, err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): sixteen requests at their
// largest, and a name of 253 bytes, a socket of 63, the longest account
// name, a route path of 256 bytes JSON escapes to twice that and every
// method, fit in MaxState and read back.
func TestWorstStateFitsMaxState(t *testing.T) {
	s := NewStore()
	route := &grant.Route{Path: "/" + strings.Repeat(`"`, grant.MaxRoutePath-1),
		Methods: []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}, MaxBody: grant.MaxRouteBody}
	for i := range MaxPending {
		first := strings.Repeat("0", 2-len(string(rune('0'+i%10)))) + string(rune('0'+i%10)) + string(rune('a'+i/10))
		name := first + strings.Repeat("a", 61-1) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
		if len(name) != 253 {
			t.Fatalf("name of %d bytes", len(name))
		}
		id := strings.Repeat("f", 30) + string(rune('a'+i/10)) + string(rune('0'+i%10))
		s.byID[id] = grant.Request{ID: id, Name: name, Socket: strings.Repeat("a", 32) + "-" + strings.Repeat("s", 30),
			Mode: grant.ModeLinkKey, Route: route, Account: grant.Account{Name: strings.Repeat("a", 32), UID: uint32(4294967290 - i/4)},
			Made: 9223372036854775807}
	}
	b, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("worst state: %d bytes of MaxState %d", len(b), MaxState)
	if len(b) > MaxState {
		t.Fatalf("the worst state is %d bytes, over MaxState", len(b))
	}
	if _, err := Decode(b); err != nil {
		t.Fatalf("the worst state is refused: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the request package and the
// report's validation share one rule for a name of an unlisted portal's
// shape and one for a socket's account: what a store refuses, a report would
// refuse, and the other way round.
func TestRulesAreTheReports(t *testing.T) {
	for _, n := range []string{doorLabelName, "abcdefghijklmnopqrstuvwxy.w.example.test", "app.example.test", "abcdefghijklmnopqrstuvwxyz.example.test"} {
		_, err := NewStore().AddSpec(svc(), Spec{Name: mustName(t, n), Port: 8080, Mode: grant.ModeLink}, t0(), &counter{})
		if refused := errors.Is(err, ErrNameNotAllowed); refused != grant.DoorShaped(n) {
			t.Errorf("%s: store refuses %v, grant says %v", n, refused, grant.DoorShaped(n))
		}
	}
	for _, sock := range []string{"svc", "svc-x", "svcx", "other", "svc-"} {
		_, err := NewStore().AddSpec(svc(), Spec{Socket: sock, Mode: grant.ModeLink}, t0(), &counter{})
		if ok := err == nil; ok != (grant.ValidSocketName(sock) && grant.SocketNamedAfter(sock, "svc")) {
			t.Errorf("%s: %v", sock, err)
		}
	}
}
