package registry

import (
	"errors"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

var kRoute = &grant.Route{Path: "/api/", Methods: []string{"POST", "GET"}, MaxBody: 1024}

// appSock is the path of a socket the tests' names lead to.
const appSock = "/run/app/app.sock"

func TestCheckOptions(t *testing.T) {
	rows := []struct {
		proof string
		kind  Kind
		o     NameOptions
		ok    bool
	}{
		// Proves SPEC §6 ("Proposed for phase O"): a portal is open or restricted (O-9).
		{"open", KindStatic, NameOptions{Access: grant.AccessOpen, Port: 80}, true},
		{"restricted", KindStatic, NameOptions{Access: grant.AccessRestricted, Port: 80}, true},
		// Proves SPEC §6 ("Proposed for phase O"): the route is optional on a portal of either access (O-10).
		{"restricted with a route", KindStatic, NameOptions{Access: grant.AccessRestricted, Port: 80, Route: kRoute}, true},
		{"open with a route", KindStatic, NameOptions{Access: grant.AccessOpen, Port: 80, Route: kRoute}, true},
		// Proves SPEC §6 ("Proposed for phase O"): the old access words are no access (O-14).
		{"old word key", KindStatic, NameOptions{Access: "key", Port: 80, Route: kRoute}, false},
		{"old word link,key", KindStatic, NameOptions{Access: "link,key", Port: 80}, false},
		{"old word public", KindStatic, NameOptions{Access: "public", Port: 80}, false},
		{"no access", KindStatic, NameOptions{Port: 80}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-4: exactly one of a port and a socket.
		{"socket", KindStatic, NameOptions{Access: grant.AccessOpen, Socket: appSock}, true},
		{"both", KindStatic, NameOptions{Access: grant.AccessOpen, Port: 80, Socket: appSock}, false},
		{"neither", KindStatic, NameOptions{Access: grant.AccessOpen}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket is a plain absolute path, not a relative one.
		{"socket relative", KindStatic, NameOptions{Access: grant.AccessOpen, Socket: "a/b"}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket is a path, not a name.
		{"socket name", KindStatic, NameOptions{Access: grant.AccessOpen, Socket: "app"}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's path has no ".." component.
		{"socket dot dot", KindStatic, NameOptions{Access: grant.AccessOpen, Socket: "/run/../app.sock"}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's path has no trailing "/".
		{"socket trailing slash", KindStatic, NameOptions{Access: grant.AccessOpen, Socket: "/run/app/"}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-12, K-13: a route's path, methods and body are bounded.
		{"route path", KindStatic, NameOptions{Access: grant.AccessRestricted, Port: 80, Route: &grant.Route{Path: "api", Methods: []string{"GET"}}}, false},
		{"route no methods", KindStatic, NameOptions{Access: grant.AccessRestricted, Port: 80, Route: &grant.Route{Path: "/", MaxBody: 1}}, false},
		{"route method", KindStatic, NameOptions{Access: grant.AccessRestricted, Port: 80, Route: &grant.Route{Path: "/", Methods: []string{"TRACE"}}}, false},
		{"route repeat", KindStatic, NameOptions{Access: grant.AccessRestricted, Port: 80, Route: &grant.Route{Path: "/", Methods: []string{"GET", "GET"}}}, false},
		{"route body", KindStatic, NameOptions{Access: grant.AccessRestricted, Port: 80, Route: &grant.Route{Path: "/", Methods: []string{"GET"}, MaxBody: grant.MaxRouteBody + 1}}, false},
		{"open route body", KindStatic, NameOptions{Access: grant.AccessOpen, Port: 80, Route: &grant.Route{Path: "/", Methods: []string{"GET"}, MaxBody: -1}}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-54: a door is a fixed name.
		{"door static", KindStatic, NameOptions{Access: grant.AccessRestricted, Port: 80, Door: true}, false},
		{"door fixed", KindFixed, NameOptions{Access: grant.AccessRestricted, Port: 80, Door: true}, true},
		// Proves SPEC §6 ("Proposed for phase O"): an unlisted portal is never open (O-9).
		{"door open", KindFixed, NameOptions{Access: grant.AccessOpen, Port: 80, Door: true}, false},
	}
	for _, row := range rows {
		t.Run(row.proof, func(t *testing.T) {
			err := CheckOptions(row.kind, row.o)
			if row.ok != (err == nil) || err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestCheckSharedDest(t *testing.T) {
	rows := []struct {
		proof string
		ma    grant.Access
		mb    grant.Access
		ok    bool
	}{
		// Proves SPEC §6 ("Proposed for phase O"): an open portal never shares a destination with a restricted one (O-9).
		{"open and open", grant.AccessOpen, grant.AccessOpen, true},
		{"open and restricted", grant.AccessOpen, grant.AccessRestricted, false},
		{"restricted and open", grant.AccessRestricted, grant.AccessOpen, false},
		{"restricted and restricted", grant.AccessRestricted, grant.AccessRestricted, true},
	}
	for _, row := range rows {
		t.Run(row.proof, func(t *testing.T) {
			err := CheckSharedDest(row.ma, row.mb)
			if row.ok != (err == nil) || err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestAddKeyName(t *testing.T) {
	r := wildReg(t)
	// Proves SPEC §6 ("Proposed for phase K") K-9, K-11: a portal with a route has it with the methods ascending, and its socket.
	o := NameOptions{Access: grant.AccessRestricted, Socket: appSock, Route: kRoute}
	if err := r.AddNameWith("k.example.test", "blue1", o, 100); err != nil {
		t.Fatal(err)
	}
	n, err := r.GetName("k.example.test")
	if err != nil || n.Dest != (Dest{Kind: DestSocket, Value: appSock}) || n.Socket != appSock || n.Port != 0 ||
		n.Access != grant.AccessRestricted || n.Door ||
		n.Route == nil || n.Route.Path != "/api/" || strings.Join(n.Route.Methods, ",") != "GET,POST" || n.Route.MaxBody != 1024 {
		t.Fatalf("%+v %v", n, err)
	}
}

func TestAddKeyNameRefusals(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcard(wName, "blue1", 10); err != nil {
		t.Fatal(err)
	}
	add := func(name string, o NameOptions) error { return r.AddNameWith(name+".example.test", "blue1", o, 20) }
	fix := func(name string, o NameOptions) error { return r.AddFixedWith(name+".apps.example.test", o, 20) }
	if err := add("a", NameOptions{Access: grant.AccessRestricted, Socket: appSock, Route: kRoute}); err != nil {
		t.Fatal(err)
	}
	// Two protected names may share a socket, and a socket and a port are different destinations.
	if err := add("b", NameOptions{Access: grant.AccessRestricted, Socket: appSock, Route: kRoute}); err != nil {
		t.Fatalf("socket: %v", err)
	}
	if err := add("p", NameOptions{Access: grant.AccessRestricted, Port: 9000}); err != nil {
		t.Fatal(err)
	}
	if err := add("c", NameOptions{Access: grant.AccessRestricted, Port: 9000, Route: kRoute}); err != nil {
		t.Fatalf("link and key: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase K") K-16: an open name may not lead to a protected name's destination, whichever came first.
	if err := add("d", NameOptions{Access: grant.AccessOpen, Socket: appSock}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("static open on protected: %v", err)
	}
	if err := fix("d", NameOptions{Access: grant.AccessOpen, Socket: appSock}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("fixed open on protected: %v", err)
	}
	if err := add("o", NameOptions{Access: grant.AccessOpen, Port: 9100}); err != nil {
		t.Fatal(err)
	}
	if err := add("e", NameOptions{Access: grant.AccessRestricted, Port: 9100}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("static protected on open: %v", err)
	}
	if err := fix("e", NameOptions{Access: grant.AccessRestricted, Port: 9100}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("fixed protected on open: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase K") K-54: a door is a fixed name with a label of 26 random characters.
	if err := fix("notadoorlabel", NameOptions{Access: grant.AccessRestricted, Port: 9200, Door: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("door label: %v", err)
	}
	door := "abcdefghijklmnopqrstuvwxyz"
	if err := fix(door, NameOptions{Access: grant.AccessRestricted, Port: 9201, Route: kRoute, Door: true}); err != nil {
		t.Fatal(err)
	}
	if n, err := r.GetName(door + ".apps.example.test"); err != nil || !n.Door {
		t.Fatalf("%+v %v", n, err)
	}
}
