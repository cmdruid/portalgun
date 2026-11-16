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
		// Proves SPEC §6 ("Proposed for phase K") K-2: the four modes are accepted.
		{"open", KindStatic, NameOptions{Mode: grant.ModeOpen, Port: 80}, true},
		{"link", KindStatic, NameOptions{Mode: grant.ModeLink, Port: 80}, true},
		{"key", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Route: kRoute}, true},
		{"link,key", KindStatic, NameOptions{Mode: grant.ModeLinkKey, Port: 80, Route: kRoute, KeyMaxTTL: 3600}, true},
		// Proves SPEC §6 ("Proposed for phase K") K-2: no other mode is accepted.
		{"mode", KindStatic, NameOptions{Mode: "key,link", Port: 80}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-4: exactly one of a port and a socket.
		{"socket", KindStatic, NameOptions{Mode: grant.ModeOpen, Socket: appSock}, true},
		{"both", KindStatic, NameOptions{Mode: grant.ModeOpen, Port: 80, Socket: appSock}, false},
		{"neither", KindStatic, NameOptions{Mode: grant.ModeOpen}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket is a plain absolute path, not a relative one.
		{"socket relative", KindStatic, NameOptions{Mode: grant.ModeOpen, Socket: "a/b"}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket is a path, not a name.
		{"socket name", KindStatic, NameOptions{Mode: grant.ModeOpen, Socket: "app"}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's path has no ".." component.
		{"socket dot dot", KindStatic, NameOptions{Mode: grant.ModeOpen, Socket: "/run/../app.sock"}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's path has no trailing "/".
		{"socket trailing slash", KindStatic, NameOptions{Mode: grant.ModeOpen, Socket: "/run/app/"}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-11: a route exactly when the mode has key.
		{"key without route", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80}, false},
		{"link with route", KindStatic, NameOptions{Mode: grant.ModeLink, Port: 80, Route: kRoute}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-12, K-13: a route's path, methods and body are bounded.
		{"route path", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Route: &grant.Route{Path: "api", Methods: []string{"GET"}}}, false},
		{"route no methods", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Route: &grant.Route{Path: "/", MaxBody: 1}}, false},
		{"route method", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Route: &grant.Route{Path: "/", Methods: []string{"TRACE"}}}, false},
		{"route repeat", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Route: &grant.Route{Path: "/", Methods: []string{"GET", "GET"}}}, false},
		{"route body", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Route: &grant.Route{Path: "/", Methods: []string{"GET"}, MaxBody: grant.MaxRouteBody + 1}}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-10: a key's longest life only with key, up to ten years.
		{"ttl without key", KindStatic, NameOptions{Mode: grant.ModeLink, Port: 80, KeyMaxTTL: 5}, false},
		{"ttl too long", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Route: kRoute, KeyMaxTTL: grant.MaxKeyTTL + 1}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-54: a door is a fixed name.
		{"door static", KindStatic, NameOptions{Mode: grant.ModeOpen, Port: 80, Door: true}, false},
		{"door fixed", KindFixed, NameOptions{Mode: grant.ModeOpen, Port: 80, Door: true}, true},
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
		ma    grant.Mode
		mb    grant.Mode
		ok    bool
	}{
		// Proves SPEC §6 ("Proposed for phase K") K-16: an open name and a protected name never share a destination.
		{"open and open", grant.ModeOpen, grant.ModeOpen, true},
		{"open and protected", grant.ModeOpen, grant.ModeKey, false},
		{"protected and open", grant.ModeLink, grant.ModeOpen, false},
		{"link and key", grant.ModeLink, grant.ModeKey, true},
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
	// Proves SPEC §6 ("Proposed for phase K") K-9, K-11: a key name has its route with the methods ascending, its longest life and its socket.
	o := NameOptions{Mode: grant.ModeKey, Socket: appSock, Route: kRoute, KeyMaxTTL: 7200}
	if err := r.AddNameWith("k.example.test", "blue1", o, 100); err != nil {
		t.Fatal(err)
	}
	n, err := r.GetName("k.example.test")
	if err != nil || n.Dest != (Dest{Kind: DestSocket, Value: appSock}) || n.Socket != appSock || n.Port != 0 ||
		n.KeyMaxTTL != 7200 || n.Door ||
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
	if err := add("a", NameOptions{Mode: grant.ModeKey, Socket: appSock, Route: kRoute}); err != nil {
		t.Fatal(err)
	}
	// Two protected names may share a socket, and a socket and a port are different destinations.
	if err := add("b", NameOptions{Mode: grant.ModeKey, Socket: appSock, Route: kRoute}); err != nil {
		t.Fatalf("socket: %v", err)
	}
	if err := add("p", NameOptions{Mode: grant.ModeLink, Port: 9000}); err != nil {
		t.Fatal(err)
	}
	if err := add("c", NameOptions{Mode: grant.ModeKey, Port: 9000, Route: kRoute}); err != nil {
		t.Fatalf("link and key: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase K") K-16: an open name may not lead to a protected name's destination, whichever came first.
	if err := add("d", NameOptions{Mode: grant.ModeOpen, Socket: appSock}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("static open on protected: %v", err)
	}
	if err := fix("d", NameOptions{Mode: grant.ModeOpen, Socket: appSock}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("fixed open on protected: %v", err)
	}
	if err := add("o", NameOptions{Mode: grant.ModeOpen, Port: 9100}); err != nil {
		t.Fatal(err)
	}
	if err := add("e", NameOptions{Mode: grant.ModeLink, Port: 9100}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("static protected on open: %v", err)
	}
	if err := fix("e", NameOptions{Mode: grant.ModeLink, Port: 9100}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("fixed protected on open: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase K") K-54: a door is a fixed name with a label of 26 random characters.
	if err := fix("notadoorlabel", NameOptions{Mode: grant.ModeOpen, Port: 9200, Door: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("door label: %v", err)
	}
	door := "abcdefghijklmnopqrstuvwxyz"
	if err := fix(door, NameOptions{Mode: grant.ModeKey, Port: 9201, Route: kRoute, Door: true}); err != nil {
		t.Fatal(err)
	}
	if n, err := r.GetName(door + ".apps.example.test"); err != nil || !n.Door {
		t.Fatalf("%+v %v", n, err)
	}
}
