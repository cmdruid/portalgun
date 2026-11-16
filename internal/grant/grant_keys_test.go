package grant

import (
	"slices"
	"strings"
	"testing"
)

const doorLabel = "abcdefghijklmnopqrstuvwxyz"

// keyEntry is a valid static key-mode entry with a socket.
func keyEntry(name string) Entry {
	return Entry{Kind: KindStatic, Name: name, Mode: ModeKey, Socket: "/run/app/app.sock", KeyGeneration: 1,
		Route: &Route{Path: "/hook", Methods: []string{"GET", "POST"}, MaxBody: 1 << 20}, KeyMaxTTL: 3600}
}

// grantWith returns a valid grant whose entries are the valid grant's plus es,
// in order.
func grantWith(t testing.TB, es ...Entry) *Grant {
	g := validGrant(t)
	g.Entries = append(g.Entries, es...)
	slices.SortStableFunc(g.Entries, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	return g
}

// Proves SPEC §6 ("Proposed for phase K"): every mode, with a port and with a
// socket, is a valid entry, and the grant round-trips in one spelling.
func TestGrantModesAndDestinationsAccepted(t *testing.T) {
	var es []Entry
	for i, mode := range []Mode{ModeOpen, ModeLink, ModeKey, ModeLinkKey} {
		for j, socket := range []bool{false, true} {
			e := Entry{Kind: KindStatic, Name: "m" + string(rune('a'+i)) + string(rune('a'+j)) + ".example.test", Mode: mode, Port: 9000 + i*2 + j}
			if socket {
				e.Port, e.Socket = 0, "/run/sock-"+string(rune('a'+i))
			}
			if mode.HasLink() {
				e.Generation = 2
			}
			if mode.HasKey() {
				e.KeyGeneration = 3
				e.Route = &Route{Path: "/", Methods: []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}, MaxBody: MaxRouteBody}
				e.KeyMaxTTL = MaxKeyTTL
			}
			es = append(es, e)
		}
	}
	g := grantWith(t, es...)
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseGrant(p)
	if err != nil {
		t.Fatal(err)
	}
	again, err := back.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	equalBytes(t, p, again)
}

// Proves SPEC §6 ("Proposed for phase K"): a door is a fixed name whose
// label is 26 random characters, and the grant using every new field round
// trips in one spelling.
func TestGrantDoorAndEveryNewField(t *testing.T) {
	door := keyEntry(doorLabel + ".w.example.test")
	door.Kind, door.Door, door.Mode = KindFixed, true, ModeLinkKey
	door.Generation = 5
	g := grantWith(t, door, keyEntry("kk.example.test"))
	p, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{`"socket":"/run/app/app.sock"`, `"key_generation":1`, `"route":{"path":"/hook","methods":["GET","POST"],"max_body":1048576}`, `"key_max_ttl":3600`, `"door":true`} {
		if !strings.Contains(string(p), f) {
			t.Fatalf("payload lacks %s: %s", f, p)
		}
	}
	back, err := ParseGrant(p)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.Marshal()
	equalBytes(t, p, again)
}

func TestGrantKeyRefusals(t *testing.T) {
	// The mutate functions act on a grant holding keyEntry at the entry
	// named "kk.example.test" and a fixed link entry at index 0.
	at := func(g *Grant) *Entry {
		for i := range g.Entries {
			if g.Entries[i].Name == "kk.example.test" {
				return &g.Entries[i]
			}
		}
		t.Fatal("no key entry")
		return nil
	}
	rows := []grantRow{
		// Proves SPEC §6 ("Proposed for phase K"): a mode is one of open, link, key, link,key.
		{"mode key,link", func(g *Grant) { at(g).Mode = "key,link" }, false, ruleMode},
		// Proves SPEC §6 ("Proposed for phase K"): a mode has no spare space.
		{"mode link, key", func(g *Grant) { at(g).Mode = "link, key" }, false, ruleMode},
		// Proves SPEC §6 ("Proposed for phase K"): an entry has a port or a socket, never both.
		{"port and socket", func(g *Grant) { at(g).Port = 80 }, false, ruleDestOne},
		// Proves SPEC §6 ("Proposed for phase K"): an entry has a port or a socket, never neither.
		{"neither port nor socket", func(g *Grant) { at(g).Socket = "" }, false, rulePort},
		// Proves SPEC §6 ("Proposed for phase N"): a socket is an absolute path, not a name.
		{"socket name", func(g *Grant) { at(g).Socket = "sock" }, false, ruleSocketPath},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's path has no ".." component.
		{"socket dot dot", func(g *Grant) { at(g).Socket = "/run/../x" }, false, ruleSocketPath},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's path has no trailing "/".
		{"socket trailing slash", func(g *Grant) { at(g).Socket = "/run/x/" }, false, ruleSocketPath},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's path is at most 256 bytes.
		{"socket 257 bytes", func(g *Grant) { at(g).Socket = "/" + strings.Repeat("a/", 127) + "ab" }, false, ruleSocketPath},
		// Proves SPEC §6 ("Proposed for phase K"): a key entry has a key generation of at least 1.
		{"key generation 0", func(g *Grant) { at(g).KeyGeneration = 0 }, false, ruleKeyGeneration},
		// Proves SPEC §6 ("Proposed for phase K"): a name with no key has no key generation.
		{"open with key generation", func(g *Grant) { e := at(g); e.Mode, e.Route, e.KeyMaxTTL = ModeOpen, nil, 0 }, false, ruleKeyGeneration},
		// Proves SPEC §6 ("Proposed for phase K"): a key-only name has no link generation.
		{"key with generation", func(g *Grant) { at(g).Generation = 1 }, false, ruleGeneration},
		// Proves SPEC §6 ("Proposed for phase K"): a link,key name has a link generation.
		{"link,key without generation", func(g *Grant) { at(g).Mode = ModeLinkKey }, false, ruleGeneration},
		// Proves SPEC §6 ("Proposed for phase K"): a key entry has a route.
		{"key without route", func(g *Grant) { at(g).Route = nil }, false, ruleRoute},
		// Proves SPEC §6 ("Proposed for phase K"): an entry with no key has no route.
		{"link with route", func(g *Grant) {
			e := at(g)
			e.Mode, e.Generation, e.KeyGeneration, e.KeyMaxTTL = ModeLink, 1, 0, 0
		}, false, ruleRoute},
		// Proves SPEC §6 ("Proposed for phase K"): a route's path is plain.
		{"route path empty", func(g *Grant) { at(g).Route.Path = "" }, false, ruleRoutePath},
		{"route path relative", func(g *Grant) { at(g).Route.Path = "hook" }, false, ruleRoutePath},
		{"route path 257 bytes", func(g *Grant) { at(g).Route.Path = "/" + strings.Repeat("a", 256) }, false, ruleRoutePath},
		{"route path percent", func(g *Grant) { at(g).Route.Path = "/a%2f" }, false, ruleRoutePath},
		{"route path backslash", func(g *Grant) { at(g).Route.Path = `/a\b` }, false, ruleRoutePath},
		{"route path query", func(g *Grant) { at(g).Route.Path = "/a?b" }, false, ruleRoutePath},
		{"route path fragment", func(g *Grant) { at(g).Route.Path = "/a#b" }, false, ruleRoutePath},
		{"route path space", func(g *Grant) { at(g).Route.Path = "/a b" }, false, ruleRoutePath},
		{"route path control", func(g *Grant) { at(g).Route.Path = "/a\x7fb" }, false, ruleRoutePath},
		{"route path non-ASCII", func(g *Grant) { at(g).Route.Path = "/é" }, false, ruleRoutePath},
		{"route path double slash", func(g *Grant) { at(g).Route.Path = "/a//b" }, false, ruleRoutePath},
		{"route path two trailing slashes", func(g *Grant) { at(g).Route.Path = "/a//" }, false, ruleRoutePath},
		{"route path dot", func(g *Grant) { at(g).Route.Path = "/a/./b" }, false, ruleRoutePath},
		{"route path dot dot", func(g *Grant) { at(g).Route.Path = "/a/.." }, false, ruleRoutePath},
		// Proves SPEC §6 ("Proposed for phase K"): a route allows at least one method.
		{"route no methods", func(g *Grant) { at(g).Route.Methods = []string{} }, false, ruleRouteMethods},
		// Proves SPEC §6 ("Proposed for phase K"): a route's methods are from the known set.
		{"route method TRACE", func(g *Grant) { at(g).Route.Methods = []string{"TRACE"} }, false, ruleRouteMethods},
		{"route method lower case", func(g *Grant) { at(g).Route.Methods = []string{"get"} }, false, ruleRouteMethods},
		// Proves SPEC §6 ("Proposed for phase K"): a route's methods are ascending.
		{"route methods unsorted", func(g *Grant) { at(g).Route.Methods = []string{"POST", "GET"} }, false, ruleRouteMethods},
		// Proves SPEC §6 ("Proposed for phase K"): a route's methods have no repeat.
		{"route methods repeated", func(g *Grant) { at(g).Route.Methods = []string{"GET", "GET"} }, false, ruleRouteMethods},
		// Proves SPEC §6 ("Proposed for phase K"): a route's largest body is at least 0.
		{"route max_body negative", func(g *Grant) { at(g).Route.MaxBody = -1 }, false, ruleRouteBody},
		// Proves SPEC §6 ("Proposed for phase K"): a route's largest body is at most 16 MiB.
		{"route max_body 16 MiB + 1", func(g *Grant) { at(g).Route.MaxBody = MaxRouteBody + 1 }, false, ruleRouteBody},
		// Proves SPEC §6 ("Proposed for phase K"): a key's longest life is at least 0.
		{"key_max_ttl negative", func(g *Grant) { at(g).KeyMaxTTL = -1 }, false, ruleKeyTTL},
		// Proves SPEC §6 ("Proposed for phase K"): a key's longest life is at most ten years.
		{"key_max_ttl past ten years", func(g *Grant) { at(g).KeyMaxTTL = MaxKeyTTL + 1 }, false, ruleKeyTTL},
		// Proves SPEC §6 ("Proposed for phase K"): a name with no key has no key lifetime.
		{"link with key_max_ttl", func(g *Grant) { g.Entries[0].KeyMaxTTL = 5 }, false, ruleKeyTTL},
		// Proves SPEC §6 ("Proposed for phase K"): a door is on a fixed entry only.
		{"door on static", func(g *Grant) { at(g).Door = true }, false, ruleDoor},
		// Proves SPEC §6 ("Proposed for phase K"): an unlisted portal's label is 26 random characters.
		{"door on short label", func(g *Grant) { g.Entries[0].Door = true }, false, ruleDoor},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			g := grantWith(t, keyEntry("kk.example.test"))
			row.mutate(g)
			wantRefusal(t, g.Validate(), row.format, row.rule)
			if p, err := g.Marshal(); err == nil || p != nil {
				t.Fatal("Marshal wrote an invalid grant")
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase K"): a route's path is in plainest form.
func TestPlainPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/": true, "/a": true, "/a/b-c_d.e": true, "/..a": true, "/a.": true, "/" + strings.Repeat("a", 255): true,
		"/a/": true, "": false, "a": false, "//": false, "/a//": false, "/.": false, "/a/../b": false, "/a b": false, "/a%41": false,
		"/" + strings.Repeat("a", 256): false,
	} {
		if PlainPath(p) != want {
			t.Errorf("PlainPath(%q) = %v", p, !want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a socket is a plain absolute path
// of at most 256 bytes: it begins with "/", every component is 1 to 255
// bytes of A-Z a-z 0-9 . _ - @ +, and none is "." or "..".
func TestValidSocketPath(t *testing.T) {
	long := "/" + strings.Repeat("a/", 127) + "a" // 256 bytes
	if len(long) != MaxSocketPath {
		t.Fatalf("long path is %d bytes", len(long))
	}
	for s, want := range map[string]bool{
		"/a": true, "/run/app/app.sock": true, "/a/.hidden": true, "/a/b..c": true, "/x/A-Z_0.9@+": true,
		long: true, "/" + strings.Repeat("a", 255): true,
		"":                             false, // empty
		"/":                            false, // "/" alone
		"a/b":                          false, // relative
		"run/x.sock":                   false, // relative
		"/a/":                          false, // trailing slash
		"//a":                          false, // empty component
		"/a//b":                        false, // repeated slash
		"/a/./b":                       false, // "."
		"/a/../b":                      false, // ".."
		"/..":                          false,
		"/.":                           false,
		long + "a":                     false, // 257 bytes
		"/" + strings.Repeat("a", 256): false, // a component of 256 bytes
		"/a\x00b":                      false, // NUL
		"/a\nb":                        false, // control byte
		"/a b":                         false, // space
		"/a\\b":                        false, // backslash
		"/a%2fb":                       false, // percent
		"/caf\xc3\xa9":                 false, // not ASCII
		"/a:b":                         false,
		"/a/b\x7f":                     false,
	} {
		if ValidSocketPath(s) != want {
			t.Errorf("ValidSocketPath(%q) = %v", s, !want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): the report's destination is a port
// or a socket, and a name's live keys are counted.
func TestReportSocketsAndKeys(t *testing.T) {
	rows := []struct {
		name   string
		mutate func(r *Report)
		rule   string
	}{
		{"socket ok", func(r *Report) { r.Served[0].To = Destination{Kind: DestSocket, Socket: "/run/s/s.sock"} }, ""},
		{"keys only", func(r *Report) { r.Links[0] = LinkCount{Name: r.Links[0].Name, Keys: MaxKeysPerName} }, ""},
		{"socket with port", func(r *Report) { r.Served[0].To = Destination{Kind: DestSocket, Port: 80, Socket: "/s"} }, ruleDestSocket},
		{"socket empty", func(r *Report) { r.Served[0].To = Destination{Kind: DestSocket} }, ruleDestSocket},
		// Proves SPEC §6 ("Proposed for phase N"): a served socket is a plain absolute path.
		{"socket a name", func(r *Report) { r.Served[0].To = Destination{Kind: DestSocket, Socket: "s"} }, ruleDestSocket},
		// Proves SPEC §6 ("Proposed for phase N"): a served socket's path has no "..".
		{"socket dot dot", func(r *Report) { r.Served[0].To = Destination{Kind: DestSocket, Socket: "/a/../s"} }, ruleDestSocket},
		{"port with socket", func(r *Report) { r.Served[0].To.Socket = "/s" }, ruleDestPort},
		{"keys 65", func(r *Report) { r.Links[0].Keys = MaxKeysPerName + 1 }, ruleLinkCount},
		{"keys negative", func(r *Report) { r.Links[0].Keys = -1 }, ruleLinkCount},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r := validReport(t)
			row.mutate(r)
			if row.rule == "" {
				if _, err := r.Marshal(); err != nil {
					t.Fatal(err)
				}
				return
			}
			wantRefusal(t, r.Validate(), false, row.rule)
		})
	}
}
