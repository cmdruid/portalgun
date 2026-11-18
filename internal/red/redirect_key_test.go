package red

import (
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// keyFile is a file whose grants hold names that take keys in the path
// until step O2 (restricted, with a route: keyname, both), a restricted name
// without a route, an open name, one with a route, a fixed name under a
// wildcard that takes keys, and, in a second grant, another machine's name
// that takes keys.
func keyFile(t *testing.T) *file {
	t.Helper()
	rt := &grant.Route{Path: "/", Methods: []string{"GET"}}
	g1 := &grant.Grant{Wildcard: "hive", Entries: []grant.Entry{
		{Kind: grant.KindStatic, Name: "keyname.example.test", Access: grant.AccessRestricted, Route: rt},
		{Kind: grant.KindStatic, Name: "both.example.test", Access: grant.AccessRestricted, Route: rt},
		{Kind: grant.KindStatic, Name: "linked.example.test", Access: grant.AccessRestricted},
		{Kind: grant.KindStatic, Name: "open.example.test", Access: grant.AccessOpen},
		{Kind: grant.KindStatic, Name: "routed.example.test", Access: grant.AccessOpen, Route: rt},
		{Kind: grant.KindFixed, Name: "door.hive.example.test", Access: grant.AccessRestricted, Route: rt},
	}}
	g2 := &grant.Grant{Entries: []grant.Entry{
		{Kind: grant.KindStatic, Name: "other.example.test", Access: grant.AccessRestricted, Route: rt},
	}}
	k1, k2 := newAdmin(t).Public(), newAdmin(t).Public()
	f := &file{
		grants: map[signed.PublicKey]*portalGrant{k1: {grant: g1}, k2: {grant: g2}},
		routes: map[names.Name]signed.PublicKey{},
	}
	for k, pg := range f.grants {
		for _, e := range pg.grant.Entries {
			f.routes[mustName(t, e.Name)] = k
		}
	}
	return f
}

func TestKeyNameHost(t *testing.T) {
	f := keyFile(t)
	rows := []struct {
		host string
		want bool
	}{
		// Proves SPEC §6 ("Proposed for phase K") K-80: a name whose mode is key is refused on port 80.
		{"keyname.example.test", true},
		// Proves SPEC §6 ("Proposed for phase K") K-80: a name whose mode is link,key is refused.
		{"both.example.test", true},
		// Proves SPEC §6 ("Proposed for phase K") K-80: a link name is redirected as before.
		{"linked.example.test", false},
		// Proves SPEC §6 ("Proposed for phase K") K-80: an open name is redirected as before.
		{"open.example.test", false},
		// Proves SPEC §6 ("Proposed for phase O"): an open name with a route takes no key, and is redirected (O-10).
		{"routed.example.test", false},
		// Proves SPEC §6 ("Proposed for phase K") K-80: a fixed name under a wildcard with mode key is refused.
		{"door.hive.example.test", true},
		// Proves SPEC §6 ("Proposed for phase K") K-80: a name in no grant is handled as before.
		{"nobody.example.test", false},
		// Proves SPEC §6 ("Proposed for phase K") K-80: a key name in another machine's grant is refused too.
		{"other.example.test", true},
		// Proves SPEC §6 ("Proposed for phase K") K-80: the port-80 suffix does not slip a key name past.
		{"keyname.example.test:80", true},
		// Proves SPEC §6 ("Proposed for phase K") K-80: capitals do not slip a key name past.
		{"KEYNAME.Example.TEST", true},
		{"KEYNAME.example.test:80", true},
		// Proves SPEC §6 ("Proposed for phase K") K-80: a host red would refuse anyway is not a key name.
		{"keyname.example.test:443", false},
		{"", false},
	}
	for _, r := range rows {
		if got := keyNameHost(r.host, f.takesKey); got != r.want {
			t.Errorf("keyNameHost(%q) = %v, want %v", r.host, got, r.want)
		}
	}
	// Proves SPEC §6 ("Proposed for phase K") K-80: with no file, or no lookup, nothing takes keys.
	if keyNameHost("keyname.example.test", (*file)(nil).takesKey) || keyNameHost("keyname.example.test", nil) {
		t.Error("a name took keys with nothing loaded")
	}
}

// Proves SPEC §6 ("Proposed for phase K") K-80: a request on port 80 for a
// name that takes keys gets a fixed 403 with no Location, whose body and the
// log hold nothing of the host, path or query; any other name is redirected.
func TestRedirectKeyName(t *testing.T) {
	f := keyFile(t)
	rs := startRedirect(t, RedirectConfig{TakesKey: f.takesKey})
	const want = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 51\r\nConnection: close\r\n\r\n" + redirectKeyRefusal
	for _, host := range []string{"keyname.example.test", "KEYNAME.example.test:80"} {
		got := rs.exchange("GET /SECRETKEY?q=SECRETQ HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
		if got != want {
			t.Errorf("%s: answer %q, want %q", host, got, want)
		}
	}
	got := rs.exchange("GET /a?b=c HTTP/1.1\r\nHost: open.example.test\r\n\r\n")
	if w := strings.ReplaceAll(redirect308, "NAME", "open.example.test"); got != w {
		t.Errorf("open name: answer %q, want %q", got, w)
	}
	if l := strings.ToLower(rs.log.String()); strings.Contains(l, "secret") || strings.Contains(l, "keyname") {
		t.Errorf("the log repeats what a client sent: %s", rs.log.String())
	}
}
