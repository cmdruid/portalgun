package blue

import (
	"net/http"
	"net/netip"
	"path"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
)

// Proves SPEC §11: the request rules take any header name, value and address
// without failing, and decide as the specification says.
func FuzzRequestRules(f *testing.F) {
	f.Add("X-Forwarded-For", "websocket", "192.0.2.7:1")
	f.Add("x_portalgun_payload", "websocket, foo", "[2001:db8::1]:443")
	f.Add("Upgrade", "Upgrade", "[::ffff:192.0.2.1]:80")
	f.Add("", ",,,", "tunnel")
	f.Fuzz(func(t *testing.T, name, value, remote string) {
		lower := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		want := lower == "forwarded" || lower == "x-real-ip" ||
			strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-portalgun-")
		if removedRequestHeader(name) != want {
			t.Fatalf("removedRequestHeader disagrees with the rule")
		}

		h := http.Header{"Upgrade": {value}, "Connection": {value}}
		up, code := requestShape("GET", 1, 1, h)
		if up == upgradeWebSocket && (code != 0 || !strings.EqualFold(strings.Trim(value, " \t"), "websocket")) {
			t.Fatalf("an upgrade passed that is not a WebSocket's")
		}
		if up == upgradeRefused && code != http.StatusBadRequest {
			t.Fatalf("a refused upgrade got %d", code)
		}

		if v, ok := visitor(remote); ok {
			a, err := netip.ParseAddr(v)
			if err != nil || a.String() != v || a.Is4In6() || a.Zone() != "" {
				t.Fatalf("visitor gave a non-canonical address")
			}
		}
	})
}

// Proves SPEC §6 and AGENTS.md rule 2: any path a visitor sends is judged
// without failing, and every path that is, or cleans to, one under
// /.portalgun/ is blue's own on a link name.
func FuzzOwnPath(f *testing.F) {
	f.Add("/.portalgun/link")
	f.Add("/a/../.portalgun/x")
	f.Add("/.portalgun")
	f.Add("//.portalgun/")
	f.Add("*")
	f.Add("")
	f.Fuzz(func(t *testing.T, p string) {
		own := isOwnPath(p)
		c := path.Clean("/" + p)
		if (strings.HasPrefix(p, "/.portalgun/") || strings.HasPrefix(c, "/.portalgun/") || c == "/.portalgun") && !own {
			t.Fatalf("a path under /.portalgun/ was not blue's")
		}
		if p == link.Path && !own {
			t.Fatal("the link's own path was not blue's")
		}
	})
}

// Proves SPEC §6 ("Proposed for phase P") and AGENTS.md rule 2: any server
// name and Host a visitor sends are judged without failing, and a request
// passes only for the handshake's own name, or, on a wildcard portal's
// connection, for a name exactly one label under that same portal, which
// the one lookup gives the same entry; never for an entry other than the
// handshake's (P-C10).
func FuzzRouteRule(f *testing.F) {
	for _, s := range [][2]string{
		{sitesA, sitesB}, {sitesA, "B.SITES.example.test:443"}, {sitesA, otherX}, {sitesA, sitesBase},
		{sitesA, "c." + sitesB}, {sitesA, appName}, {appName, sitesA}, {appName, appName + ":443"},
		{sitesA, sitesB + ":8443"}, {sitesA, sitesB + "."}, {"", ""}, {sitesA, "[::1]:443"},
	} {
		f.Add(s[0], s[1])
	}
	v := view{g: wildPortalGrant()}
	f.Fuzz(func(t *testing.T, sni, host string) {
		n, d, ok := routeRule(v, sni, host)
		if !ok {
			return
		}
		hs, err := names.FromHandshake(sni)
		if err != nil {
			t.Fatal("a request passed with a server name that is not a name")
		}
		h, err := names.FromHost(host)
		if err != nil || h != n {
			t.Fatal("a request passed for another name than its host's")
		}
		at, ok := v.lookup(hs)
		if !ok || at.e != d.e {
			t.Fatal("a request passed under another entry than its handshake's")
		}
		if n == hs {
			return
		}
		p, ok := grant.Parent(n)
		if d.e.Kind != grant.KindWildcard || !ok || p.String() != d.e.Name {
			t.Fatal("a request for another name passed outside a wildcard portal")
		}
		if e, ok := v.g.Lookup(n); !ok || e != d.e {
			t.Fatal("a request passed for a name the lookup gives another entry")
		}
	})
}
