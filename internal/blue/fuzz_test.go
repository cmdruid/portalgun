package blue

import (
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/link"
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

// Proves SPEC §6: any account file is read without failing, and a name is
// held only by an entry that names it with the number asked about.
func FuzzAccountHolds(f *testing.F) {
	f.Add([]byte(passwdSample), "svc", uint32(1001))
	f.Add([]byte("svc:x:+1001\n:::\n"), "svc", uint32(1001))
	f.Add([]byte(""), "", uint32(0))
	f.Fuzz(func(t *testing.T, passwd []byte, name string, uid uint32) {
		if !accountHolds(passwd, name, uid) {
			return
		}
		if !strings.Contains(string(passwd), name+":") || !strings.Contains(string(passwd), strconv.FormatUint(uint64(uid), 10)) {
			t.Fatal("held by a file that does not name it with its number")
		}
	})
}
