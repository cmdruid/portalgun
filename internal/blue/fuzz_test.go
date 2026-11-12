package blue

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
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
