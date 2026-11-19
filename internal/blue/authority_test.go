package blue

import (
	"strings"
	"testing"
)

// Proves SPEC §6 ("Proposed for phase P"): an HTTP/2 request whose host header differs from its :authority is routed, judged and forwarded by its :authority alone, the one name the rules saw: the host header can neither reach another portal's service nor change the Host the service receives (P-C10; stage (ii) review, an item not checked).
func TestHTTP2HostHeaderDiffersFromAuthority(t *testing.T) {
	f := startWildPortals(t)
	rows := []struct {
		name, sni, authority, host string
		status, service, hostSeen  string
	}{
		// The :authority a sibling, the host another wildcard portal's name: the sibling's service, with the sibling's Host.
		{"sibling, host under another portal", sitesA, sitesB, otherX, "200", "sites", sitesB},
		// The :authority the connection's own name, the host an exact-name portal: still sites, with sitesA.
		{"own name, host an exact portal", sitesA, sitesA, appName, "200", "sites", sitesA},
		// The :authority another wildcard portal's name, the host a sibling: 421, as the :authority alone decides.
		{"authority under another portal, host a sibling", sitesA, otherX, sitesB, "421", "", ""},
		// On an exact portal's connection, the :authority a name one label under it, the host its own name: 421.
		{"exact portal, authority one label under it", appName, "x." + appName, appName, "421", "", ""},
	}
	for i, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			h := f.h2To(t, r.sni)
			id := uint32(2*i + 1)
			h.request(id, [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":authority", r.authority}, {"host", r.host}}, nil)
			a := h.answer(id)
			t.Logf(":authority %s, host %s: status %q reset %v body %q", r.authority, r.host, a.status, a.reset, a.body)
			if a.reset {
				// A server may refuse such a request as malformed (RFC 9113,
				// 8.3.1): that reaches no service either.
				return
			}
			if a.status != r.status {
				t.Fatalf("status %q; want %q", a.status, r.status)
			}
			if r.status != "200" {
				return
			}
			lines := strings.Split(a.body, "\n")
			if lines[0] != r.service || lines[1] != r.hostSeen {
				t.Fatalf("service %q, Host %q; want %q, %q", lines[0], lines[1], r.service, r.hostSeen)
			}
		})
	}
}
