package blue

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// The names of the wildcard portal tests: two wildcard portals of one
// machine, a restricted static portal and an open one beside them, and the
// machine's wildcard "hive" with one fixed name.
const (
	sitesBase = "sites.example.test"
	otherBase = "other.example.test"
	appName   = "app.example.test"
	sitesA    = "a." + sitesBase
	sitesB    = "b." + sitesBase
	otherX    = "x." + otherBase
)

// wildPortal is a wildcard portal entry ("Proposed for phase P", P-C4).
func wildPortal(base string, port int, socket string) grant.Entry {
	return grant.Entry{Kind: grant.KindWildcard, Name: base, Access: grant.AccessOpen, Port: port, Socket: socket}
}

// wildPortalGrant is a grant, not signed, with the wildcard portals sites
// (socket /run/router/sites.sock) and other (socket
// /run/router/other.sock), the restricted static name app on port 8080, and
// the machine's wildcard hive with the fixed name grafana on port 8081.
func wildPortalGrant() *grant.Grant {
	return &grant.Grant{
		Format: grant.Format, Tunnel: testTunnel, Wildcard: "hive",
		Entries: []grant.Entry{
			static(appName, grant.AccessRestricted, 8080),
			fixedEntry(fixedOpen, 8081),
			wildPortal(otherBase, 0, "/run/router/other.sock"),
			wildPortal(sitesBase, 0, "/run/router/sites.sock"),
		},
	}
}

// Proves SPEC §6 ("Proposed for phase P"): the handshake's gate gives a
// name under a wildcard portal that portal's entry, destination and
// certificate "*.<label>.<zone>", and nothing of any other entry; an exact
// name keeps its own; the label itself, a deeper name and a name under the
// machine's wildcard that is not fixed are refused (P-C5, P-C9).
func TestGateWildcardPortal(t *testing.T) {
	g := wildPortalGrant()
	v := view{g: g}
	rows := []struct {
		name    string
		sni     string
		ok      bool
		entry   string
		socket  string
		port    int
		subject string
	}{
		// Proves SPEC §6 ("Proposed for phase P"): a name one label under a wildcard portal gets that portal's socket and its "*.<label>.<zone>" certificate (P-C9).
		{"under sites", sitesA, true, sitesBase, "/run/router/sites.sock", 0, "*." + sitesBase},
		// Proves SPEC §6 ("Proposed for phase P"): the server name is lowered before the rule, as for every name.
		{"under sites, capitals", "B.Sites.Example.Test", true, sitesBase, "/run/router/sites.sock", 0, "*." + sitesBase},
		// Proves SPEC §6 ("Proposed for phase P"): a name under another wildcard portal of the same machine gets that portal's socket and certificate, never sites' (P-C9).
		{"under other", otherX, true, otherBase, "/run/router/other.sock", 0, "*." + otherBase},
		// Proves SPEC §6 ("Proposed for phase P"): an exact restricted name keeps its own entry and certificate beside wildcard portals.
		{"restricted static", appName, true, appName, "", 8080, appName},
		// Proves SPEC §5: a fixed name is still served with the machine wildcard's certificate.
		{"fixed", fixedOpen, true, fixedOpen, "", 8081, "*." + hiveBase},
		// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal's own name is served by nothing (P-C5).
		{"the label itself", sitesBase, false, "", "", 0, ""},
		// Proves SPEC §6 ("Proposed for phase P"): a name two labels under a wildcard portal is served by nothing (P-C5).
		{"deeper", "c." + sitesA, false, "", "", 0, ""},
		// Proves SPEC §5: a name under the machine's wildcard that is not fixed is not served, wildcard portals or not.
		{"under hive, not fixed", "nope." + hiveBase, false, "", "", 0, ""},
		// Proves SPEC §6 ("Proposed for phase P"): a name under a label no entry holds is served by nothing.
		{"unknown label", "a.nobody.example.test", false, "", "", 0, ""},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			_, d, s, ok := gate(r.sni, v)
			if ok != r.ok {
				t.Fatalf("gate ok %v; want %v", ok, r.ok)
			}
			if !ok {
				return
			}
			if d.e.Name != r.entry || d.socket != r.socket || d.port != r.port || s.String() != r.subject {
				t.Fatalf("entry %q socket %q port %d subject %q", d.e.Name, d.socket, d.port, s)
			}
			if d.e.Kind == grant.KindWildcard && (d.restricted() || d.keys != nil) {
				t.Fatal("a wildcard portal is served with access rules")
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase P"): the rule of connection reuse
// under a wildcard portal (P-C10). On a connection whose server name a
// wildcard portal served, a request whose Host is exactly one label under
// that same portal is accepted; every other Host is refused, and on a
// connection made for any other entry only the server name itself is
// accepted.
func TestSameWildcardPortal(t *testing.T) {
	v := view{g: wildPortalGrant()}
	rows := []struct {
		name string
		sni  string
		host string
		want bool
	}{
		// Proves SPEC §6 ("Proposed for phase P"): a sibling under the same wildcard portal is accepted (P-C10).
		{"sibling", sitesA, sitesB, true},
		// Proves SPEC §6 ("Proposed for phase P"): a name under another wildcard portal of the same machine is refused (P-C10).
		{"under another wildcard portal", sitesA, otherX, false},
		// Proves SPEC §6 ("Proposed for phase P"): the wildcard portal's own name is refused (P-C10).
		{"the label itself", sitesA, sitesBase, false},
		// Proves SPEC §6 ("Proposed for phase P"): a deeper name is refused (P-C10).
		{"deeper", sitesA, "c." + sitesB, false},
		// Proves SPEC §6 ("Proposed for phase P"): an exact-name portal of the same machine is refused on a wildcard portal's connection (P-C10).
		{"restricted static", sitesA, appName, false},
		// Proves SPEC §6 ("Proposed for phase P"): a fixed name is refused on a wildcard portal's connection (P-C10).
		{"fixed", sitesA, fixedOpen, false},
		// Proves SPEC §6 ("Proposed for phase P"): on a restricted portal's connection a name under a wildcard portal is refused (P-C10).
		{"from restricted to wildcard", appName, sitesA, false},
		// Proves SPEC §6 ("Proposed for phase P"): on a fixed name's connection a name under a wildcard portal is refused (P-C10).
		{"from fixed to wildcard", fixedOpen, sitesA, false},
		// Proves SPEC §6 ("Proposed for phase P"): an unserved label is refused.
		{"unknown label", sitesA, "a.nobody.example.test", false},
		// Proves SPEC §6 ("Proposed for phase P"): on an exact-name portal's connection a name one label under that portal is refused: only a wildcard portal's connection takes a sibling (P-C10).
		{"one label under an exact-name portal, on its connection", appName, "x." + appName, false},
		// Proves SPEC §6 ("Proposed for phase P"): on a fixed name's connection a name one label under it is refused (P-C10).
		{"one label under a fixed name, on its connection", fixedOpen, "x." + fixedOpen, false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			_, d, _, ok := gate(r.sni, v)
			if !ok {
				t.Fatal("the connection's name is not served")
			}
			if got := sameWildcardPortal(v, d, mustName(t, r.host)); got != r.want {
				t.Fatalf("sameWildcardPortal = %v; want %v", got, r.want)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase P"): an exact name wins over a wildcard portal one label above it, also as another Host on that portal's connection: blue does not lean on the grant's own rule that no such pair is valid (P-C10).
//
// With a grant that passes its rules, any two of sameWildcardPortal's three
// conditions imply the third (an entry one label above the Host is found
// only for a wildcard portal, and only for a name exactly one label under
// it), so no valid grant makes one alone decide. This grant, built by hand,
// holds an exact name under the label, which the grant's rules refuse:
// only the check that the Host's entry is the connection's decides it.
func TestSameWildcardPortalExactWins(t *testing.T) {
	g := wildPortalGrant()
	g.Entries = append(g.Entries, static(sitesB, grant.AccessOpen, 8082))
	v := view{g: g}
	_, d, _, ok := gate(sitesA, v)
	if !ok {
		t.Fatal("the connection's name is not served")
	}
	if sameWildcardPortal(v, d, mustName(t, sitesB)) {
		t.Fatal("an exact name under the label was taken as a sibling")
	}
}

// hostEcho is a service that answers each request with the Host it
// received and the names of the headers it received, one per line.
type hostEcho struct{ name string }

func (h hostEcho) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var keys []string
	for k := range r.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(h.name + "\n" + r.Host + "\n")
	for _, k := range keys {
		b.WriteString(k + "\n")
	}
	_, _ = io.WriteString(w, b.String())
}

// startWildPortals starts blue with the grant of wildPortalGrant, but with
// each destination a port of its own service (a machine set up with
// --allow-ports): sites, other, app and grafana. It waits until every
// certificate is served.
func startWildPortals(t *testing.T) *fixture {
	t.Helper()
	ports := map[string]int{}
	for _, n := range []string{"sites", "other", "app", "grafana"} {
		s := httptest.NewServer(hostEcho{name: n})
		t.Cleanup(s.Close)
		ports[n] = servicePort(t, s)
	}
	f := startFixture(t, fixtureOpts{})
	g := wildPortalGrant()
	g.Entries[0].Port = ports["app"]
	g.Entries[1].Port = ports["grafana"]
	g.Entries[2] = wildPortal(otherBase, ports["other"], "")
	g.Entries[3] = wildPortal(sitesBase, ports["sites"], "")
	f.sendGrantWith(g.Entries, func(x *grant.Grant) { x.Wildcard = "hive" })
	f.waitServing(appName, fixedOpen)
	for _, n := range []string{sitesA, otherX} {
		testutil.Eventually(t, within, "a handshake for "+n, func() bool {
			ctx, cancel := context.WithTimeout(context.Background(), within)
			defer cancel()
			c, err := f.dialTLS(ctx, n)
			if err != nil {
				return false
			}
			c.Close()
			return true
		})
	}
	return f
}

// rawExchange sends one HTTP/1.1 request with the Host header host on a
// new connection whose handshake named sni, with the extra header lines
// given, and returns the answer's status and body.
func rawExchange(t *testing.T, f *fixture, sni, host, path string, lines ...string) (int, string, http.Header) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	c, err := f.dialTLS(ctx, sni)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n"
	for _, l := range lines {
		req += l + "\r\n"
	}
	req += "Connection: close\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b), resp.Header
}

// Proves SPEC §6 ("Proposed for phase P"): on a connection made for a name
// under a wildcard portal, blue forwards a request for a sibling under the
// same portal to that portal's service with the Host asked, and answers
// 421 for any other Host: under another wildcard portal of the machine, the
// bare label, a deeper name, an exact-name portal, a port other than 443;
// capitals and ":443" are the same name (P-C10). A restricted portal's
// connection reaches no wildcard portal by Host, nor the reverse.
func TestWildcardPortalHostRule(t *testing.T) {
	f := startWildPortals(t)
	rows := []struct {
		name      string
		sni, host string
		code      int
		service   string
		hostSeen  string
	}{
		// Proves SPEC §6 ("Proposed for phase P"): the name of the handshake itself is forwarded to its wildcard portal's service with its Host (P-C10, P-C11).
		{"same name", sitesA, sitesA, 200, "sites", sitesA},
		// Proves SPEC §6 ("Proposed for phase P"): a sibling under the same wildcard portal is forwarded with its own Host (P-C10, P-C11).
		{"sibling", sitesA, sitesB, 200, "sites", sitesB},
		// Proves SPEC §6 ("Proposed for phase P"): a sibling in capitals is the same name, and the service receives the Host as it was sent (P-C10, P-C11).
		{"sibling in capitals", sitesA, "B.Sites.Example.Test", 200, "sites", "B.Sites.Example.Test"},
		// Proves SPEC §6 ("Proposed for phase P"): a sibling with ":443" is the same name (P-C10).
		{"sibling with :443", sitesA, sitesB + ":443", 200, "sites", sitesB + ":443"},
		// Proves SPEC §6 ("Proposed for phase P"): a sibling with another port is 421 (P-C10).
		{"sibling with another port", sitesA, sitesB + ":8443", 421, "", ""},
		// Proves SPEC §6 ("Proposed for phase P"): a name under another wildcard portal of the same machine is 421 (P-C10).
		{"under another wildcard portal", sitesA, otherX, 421, "", ""},
		// Proves SPEC §6 ("Proposed for phase P"): the bare label is 421 (P-C10).
		{"the label itself", sitesA, sitesBase, 421, "", ""},
		// Proves SPEC §6 ("Proposed for phase P"): a deeper name is 421 (P-C10).
		{"deeper", sitesA, "c." + sitesB, 421, "", ""},
		// Proves SPEC §6 ("Proposed for phase P"): a restricted exact-name portal of the same machine is 421 on a wildcard portal's connection (P-C10).
		{"restricted portal by Host", sitesA, appName, 421, "", ""},
		// Proves SPEC §6 ("Proposed for phase P"): a fixed name is 421 on a wildcard portal's connection (P-C10).
		{"fixed name by Host", sitesA, fixedOpen, 421, "", ""},
		// Proves SPEC §6 ("Proposed for phase P"): on a restricted portal's connection a name under a wildcard portal is 421 (P-C10).
		{"from restricted to wildcard", appName, sitesA, 421, "", ""},
		// Proves SPEC §6 ("Proposed for phase P"): on a fixed name's connection a name under a wildcard portal is 421 (P-C10).
		{"from fixed to wildcard", fixedOpen, sitesB, 421, "", ""},
		// Proves SPEC §6 ("Proposed for phase P"): a name under another wildcard portal reaches its own service, not sites' (P-C10).
		{"other portal's own", otherX, otherX, 200, "other", otherX},
		// Proves SPEC §6 ("Proposed for phase P"): on an exact-name portal's connection a Host one label under that portal is 421 (P-C10).
		{"one label under the exact portal, on its connection", appName, "x." + appName, 421, "", ""},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			code, body, _ := rawExchange(t, f, r.sni, r.host, "/")
			if code != r.code {
				t.Fatalf("status %d; want %d (%q)", code, r.code, body)
			}
			if r.code != 200 {
				if body != bodyMisdirected {
					t.Fatalf("body %q", body)
				}
				return
			}
			lines := strings.Split(body, "\n")
			if lines[0] != r.service || lines[1] != r.hostSeen {
				t.Fatalf("service %q, Host %q; want %q, %q", lines[0], lines[1], r.service, r.hostSeen)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase P"): two names under one wildcard
// portal share one HTTP/2 connection, as a browser coalesces them under the
// one certificate, and each request reaches the portal's service with its
// own Host; a name under another wildcard portal on that connection is 421
// (P-C10).
func TestWildcardPortalHTTP2Reuse(t *testing.T) {
	f := startWildPortals(t)
	c := f.client(sitesA, true)
	for _, host := range []string{sitesA, sitesB, "c." + sitesBase} {
		resp, body := get(t, c, "https://"+host+"/", nil)
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
			t.Fatalf("%s: %d over HTTP/%d", host, resp.StatusCode, resp.ProtoMajor)
		}
		if lines := strings.Split(body, "\n"); lines[0] != "sites" || lines[1] != host {
			t.Fatalf("%s: service %q Host %q", host, lines[0], lines[1])
		}
	}
	resp, _ := get(t, c, "https://"+otherX+"/", nil)
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("another wildcard portal's name on the connection: %d", resp.StatusCode)
	}
	// Proves SPEC §6 ("Proposed for phase P"): over HTTP/2, on an exact-name portal's connection, a name one label under that portal is 421 (P-C10).
	resp, _ = get(t, f.client(appName, true), "https://x."+appName+"/", nil)
	if resp.StatusCode != http.StatusMisdirectedRequest || resp.ProtoMajor != 2 {
		t.Fatalf("one label under the exact portal on its connection: %d over HTTP/%d", resp.StatusCode, resp.ProtoMajor)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): what a wildcard portal's service
// receives from portalgun is the Host asked, X-Forwarded-For and
// X-Forwarded-Proto and nothing else: no X-Forwarded-Host, no
// X-Portalgun-*, and each such header a client sent removed (P-C11). Blue's
// own paths do not exist there: /.portalgun/ is forwarded to the service,
// credentials untouched, and blue sets no cookie of its own (P-C10, "Not
// built": no links or keys on a wildcard portal).
func TestWildcardPortalWhatTheServiceReceives(t *testing.T) {
	f := startWildPortals(t)
	for _, path := range []string{"/", "/.portalgun/link/abc", "/.portalgun/session"} {
		code, body, h := rawExchange(t, f, sitesA, sitesB, path,
			"X-Forwarded-Host: evil.example.test", "X-Forwarded-For: 203.0.113.9", "X-Portalgun-Key: forged",
			"X-Real-IP: 203.0.113.9", "Forwarded: for=203.0.113.9", "Authorization: Bearer service-own",
			"Cookie: __Host-portalgun.session=planted")
		if code != http.StatusOK {
			t.Fatalf("%s: %d", path, code)
		}
		lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
		if lines[0] != "sites" || lines[1] != sitesB {
			t.Fatalf("%s: service %q Host %q", path, lines[0], lines[1])
		}
		got := lines[2:]
		// What the client sent that is the service's own (Authorization,
		// Cookie), HTTP's own (Accept-Encoding, and "Connection: close",
		// since no connection to a service is used twice), and portalgun's
		// two: whatever is there must be within want.
		want := []string{"Accept-Encoding", "Authorization", "Connection", "Cookie", "X-Forwarded-For", "X-Forwarded-Proto"}
		for _, k := range got {
			if !slices.Contains(want, k) {
				t.Fatalf("%s: the service received %q", path, k)
			}
		}
		for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "Authorization"} {
			if !slices.Contains(got, k) {
				t.Fatalf("%s: the service did not receive %q: %q", path, k, got)
			}
		}
		if v := h.Values("Set-Cookie"); len(v) != 0 {
			t.Fatalf("%s: blue set a cookie on a wildcard portal: %q", path, v)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a report lists a wildcard
// portal once, under "<label>.<zone>", marked as a wildcard, with its
// socket and the word of its walk, beside the exact names; its certificate
// is "*.<label>.<zone>" (P-C12).
func TestServedListWildcardPortal(t *testing.T) {
	v := view{g: wildPortalGrant()}
	got := servedList(v, func(string) socketWords { return socketWords{path: grant.WordOK} }, func(int) string { return "" })
	want := []grant.Served{
		{Name: appName, Port: 8080},
		{Name: fixedOpen, Port: 8081},
		{Name: otherBase, Wildcard: true, Socket: "/run/router/other.sock", Path: grant.WordOK},
		{Name: sitesBase, Wildcard: true, Socket: "/run/router/sites.sock", Path: grant.WordOK},
	}
	slices.SortFunc(got, func(a, b grant.Served) int { return strings.Compare(a.Name, b.Name) })
	if !slices.Equal(got, want) {
		t.Fatalf("served %+v; want %+v", got, want)
	}
	var subjects []string
	for _, s := range servedSubjects(v.g) {
		subjects = append(subjects, s.String())
	}
	sort.Strings(subjects)
	if w := []string{"*." + hiveBase, "*." + otherBase, "*." + sitesBase, appName}; !slices.Equal(subjects, w) {
		t.Fatalf("subjects %q; want %q", subjects, w)
	}
	r := makeReport(reportInput{portalKey: "k", now: 1, mem: memory{StateCreated: 1}, served: got})
	r.PortalKey = newRedID(t).Public().String()
	if err := r.Validate(); err != nil {
		t.Fatalf("the report is not valid: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a challenge is presented for a
// wildcard of the grant in force only: the machine's wildcard and each
// wildcard portal's, with or without "*." and in any case; never a name's
// own, the label of nothing, or a deeper wildcard (P-C9).
func TestWildcardSubjectOfChallenge(t *testing.T) {
	g := wildPortalGrant()
	for _, r := range []struct {
		id   string
		want string
	}{
		{"*." + sitesBase, "*." + sitesBase},
		{"*.SITES.example.test", "*." + sitesBase},
		{"*." + otherBase, "*." + otherBase},
		{"*." + hiveBase, "*." + hiveBase},
		{"*.nobody.example.test", ""},
		{"*." + sitesA, ""},
		{sitesBase, ""},
		{appName, ""},
		{"*." + appName, ""},
	} {
		s, ok := wildcardSubjectOf(g, r.id)
		if got := map[bool]string{true: s.String(), false: ""}[ok]; got != r.want {
			t.Errorf("%q: %q; want %q", r.id, got, r.want)
		}
	}
	if _, ok := wildcardSubjectOf(nil, "*."+sitesBase); ok {
		t.Fatal("a challenge with no grant in force")
	}
}

// Proves SPEC §6 ("Proposed for phase P"): each wildcard certificate is
// issued under the account its own grant entry names: the machine's
// wildcard under the grant's wildcard issuer, a wildcard portal under its
// own issuer, empty being the first account; an account blue does not hold
// gives no order (P-C9; "Decided by the owner" 1).
func TestWildcardPortalIssuer(t *testing.T) {
	r := newIssuerRig(t, true)
	g := func(portalIssuer string) {
		r.grant++
		unlisted := fixedEntry(unlistedFixed, 3000)
		unlisted.Unlisted, unlisted.Access = true, grant.AccessRestricted
		sites := wildPortal(sitesBase, 3001, "")
		sites.Issuer = portalIssuer
		other := wildPortal(otherBase, 3002, "")
		es := []grant.Entry{unlisted, sites, other}
		env := grantFor(r.t, r.admin, r.p.pub.Portal, r.grant, es, func(g *grant.Grant) { g.WildcardIssuer = secondAddr })
		if !r.p.applyGrant(env, r.m) {
			r.t.Fatal("grant not accepted")
		}
	}
	hive, sites, other := wildSub(t, hiveBase), wildSub(t, sitesBase), wildSub(t, otherBase)
	// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal naming the first account is issued there while the machine's wildcard goes to the second.
	g(firstAddr)
	if r.m.configFor(hive) != r.m.wildCfg || r.m.configFor(sites) != r.m.dnsCfg || r.m.configFor(other) != r.m.dnsCfg {
		t.Fatal("first: each wildcard's account is not its own entry's")
	}
	// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal naming the second account is issued there; the other portal, naming none, stays on the first.
	g(secondAddr)
	if r.m.configFor(hive) != r.m.wildCfg || r.m.configFor(sites) != r.m.wildCfg || r.m.configFor(other) != r.m.dnsCfg {
		t.Fatal("second: each wildcard's account is not its own entry's")
	}
	// Proves SPEC §6 ("Proposed for phase P"): a wildcard portal naming an account blue does not hold gets no configuration, and so no order; the others are unchanged.
	g("https://unknown.example.test/acct/9")
	if r.m.configFor(sites) != nil || r.m.configFor(hive) != r.m.wildCfg || r.m.configFor(other) != r.m.dnsCfg {
		t.Fatal("unknown: an order would be placed, or another wildcard moved")
	}
	// The certificates in the cache are renewed under the same accounts.
	cfg, err := r.m.configForCert(certmagic.Certificate{Names: []string{"*." + otherBase}})
	if err != nil || cfg != r.m.dnsCfg {
		t.Fatalf("the cache's certificate of other: %v", err)
	}
	cfg, err = r.m.configForCert(certmagic.Certificate{Names: []string{"*." + hiveBase}})
	if err != nil || cfg != r.m.wildCfg {
		t.Fatalf("the cache's certificate of hive: %v", err)
	}
	if _, err := r.m.configForCert(certmagic.Certificate{Names: []string{"*." + sitesBase}}); err == nil {
		t.Fatal("a certificate under an account blue does not hold is renewed")
	}
	if _, err := r.m.configForCert(certmagic.Certificate{Names: []string{"*." + otherBase, "*." + hiveBase}}); err == nil {
		t.Fatal("a certificate of two wildcards is renewed")
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a machine that takes sockets
// only (set up without --allow-ports) refuses, whole, a grant with any
// entry that leads to a port, with the fixed reason; the grant in force
// stays; it serves nothing new from the refused grant; a grant of sockets
// only is accepted (D-3).
func TestSocketsOnlyRefusesPortGrant(t *testing.T) {
	u := newUnit(t)
	cfg := u.config(u.clock)
	cfg.AllowPorts = false
	p, err := newPortal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := u.clock.Now().Unix()
	times := func(g *grant.Grant) { g.Signed, g.Expires = now, now+lifetime }
	sockets := []grant.Entry{
		{Kind: grant.KindStatic, Name: appName, Access: grant.AccessOpen, Socket: "/run/app/app.sock"},
		wildPortal(sitesBase, 0, "/run/router/sites.sock"),
	}
	if !p.applyGrant(grantFor(t, u.admin, u.keys.Portal, 10, sockets, times), nil) {
		t.Fatal("a grant of sockets only refused")
	}
	inForce := p.grant.Load()
	for i, es := range [][]grant.Entry{
		// A port on a static entry beside sockets.
		append(slices.Clone(sockets), static("new.example.test", grant.AccessOpen, 8080)),
		// A wildcard portal on a port.
		{sockets[0], wildPortal(sitesBase, 8080, "")},
	} {
		if p.applyGrant(grantFor(t, u.admin, u.keys.Portal, int64(11+i), es, times), nil) {
			t.Fatal("a grant leading to a port accepted")
		}
		if p.grant.Load() != inForce {
			t.Fatal("the refused grant changed the grant in force")
		}
		s := p.status()
		if s.Refused != uint64(i+1) || s.LastRefusal == nil || s.LastRefusal.Reason != "leads to a port, and this machine takes sockets only" ||
			s.LastRefusal.What != "grant" || s.LastRefusal.Serial != int64(11+i) {
			t.Fatalf("refusal %+v, count %d", s.LastRefusal, s.Refused)
		}
		if _, ok := p.currentView().lookup(mustName(t, "new.example.test")); ok {
			t.Fatal("a name of the refused grant is served")
		}
	}
	// The same grant, to a machine set up with --allow-ports, is accepted.
	if !u.p.applyGrant(grantFor(t, u.admin, u.keys.Portal, 20, append(slices.Clone(sockets), static("new.example.test", grant.AccessOpen, 8080)), times), nil) {
		t.Fatal("a machine with --allow-ports refused a port")
	}
}

// Proves SPEC §6 ("Proposed for phase P"): D-3's reason is the fixed text
// of grant.ErrSocketsOnly, which holds no input.
func TestSocketsOnlyReason(t *testing.T) {
	if got := reason(grant.ErrSocketsOnly); got != grant.ErrSocketsOnly.Error() || !fixedText(got) {
		t.Fatalf("reason %q", got)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a stored grant that leads to a
// port is not put in force by a machine that takes sockets only, whatever
// its state directory holds (D-3).
func TestSocketsOnlyIgnoresStoredPortGrant(t *testing.T) {
	u := newUnit(t)
	now := u.clock.Now().Unix()
	env := grantFor(t, u.admin, u.keys.Portal, 10, []grant.Entry{static(appName, grant.AccessOpen, 8080)}, func(g *grant.Grant) { g.Signed, g.Expires = now, now+lifetime })
	if !u.p.applyGrant(env, nil) {
		t.Fatal("grant refused")
	}
	cfg := u.config(u.clock)
	cfg.AllowPorts = false
	p, err := newPortal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if p.grant.Load() != nil {
		t.Fatal("a stored grant leading to a port is in force on a machine that takes sockets only")
	}
	if u.open(u.clock).grant.Load() == nil {
		t.Fatal("the stored grant is not in force with --allow-ports")
	}
}

// Proves SPEC §6 ("Proposed for phase P"): without a dialer for ports (a
// machine that takes sockets only) the forwarder's connection to a port is
// the word failed, and nothing connects to 127.0.0.1: a listener there has
// no connection waiting (D-4).
func TestSocketsOnlyNoLoopbackDial(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f := newForwarder(slog.New(slog.NewTextHandler(io.Discard, nil)), limits{}, time.Now, machineAfter)
	if c, word := f.dialPort(context.Background(), ln.Addr().(*net.TCPAddr).Port); c != nil || word != grant.WordFailed {
		t.Fatalf("a connection or the word %q", word)
	}
	// The kernel completes a connection to a listening socket before
	// Accept; a deadline already passed asks only whether one is waiting.
	if err := ln.(*net.TCPListener).SetDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if c, err := ln.Accept(); err == nil {
		c.Close()
		t.Fatal("blue connected to the port")
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a running blue set up without
// --allow-ports has no dialer for ports, and one set up with it has (D-4);
// and its reports say "unconfined" exactly when its start-up self-test
// found the network not confined and it was set up with
// --allow-unconfined, which on a confining host changes nothing (D-14).
func TestRunSocketsOnlyAndUnconfined(t *testing.T) {
	sent := func(netip.AddrPort) error { return nil }
	for _, c := range []struct {
		name                        string
		allowPorts, allow, confines bool
		want                        string
	}{
		{"default", false, false, true, ""},
		{"allow ports", true, false, true, ""},
		{"allow unconfined, host confines", false, true, true, ""},
		{"allow unconfined, host does not confine", false, true, false, grant.NetworkUnconfined},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := fixtureOpts{config: func(cfg *Config) {
				cfg.AllowPorts, cfg.AllowUnconfined = c.allowPorts, c.allow
			}}
			if !c.confines {
				o.probe = sent
			}
			f := startFixture(t, o)
			r := f.waitReport("a report", func(*grant.Report) bool { return true })
			if r.Network != c.want {
				t.Fatalf("network %q; want %q", r.Network, c.want)
			}
			h := testHandler(f, time.Now, nil)
			if (h.fwd.ports != nil) != c.allowPorts {
				t.Fatalf("a dialer for ports: %v", h.fwd.ports != nil)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase P"): the socket refusal log gate
// counts every name under a wildcard portal as the portal, and logs it as
// "*.<label>.<zone>", so that invented names neither fill the gate nor
// reach the log ("the label is one name").
func TestSocketRefusedGatesByPortal(t *testing.T) {
	u := newUnit(t)
	now := u.clock.Now().Unix()
	env := grantFor(t, u.admin, u.keys.Portal, 10, []grant.Entry{wildPortal(sitesBase, 0, "/run/router/sites.sock")}, func(g *grant.Grant) { g.Signed, g.Expires = now, now+lifetime })
	if !u.p.applyGrant(env, nil) {
		t.Fatal("grant refused")
	}
	at := time.Unix(now, 0)
	for _, n := range []string{sitesA, sitesB, "c." + sitesBase} {
		u.p.socketRefused(mustName(t, n), grant.WordMissing, at)
	}
	if got := u.log.count("socket refused"); got != 1 {
		t.Fatalf("logged %d refusals; want 1", got)
	}
	logged := strings.Join(u.log.all(), "\n")
	if strings.Contains(logged, sitesA) || !strings.Contains(logged, "name=*."+sitesBase) {
		t.Fatalf("the log: %q", logged)
	}
	if n := len(u.p.sockets.refusals.names); n != 1 {
		t.Fatalf("the gate keeps %d names", n)
	}
}
