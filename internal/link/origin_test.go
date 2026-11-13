package link

import (
	"testing"

	"github.com/cmdruid/portalgun/internal/names"
)

const own = "https://a.example.test"

func testName(t testing.TB) names.Name {
	t.Helper()
	n, err := names.Parse("a.example.test")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func one(s string) []string { return []string{s} }

// mk builds Marks of single lines; "-" means the header is absent.
func mk(site, mode, dest, origin string) Marks {
	var m Marks
	if site != "-" {
		m.Site = one(site)
	}
	if mode != "-" {
		m.Mode = one(mode)
	}
	if dest != "-" {
		m.Dest = one(dest)
	}
	if origin != "-" {
		m.Origin = one(origin)
	}
	return m
}

type row struct {
	name   string
	method string
	up     bool
	m      Marks
	want   Refused
}

func TestJudge(t *testing.T) {
	n := testName(t)
	var rows []row
	add := func(name, method string, up bool, m Marks, want Refused) {
		rows = append(rows, row{name, method, up, m, want})
	}

	// Allowed: what real browsers send.
	// Proves SPEC §6: a navigation by GET is allowed whatever the site (typed page load).
	add("typed page load", "GET", false, mk("none", "navigate", "document", "-"), Allowed)
	// Proves SPEC §6: a request with Sec-Fetch-Site same-origin is allowed.
	add("own api GET cors", "GET", false, mk("same-origin", "cors", "empty", "-"), Allowed)
	// Proves SPEC §6: a request with Sec-Fetch-Site same-origin is allowed.
	add("own api GET cors with origin", "GET", false, mk("same-origin", "cors", "empty", own), Allowed)
	// Proves SPEC §6: a request with Sec-Fetch-Site same-origin is allowed.
	add("own api GET same-origin mode", "GET", false, mk("same-origin", "same-origin", "empty", "-"), Allowed)
	// Proves SPEC §6: a request with Sec-Fetch-Site same-origin is allowed.
	add("own api POST cors", "POST", false, mk("same-origin", "cors", "empty", own), Allowed)
	// Proves SPEC §6: a request with Sec-Fetch-Site same-origin is allowed.
	add("own api POST same-origin mode", "POST", false, mk("same-origin", "same-origin", "empty", own), Allowed)
	// Proves SPEC §6: with Sec-Fetch-Site present the Origin of a POST is not asked (confirmation, Origin null).
	add("confirmation", "POST", false, mk("same-origin", "navigate", "document", "null"), Allowed)
	// Proves SPEC §6: a followed link is a navigation by GET and is allowed.
	add("link from mail", "GET", false, mk("cross-site", "navigate", "document", "-"), Allowed)
	// Proves SPEC §6: a followed link is a navigation by GET and is allowed.
	add("link from sibling", "GET", false, mk("same-site", "navigate", "document", "-"), Allowed)
	// Proves SPEC §6: Sec-Fetch-Dest empty is allowed for a navigation (service worker forwards the click).
	add("worker cross-site", "GET", false, mk("cross-site", "navigate", "empty", "-"), Allowed)
	// Proves SPEC §6: Sec-Fetch-Dest empty is allowed for a navigation (service worker forwards the click).
	add("worker same-site", "GET", false, mk("same-site", "navigate", "empty", "-"), Allowed)
	// Proves SPEC §6: an upgrade with the name's own Origin is allowed.
	add("own websocket mode websocket", "GET", true, mk("same-origin", "websocket", "empty", own), Allowed)
	// Proves SPEC §6: an upgrade with the name's own Origin is allowed.
	add("own websocket dest websocket", "GET", true, mk("same-origin", "websocket", "websocket", own), Allowed)
	// Proves SPEC §6: an upgrade with the name's own Origin is allowed although a browser sends no Sec-Fetch-Site.
	add("own websocket no fetch headers", "GET", true, mk("-", "-", "-", own), Allowed)
	// Proves SPEC §6: GET, HEAD and OPTIONS without Sec-Fetch-Site are not state-changing.
	for _, meth := range []string{"GET", "HEAD", "OPTIONS"} {
		add("cli "+meth, meth, false, Marks{}, Allowed)
	}
	// Proves SPEC §6: a state-changing request with no Sec-Fetch-Site is allowed with the name's own Origin.
	add("cli POST own origin", "POST", false, mk("-", "-", "-", own), Allowed)
	// Proves SPEC §6: Sec-Fetch-Site none is allowed, and part 3 does not apply when it is present.
	add("site none POST", "POST", false, mk("none", "-", "-", "-"), Allowed)

	// Refused: attacks.
	// Proves SPEC §6: a fetch from a sibling is refused as another origin.
	add("sibling fetch cors", "GET", false, mk("same-site", "cors", "empty", "https://b.example.test"), OtherOrigin)
	// Proves SPEC §6: a fetch from a sibling is refused as another origin.
	add("sibling fetch no-cors", "GET", false, mk("same-site", "no-cors", "empty", "https://b.example.test"), OtherOrigin)
	// Proves SPEC §6: a navigation that is not by GET is refused (form post from a sibling).
	add("sibling form post", "POST", false, mk("same-site", "navigate", "document", "https://b.example.test"), OtherOrigin)
	// Proves SPEC §6: a frame is not a navigation to a document or empty and is refused.
	for _, d := range []string{"iframe", "frame", "embed", "object"} {
		add("sibling frame "+d, "GET", false, mk("same-site", "navigate", d, "-"), OtherOrigin)
	}
	// Proves SPEC §6: a cross-site subresource load is refused as another origin.
	for _, d := range []string{"image", "script", "style"} {
		add("cross-site "+d, "GET", false, mk("cross-site", "no-cors", d, "-"), OtherOrigin)
	}
	// Proves SPEC §6: an upgrade whose Origin is not the name's own is refused, with no fetch headers.
	add("sibling websocket no fetch headers", "GET", true, mk("-", "-", "-", "https://b.example.test"), UpgradeOrigin)
	// Proves SPEC §6: an upgrade is refused by part 1 whatever Sec-Fetch-Site says.
	add("sibling websocket same-site", "GET", true, mk("same-site", "websocket", "empty", "https://b.example.test"), UpgradeOrigin)
	// Proves SPEC §6: an upgrade with no Origin, null, or two lines is refused.
	add("upgrade no origin", "GET", true, Marks{}, UpgradeOrigin)
	add("upgrade origin null", "GET", true, mk("-", "-", "-", "null"), UpgradeOrigin)
	add("upgrade two origin lines", "GET", true, Marks{Origin: []string{own, "https://b.example.test"}}, UpgradeOrigin)
	// Proves SPEC §6: confirming a link from a sibling page in the visitor's browser is refused.
	add("sibling confirm", "POST", false, mk("same-site", "navigate", "document", "https://b.example.test"), OtherOrigin)
	// Proves SPEC §6: a state-changing request without Sec-Fetch-Site and without the name's Origin is refused.
	for _, meth := range []string{"POST", "PUT", "PATCH", "DELETE", "PURGE"} {
		add("cli "+meth+" no origin", meth, false, Marks{}, ChangeOrigin)
	}
	// Proves SPEC §6: Origin null never matches (a browser too old to send Sec-Fetch-Site).
	add("cli POST null", "POST", false, mk("-", "-", "-", "null"), ChangeOrigin)
	// Proves SPEC §6: Origin of another name is refused.
	add("cli POST other", "POST", false, mk("-", "-", "-", "https://b.example.test"), ChangeOrigin)

	// The comparisons.
	badOrigins := []struct {
		name string
		v    []string
	}{
		{"http", one("http://a.example.test")},
		{"port 443", one("https://a.example.test:443")},
		{"port 8443", one("https://a.example.test:8443")},
		{"slash", one("https://a.example.test/")},
		{"capital", one("https://A.example.test")},
		{"dot", one("https://a.example.test.")},
		{"suffix", one("https://a.example.test.evil.test")},
		{"prefix", one("https://xa.example.test")},
		{"empty", one("")},
		{"two right lines", []string{own, own}},
		{"null", one("null")},
	}
	for _, b := range badOrigins {
		// Proves SPEC §6: Origin is compared byte for byte with https:// and the name.
		add("upgrade origin "+b.name, "GET", true, Marks{Origin: b.v}, UpgradeOrigin)
		// Proves SPEC §6: Origin is compared byte for byte with https:// and the name.
		add("POST origin "+b.name, "POST", false, Marks{Origin: b.v}, ChangeOrigin)
	}
	// Proves SPEC §6: a Sec-Fetch-Site that is not same-origin or none is refused unless a GET navigation.
	oddSites := [][]string{one("cross-origin"), one("Same-Origin"), one(""), one(" same-origin"), {"same-origin", "same-origin"}}
	for _, s := range oddSites {
		add("odd site POST", "POST", false, Marks{Site: s, Origin: one(own)}, OtherOrigin)
		add("odd site GET navigation", "GET", false, Marks{Site: s, Mode: one("navigate"), Dest: one("document")}, Allowed)
	}
	// Proves SPEC §6: the navigation exception needs the method GET, one navigate mode and a document or empty destination.
	broken := []struct {
		name   string
		method string
		m      Marks
	}{
		{"Mode capital", "GET", Marks{Site: one("cross-site"), Mode: one("Navigate"), Dest: one("document")}},
		{"two Mode lines", "GET", Marks{Site: one("cross-site"), Mode: []string{"navigate", "navigate"}, Dest: one("document")}},
		{"Dest space", "GET", Marks{Site: one("cross-site"), Mode: one("navigate"), Dest: one("document ")}},
		{"Dest missing", "GET", Marks{Site: one("cross-site"), Mode: one("navigate")}},
		{"Mode missing", "GET", Marks{Site: one("cross-site"), Dest: one("document")}},
		{"HEAD", "HEAD", Marks{Site: one("cross-site"), Mode: one("navigate"), Dest: one("document")}},
		{"lower get", "get", Marks{Site: one("cross-site"), Mode: one("navigate"), Dest: one("document")}},
	}
	for _, b := range broken {
		add("navigation broken: "+b.name, b.method, false, b.m, OtherOrigin)
	}
	// Proves SPEC §6: methods are compared as received; only exact GET, HEAD, OPTIONS are not state-changing.
	add("lower post", "post", false, Marks{}, ChangeOrigin)
	add("lower get", "get", false, Marks{}, ChangeOrigin)

	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			if got := Judge(n, r.method, r.up, r.m); got != r.want {
				t.Errorf("Judge(%q, up=%v, %+v) = %v, want %v", r.method, r.up, r.m, got, r.want)
			}
		})
	}
}

// Proves SPEC §6: the word for each refusal is short, fixed, lower-case and distinct.
func TestRefusedString(t *testing.T) {
	want := map[Refused]string{
		Allowed:       "allowed",
		OtherOrigin:   "other-origin",
		UpgradeOrigin: "upgrade-origin",
		ChangeOrigin:  "change-origin",
	}
	seen := map[string]bool{}
	for r, w := range want {
		if got := r.String(); got != w {
			t.Errorf("%d.String() = %q, want %q", int(r), got, w)
		}
		if seen[w] {
			t.Errorf("word %q repeated", w)
		}
		seen[w] = true
	}
}

// lines turns a fuzz input into header lines: absent, one line or two.
func lines(n uint8, a, b string) []string {
	switch n % 3 {
	case 1:
		return []string{a}
	case 2:
		return []string{a, b}
	}
	return nil
}

// FuzzJudge: Judge never panics, and the three properties of the rule hold.
func FuzzJudge(f *testing.F) {
	f.Add("GET", false, uint8(1), "same-origin", "", uint8(1), "navigate", "", uint8(1), "document", "", uint8(1), own, "")
	f.Add("POST", true, uint8(0), "", "", uint8(0), "", "", uint8(0), "", "", uint8(1), own, "")
	f.Add("PURGE", false, uint8(0), "", "", uint8(0), "", "", uint8(0), "", "", uint8(1), "null", "")
	n := testName(f)
	f.Fuzz(func(t *testing.T, method string, upgrade bool,
		sn uint8, sa, sb string, mn uint8, ma, mb string,
		dn uint8, da, db string, on uint8, oa, ob string) {
		m := Marks{
			Site:   lines(sn, sa, sb),
			Mode:   lines(mn, ma, mb),
			Dest:   lines(dn, da, db),
			Origin: lines(on, oa, ob),
		}
		got := Judge(n, method, upgrade, m)
		ownOrigin := len(m.Origin) == 1 && m.Origin[0] == own
		if upgrade && got == Allowed && !ownOrigin {
			t.Errorf("upgrade allowed with Origin %q", m.Origin)
		}
		if !upgrade && len(m.Site) == 1 && m.Site[0] == "same-origin" && got != Allowed {
			t.Errorf("same-origin non-upgrade gave %v", got)
		}
		if m.Site == nil && !upgrade && method != "GET" && method != "HEAD" && method != "OPTIONS" &&
			(got == Allowed) != ownOrigin {
			t.Errorf("changing request without Site: got %v, own origin %v", got, ownOrigin)
		}
	})
}
