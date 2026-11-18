package blue

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestBrowserCrossSite(t *testing.T) {
	cases := []struct {
		name string
		h    http.Header
		want bool
	}{
		// Proves SPEC §6 ("Proposed for phase K"): a request with no browser's marks, a program's, is not cross-site.
		{"no marks", http.Header{}, false},
		// Proves SPEC §6 ("Proposed for phase K"): Sec-Fetch-Site none (typed by the user) is not cross-site.
		{"site none", http.Header{"Sec-Fetch-Site": {"none"}}, false},
		// Proves SPEC §6 ("Proposed for phase K"): Sec-Fetch-Site same-origin is not cross-site.
		{"same-origin", http.Header{"Sec-Fetch-Site": {"same-origin"}, "Sec-Fetch-Dest": {"empty"}}, false},
		// Proves SPEC §6 ("Proposed for phase K"): Sec-Fetch-Site cross-site is refused.
		{"cross-site", http.Header{"Sec-Fetch-Site": {"cross-site"}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): Sec-Fetch-Site same-site is refused: another origin.
		{"same-site", http.Header{"Sec-Fetch-Site": {"same-site"}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): a navigation from another site is refused too, unlike on the link rules.
		{"cross-site navigation", http.Header{"Sec-Fetch-Site": {"cross-site"}, "Sec-Fetch-Mode": {"navigate"}, "Sec-Fetch-Dest": {"document"}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): an empty Sec-Fetch-Site is present and not none or same-origin.
		{"site empty", http.Header{"Sec-Fetch-Site": {""}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): two lines of Sec-Fetch-Site are not same-origin.
		{"site two lines", http.Header{"Sec-Fetch-Site": {"same-origin", "same-origin"}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): Sec-Fetch-Site is compared byte for byte: Same-Origin is not same-origin.
		{"site capitals", http.Header{"Sec-Fetch-Site": {"Same-Origin"}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): a same-origin request into an iframe is refused.
		{"dest iframe", http.Header{"Sec-Fetch-Site": {"same-origin"}, "Sec-Fetch-Dest": {"iframe"}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): a request into a frame is refused.
		{"dest frame", http.Header{"Sec-Fetch-Dest": {"frame"}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): a request into an embed is refused.
		{"dest embed", http.Header{"Sec-Fetch-Dest": {"embed"}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): a request into an object is refused.
		{"dest object", http.Header{"Sec-Fetch-Dest": {"object"}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): capitals and blanks do not hide a frame's destination.
		{"dest capitals", http.Header{"Sec-Fetch-Dest": {" IFrame "}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): a frame's destination on any line is refused.
		{"dest second line", http.Header{"Sec-Fetch-Dest": {"empty", "iframe"}}, true},
		// Proves SPEC §6 ("Proposed for phase K"): another destination (a document) of a same-origin request passes.
		{"dest document", http.Header{"Sec-Fetch-Site": {"same-origin"}, "Sec-Fetch-Dest": {"document"}}, false},
		// Proves SPEC §6 ("Proposed for phase K"): iframes is not iframe.
		{"dest iframes", http.Header{"Sec-Fetch-Dest": {"iframes"}}, false},
	}
	for _, c := range cases {
		if got := browserCrossSite(c.h); got != c.want {
			t.Errorf("%s: browserCrossSite = %v; want %v", c.name, got, c.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): the rule on a browser's cross-site marks takes any values without failing and decides as the specification says.
func FuzzBrowserCrossSite(f *testing.F) {
	f.Add("same-origin", "iframe")
	f.Add("none", "document")
	f.Add("", " OBJECT\t")
	f.Fuzz(func(t *testing.T, site, dest string) {
		d := strings.ToLower(strings.Trim(dest, " \t"))
		frame := d == "iframe" || d == "frame" || d == "embed" || d == "object"
		// strings.ToLower folds non-ASCII letters too; asciiFold does not.
		for _, r := range strings.Trim(dest, " \t") {
			if r >= 0x80 {
				frame = false
			}
		}
		want := (site != "none" && site != "same-origin") || frame
		if browserCrossSite(http.Header{"Sec-Fetch-Site": {site}, "Sec-Fetch-Dest": {dest}}) != want {
			t.Fatalf("browserCrossSite disagrees with the rule")
		}
		if browserCrossSite(http.Header{"Sec-Fetch-Dest": {dest}}) != frame {
			t.Fatalf("browserCrossSite disagrees with the rule without Sec-Fetch-Site")
		}
	})
}

// Proves SPEC §6 ("Proposed for phase K"): the policy of a key's answer on a name with both ways in is added beside the service's content policy, which is kept, first and whole; nosniff is set in place of any other value.
func TestKeyAnswerHeadersBeside(t *testing.T) {
	h := http.Header{"Content-Security-Policy": {"default-src 'self'"}, "X-Content-Type-Options": {"sniff-away"}}
	keyAnswerHeaders(h)
	if got := h.Values("Content-Security-Policy"); !reflect.DeepEqual(got, []string{"default-src 'self'", keyAnswerPolicy}) {
		t.Fatalf("content policy lines: %q", got)
	}
	if got := h.Values("X-Content-Type-Options"); !reflect.DeepEqual(got, []string{"nosniff"}) {
		t.Fatalf("X-Content-Type-Options: %q", got)
	}
	if keyAnswerPolicy != "sandbox; frame-ancestors 'none'" {
		t.Fatalf("the policy: %q", keyAnswerPolicy)
	}
}

// keyPost is a program's POST, no browser's marks, with body.
func keyPost(t *testing.T, c *http.Client, host, target, body string, more http.Header) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest("POST", "https://"+host+"/", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.URL.Opaque = target
	for k, v := range more {
		req.Header[k] = v
	}
	return do(t, c, req)
}

// Proves SPEC §6 ("Proposed for phase K"): on a name with both ways in, a program's request by key is served, and every answer to it, the service's and blue's own (413), carries Content-Security-Policy: sandbox; frame-ancestors 'none' and X-Content-Type-Options: nosniff.
func TestLinkKeyProgramAnswerSandboxed(t *testing.T) {
	w := startKeys(t)
	k := w.newKey(t, linkKey, 0)
	c := w.client(linkKey, true)
	before := w.portSvc.count()
	resp, body := keyPost(t, c, linkKey, "/"+k.Key+sockRoute, "", nil)
	if resp.StatusCode != http.StatusOK || body != "from the service" || w.portSvc.count() != before+1 {
		t.Fatalf("a program's request: %d %q", resp.StatusCode, body)
	}
	wantKeyAnswer(t, "the service's answer", resp.Header, true)
	resp, _ = keyPost(t, c, linkKey, "/"+k.Key+sockRoute, strings.Repeat("x", routeMaxBody+1), nil)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body over the route's largest: %d", resp.StatusCode)
	}
	wantKeyAnswer(t, "blue's 413", resp.Header, true)
}

// Proves SPEC §6 ("Proposed for phase K"): on a name that takes keys alone, a request by key with a browser's cross-site marks is still a program's, served, and its answer carries no sandbox policy.
func TestKeyNameNoCrossSiteRule(t *testing.T) {
	t.Skip("phase O: waits for O2a")
	w := startKeys(t)
	k := w.newKey(t, keySock, 0)
	before := w.sockSvc.count()
	marks := http.Header{"Sec-Fetch-Site": {"cross-site"}, "Sec-Fetch-Mode": {"navigate"}, "Sec-Fetch-Dest": {"iframe"}}
	resp, body := keyPost(t, w.client(keySock, true), keySock, "/"+k.Key+sockRoute, "", marks)
	if resp.StatusCode != http.StatusOK || w.sockSvc.count() != before+1 {
		t.Fatalf("a request by key with cross-site marks on a key name: %d %q", resp.StatusCode, body)
	}
	wantKeyAnswer(t, "the service's answer on a key name", resp.Header, false)
}

// wantKeyAnswer checks that h carries the headers of an answer to a key's
// request on a name with both ways in, or, if not sandboxed, that it
// carries no sandbox policy.
func wantKeyAnswer(t *testing.T, what string, h http.Header, sandboxed bool) {
	t.Helper()
	has := false
	for _, v := range h.Values("Content-Security-Policy") {
		if v == keyAnswerPolicy {
			has = true
		}
	}
	if has != sandboxed {
		t.Fatalf("%s: Content-Security-Policy %q", what, h.Values("Content-Security-Policy"))
	}
	if sandboxed && h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%s: X-Content-Type-Options %q", what, h.Get("X-Content-Type-Options"))
	}
	if h.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("%s: Referrer-Policy %q", what, h.Get("Referrer-Policy"))
	}
}
