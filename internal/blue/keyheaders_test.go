package blue

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

// overrideHeaders are the headers by which common frameworks (Rails/Rack,
// Express method-override, Laravel/Symfony, ASP.NET, proxies' conventions)
// take another method or another path than the request's.
var overrideHeaders = []string{
	"X-Http-Method-Override", "X-Http-Method", "X-Method-Override", "X-Original-Url", "X-Rewrite-Url",
	"X-Original-Method", "X-Forwarded-Method", "X-Forwarded-Uri", "X-Forwarded-Path", "X-Forwarded-Prefix",
}

func TestRemovedRoutedRequestHeader(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		// Proves SPEC §6 ("Proposed for phase O"): a request on a route loses X-HTTP-Method-Override.
		{"X-HTTP-Method-Override", true},
		// Proves SPEC §6 ("Proposed for phase O"): a request on a route loses X-HTTP-Method.
		{"X-HTTP-Method", true},
		// Proves SPEC §6 ("Proposed for phase O"): a request on a route loses X-Method-Override.
		{"X-Method-Override", true},
		// Proves SPEC §6 ("Proposed for phase O"): a request on a route loses X-Original-URL.
		{"X-Original-URL", true},
		// Proves SPEC §6 ("Proposed for phase O"): a request on a route loses X-Rewrite-URL.
		{"X-Rewrite-URL", true},
		// Proves SPEC §6 ("Proposed for phase O"): a request on a route loses X-Original-Method.
		{"X-Original-Method", true},
		// Proves SPEC §6 ("Proposed for phase O"): a request on a route loses X-Forwarded-Method.
		{"X-Forwarded-Method", true},
		// Proves SPEC §6 ("Proposed for phase O"): a request on a route loses X-Forwarded-Uri.
		{"X-Forwarded-Uri", true},
		// Proves SPEC §6 ("Proposed for phase O"): a request on a route loses X-Forwarded-Path.
		{"X-Forwarded-Path", true},
		// Proves SPEC §6 ("Proposed for phase O"): a request on a route loses X-Forwarded-Prefix.
		{"X-Forwarded-Prefix", true},
		// Proves SPEC §6 ("Proposed for phase O"): capitals do not hide an override header.
		{"x-http-METHOD-override", true},
		// Proves SPEC §6 ("Proposed for phase O"): an underscore is read as a hyphen in an override header.
		{"X_HTTP_Method_Override", true},
		// Proves SPEC §6 ("Proposed for phase O"): mixed hyphens and underscores are read alike.
		{"x-original_url", true},
		// Proves SPEC §6 ("Proposed for phase O"): what blue removes from every request it removes from a route's.
		{"X-Portalgun-Key", true},
		// Proves SPEC §6 ("Proposed for phase O"): Forwarded is removed from a request on a route as from any.
		{"Forwarded", true},
		// Proves SPEC §6 ("Proposed for phase O"): a longer name is not an override header and is passed.
		{"X-Http-Method-Overrides", false},
		// Proves SPEC §6 ("Proposed for phase O"): x-original-urls is not x-original-url and is passed.
		{"X-Original-Urls", false},
		// Proves SPEC §6 ("Proposed for phase O"): x-httpmethod is not x-http-method and is passed.
		{"X-HttpMethod", false},
		// Proves SPEC §6 ("Proposed for phase O"): an ordinary header of a request on a route is passed.
		{"Content-Type", false},
	}
	for _, c := range cases {
		if got := removedRoutedRequestHeader(c.name); got != c.want {
			t.Errorf("removedRoutedRequestHeader(%q) = %v; want %v", c.name, got, c.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the rule for the headers of a request on a route takes any name without failing, removes all that the rule for every request removes, and beyond those only the six override names, in any case, "_" read as "-".
func FuzzRoutedRequestHeader(f *testing.F) {
	f.Add("X-HTTP-Method-Override")
	f.Add("x_original_url")
	f.Add("X-Forwarded-Prefix")
	f.Add("")
	f.Fuzz(func(t *testing.T, name string) {
		lower := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		override := slices.Contains([]string{"x-http-method-override", "x-http-method", "x-method-override",
			"x-original-url", "x-rewrite-url", "x-original-method"}, lower)
		if removedRoutedRequestHeader(name) != (removedRequestHeader(name) || override) {
			t.Fatalf("removedRoutedRequestHeader disagrees with the rule")
		}
	})
}

// Proves SPEC §6 ("Proposed for phase O"): the headers that ask for another method or path pass untouched on a portal without a route; only a request on a route loses them (O-10).
func TestOverrideHeadersPassWithoutRoute(t *testing.T) {
	svc := &linkService{}
	f, _ := startData(t, nil, svc)
	req, _ := http.NewRequest("POST", "https://app.example.test/x", nil)
	for _, h := range overrideHeaders {
		req.Header.Set(h, "DELETE")
	}
	if resp, _ := do(t, f.client("app.example.test", true), req); resp.StatusCode != http.StatusOK {
		t.Fatalf("the request: %d", resp.StatusCode)
	}
	got := svc.last(t)
	for _, h := range overrideHeaders {
		if removedRequestHeader(h) {
			// X-Forwarded-*: removed on every name (SPEC §11).
			continue
		}
		if v := got.header.Get(h); v != "DELETE" {
			t.Errorf("the service received %s: %q on an open name", h, v)
		}
	}
}
