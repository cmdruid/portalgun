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

func TestRemovedKeyRequestHeader(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		// Proves SPEC §6 ("Proposed for phase K"): a key's request loses X-HTTP-Method-Override.
		{"X-HTTP-Method-Override", true},
		// Proves SPEC §6 ("Proposed for phase K"): a key's request loses X-HTTP-Method.
		{"X-HTTP-Method", true},
		// Proves SPEC §6 ("Proposed for phase K"): a key's request loses X-Method-Override.
		{"X-Method-Override", true},
		// Proves SPEC §6 ("Proposed for phase K"): a key's request loses X-Original-URL.
		{"X-Original-URL", true},
		// Proves SPEC §6 ("Proposed for phase K"): a key's request loses X-Rewrite-URL.
		{"X-Rewrite-URL", true},
		// Proves SPEC §6 ("Proposed for phase K"): a key's request loses X-Original-Method.
		{"X-Original-Method", true},
		// Proves SPEC §6 ("Proposed for phase K"): a key's request loses X-Forwarded-Method.
		{"X-Forwarded-Method", true},
		// Proves SPEC §6 ("Proposed for phase K"): a key's request loses X-Forwarded-Uri.
		{"X-Forwarded-Uri", true},
		// Proves SPEC §6 ("Proposed for phase K"): a key's request loses X-Forwarded-Path.
		{"X-Forwarded-Path", true},
		// Proves SPEC §6 ("Proposed for phase K"): a key's request loses X-Forwarded-Prefix.
		{"X-Forwarded-Prefix", true},
		// Proves SPEC §6 ("Proposed for phase K"): capitals do not hide an override header.
		{"x-http-METHOD-override", true},
		// Proves SPEC §6 ("Proposed for phase K"): an underscore is read as a hyphen in an override header.
		{"X_HTTP_Method_Override", true},
		// Proves SPEC §6 ("Proposed for phase K"): mixed hyphens and underscores are read alike.
		{"x-original_url", true},
		// Proves SPEC §6 ("Proposed for phase K"): what blue removes from every request it removes from a key's.
		{"X-Portalgun-Key", true},
		// Proves SPEC §6 ("Proposed for phase K"): Forwarded is removed from a key's request as from any.
		{"Forwarded", true},
		// Proves SPEC §6 ("Proposed for phase K"): a longer name is not an override header and is passed.
		{"X-Http-Method-Overrides", false},
		// Proves SPEC §6 ("Proposed for phase K"): x-original-urls is not x-original-url and is passed.
		{"X-Original-Urls", false},
		// Proves SPEC §6 ("Proposed for phase K"): x-httpmethod is not x-http-method and is passed.
		{"X-HttpMethod", false},
		// Proves SPEC §6 ("Proposed for phase K"): an ordinary header of a key's request is passed.
		{"Content-Type", false},
	}
	for _, c := range cases {
		if got := removedKeyRequestHeader(c.name); got != c.want {
			t.Errorf("removedKeyRequestHeader(%q) = %v; want %v", c.name, got, c.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): the rule for a key's request headers takes any name without failing, removes all that the rule for every request removes, and beyond those only the six override names, in any case, "_" read as "-".
func FuzzKeyRequestHeader(f *testing.F) {
	f.Add("X-HTTP-Method-Override")
	f.Add("x_original_url")
	f.Add("X-Forwarded-Prefix")
	f.Add("")
	f.Fuzz(func(t *testing.T, name string) {
		lower := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		override := slices.Contains([]string{"x-http-method-override", "x-http-method", "x-method-override",
			"x-original-url", "x-rewrite-url", "x-original-method"}, lower)
		if removedKeyRequestHeader(name) != (removedRequestHeader(name) || override) {
			t.Fatalf("removedKeyRequestHeader disagrees with the rule")
		}
	})
}

// Proves SPEC §6 ("Proposed for phase K"): the headers that ask for another method or path pass untouched on an open name; only a key's request loses them.
func TestOverrideHeadersPassOnOpenName(t *testing.T) {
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
