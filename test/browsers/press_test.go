//go:build browsers

package browsers

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

// Proves SPEC §6: a confirmation pressed in a real browser arrives as same-origin with Origin null.
func TestBrowserPress(t *testing.T) {
	chromium, firefox := findChromium(t), findFirefox(t)
	w := startWorld(t, quickConfirm)
	p := startProxy(t, fmt.Sprintf("127.0.0.1:%d", tlsPort), gateName)
	_, proxyPort, _ := net.SplitHostPort(p.ln.Addr().String())

	run := func(name, bin string, start func(*testing.T, string, string) driven) {
		t.Run(name, func(t *testing.T) {
			w.svc.reset()
			p.reset()
			b := start(t, bin, proxyPort)
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("service press record: %+v", w.svc.pressed())
					t.Logf("portal-red log:\n%s\nportal-blue log:\n%s", tail(w.redLog.String(), 4000), tail(w.blueLog.String(), 4000))
				}
			})
			base := "https://" + gateName
			if err := b.Open(base + "/press"); err != nil {
				t.Fatalf("open: %v", err)
			}
			if err := b.Press("button"); err != nil {
				t.Fatalf("press: %v", err)
			}

			rec := w.svc.pressed()
			if len(rec.Posts) != 1 {
				t.Fatalf("the service saw %d POSTs, want 1", len(rec.Posts))
			}
			post := rec.Posts[0]
			if post["Sec-Fetch-Site"] != "same-origin" || post["Origin"] != "null" {
				t.Errorf("POST headers: %v, want Sec-Fetch-Site same-origin and Origin null", post)
			}
			if post["Cookie"] != "" {
				t.Errorf("the POST carried a cookie: %q", post["Cookie"])
			}
			if u, err := b.URL(); err != nil || u != base+"/pressed" {
				t.Errorf("browser is on %q (%v), want %s/pressed", u, err, base)
			}
			if src, err := b.Source(); err != nil || !strings.Contains(src, "landed-ok") {
				t.Errorf("page source %q (%v) lacks the landing word", src, err)
			}
			cookies, err := b.Cookies()
			if err != nil {
				t.Fatalf("cookies: %v", err)
			}
			found := false
			for _, c := range cookies {
				if c.Name == "__Host-gate.pressed" {
					found = true
					if c.Value != "1" || !c.HTTPOnly || !c.Secure || c.Path != "/" {
						t.Errorf("cookie: %+v", c)
					}
				}
			}
			if !found {
				t.Errorf("no __Host-gate.pressed cookie among %+v", cookies)
			}
			if len(rec.Landing) != 1 || !strings.Contains(rec.Landing[0], "__Host-gate.pressed=1") {
				t.Errorf("the landing request carried cookies %q, want __Host-gate.pressed=1", rec.Landing)
			}
		})
	}
	run("chromium", chromium, startChromium)
	run("firefox", firefox, startFirefox)
}
