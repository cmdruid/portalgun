//go:build browsers

package browsers

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// confirmAfter is blue's ConfirmAfter at its default (realConfirm): a
// confirmation counts only once its link's page has been served for a second
// (SPEC §6). Only the double-click test runs blue so.
const confirmAfter = time.Second

// readPage returns once a page the browser finished loading by now has been
// shown for confirmAfter, as for a visitor who reads it before pressing.
// Blue served it before now, on the same machine's clock. Only a world with
// blue's default (realConfirm) needs it.
func readPage() {
	<-time.After(confirmAfter)
}

// doubleClicker is a driver that can find the button and double-click at a
// point by real input.
type doubleClicker interface {
	buttonAt(t *testing.T) (x, y float64)
	doubleClick(t *testing.T, x, y float64, gap time.Duration)
}

func (c *chromiumDriver) buttonAt(t *testing.T) (float64, float64) {
	t.Helper()
	var r struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	expr := `(()=>{const b=document.querySelector("button").getBoundingClientRect();return (b.left+b.width/2)+","+(b.top+b.height/2)})()`
	if err := c.callInto(c.session, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}, &r); err != nil {
		t.Fatal(err)
	}
	var x, y float64
	if _, err := fmt.Sscanf(r.Result.Value, "%g,%g", &x, &y); err != nil {
		t.Fatalf("the button's place: %v", err)
	}
	return x, y
}

func (c *chromiumDriver) doubleClick(t *testing.T, x, y float64, gap time.Duration) {
	t.Helper()
	ev := func(typ string, n int) {
		m := map[string]any{"type": typ, "x": x, "y": y, "button": "left", "clickCount": n}
		if typ == "mouseMoved" {
			m["button"], m["clickCount"] = "none", 0
		}
		if _, err := c.call(c.session, "Input.dispatchMouseEvent", m); err != nil {
			t.Logf("%s: %v", typ, err)
		}
	}
	ev("mouseMoved", 0)
	ev("mousePressed", 1)
	ev("mouseReleased", 1)
	// The visitor's hand, between the two clicks.
	<-time.After(gap)
	ev("mouseMoved", 0)
	ev("mousePressed", 2)
	ev("mouseReleased", 2)
}

func (d *firefoxDriver) buttonAt(t *testing.T) (float64, float64) {
	t.Helper()
	raw, err := d.call("WebDriver:ExecuteScript", map[string]any{
		"script": `const b=document.querySelector("button").getBoundingClientRect();return [b.left+b.width/2,b.top+b.height/2]`, "args": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	var v []float64
	if err := value(raw, &v); err != nil || len(v) != 2 {
		t.Fatalf("the button's place: %v", err)
	}
	return v[0], v[1]
}

func (d *firefoxDriver) doubleClick(t *testing.T, x, y float64, gap time.Duration) {
	t.Helper()
	acts := []map[string]any{
		{"type": "pointerMove", "x": int(x), "y": int(y), "origin": "viewport", "duration": 0},
		{"type": "pointerDown", "button": 0}, {"type": "pointerUp", "button": 0},
		{"type": "pause", "duration": int(gap / time.Millisecond)},
		{"type": "pointerDown", "button": 0}, {"type": "pointerUp", "button": 0},
	}
	if _, err := d.call("WebDriver:PerformActions", map[string]any{"actions": []any{map[string]any{
		"type": "pointer", "id": "m", "parameters": map[string]any{"pointerType": "mouse"}, "actions": acts}}}); err != nil {
		t.Logf("actions: %v", err)
	}
}

// Proves SPEC §6 ("What protects a link and its session"): a page on another
// site that asks for a double-click, whose first click sends the tab to the
// attacker's link and whose second lands where the confirmation page's
// button is, does not confirm the attacker's link: the press comes less
// than a second after the page was served and is not counted. The visitor's
// own session is still the browser's. In Chromium and Firefox, with the
// clicks 80, 150 and 250 ms apart.
func TestBrowserDoubleClick(t *testing.T) {
	t.Skip("phase N: waits for portalgun key/link (N5c)")
	chromium, firefox := findChromium(t), findFirefox(t)
	w := startWorld(t, realConfirm)
	p := startProxy(t, fmt.Sprintf("127.0.0.1:%d", tlsPort), gateName, linkGateName, siblingName)
	_, proxyPort, _ := net.SplitHostPort(p.ln.Addr().String())
	base := "https://" + linkGateName
	tooSoon := func() int { return strings.Count(w.blueLog.String(), "too soon after its page") }

	run := func(name, bin string, start func(*testing.T, string, string) driven) {
		t.Run(name, func(t *testing.T) {
			for _, gap := range []time.Duration{80 * time.Millisecond, 150 * time.Millisecond, 250 * time.Millisecond} {
				t.Run(gap.String(), func(t *testing.T) {
					w.svc.reset()
					t.Cleanup(func() {
						if t.Failed() {
							t.Logf("portal-blue log:\n%s", tail(w.blueLog.String(), 4000))
						}
					})
					b := start(t, bin, proxyPort)
					t.Cleanup(b.Close)
					open := func(u string) {
						t.Helper()
						if err := b.Open(u); err != nil {
							t.Fatalf("open %s: %v", u, err)
						}
					}

					// The visitor signs in with a link of its own.
					visitor, id := w.linkNew(t)
					open(visitor)
					readPage()
					if err := b.Press("button"); err != nil {
						t.Fatalf("press: %v", err)
					}
					if u, err := b.URL(); err != nil || u != base+"/" {
						t.Fatalf("after the visitor's press the browser is on %q (%v)", u, err)
					}

					// Where the button of the attacker's link's page is: the
					// GET uses nothing.
					attacker, attackerID := w.linkNew(t)
					open(attacker)
					x, y := b.(doubleClicker).buttonAt(t)

					// The attacker's page, with a target where the button will
					// be whose mousedown sends the tab to the attacker's link.
					js := fmt.Sprintf(`(()=>{const d=document.createElement("div");d.textContent="double-click me";`+
						`d.style.cssText="position:fixed;left:%gpx;top:%gpx;width:80px;height:30px;background:#fc0";`+
						`d.addEventListener("mousedown",()=>{location.href=%q});document.body.appendChild(d);return "ready"})()`, x-40, y-15, attacker)
					open("https://" + siblingName + "/attack/eval?" + url.Values{"js": {js}}.Encode())
					testutil.Eventually(t, step, "the attacker's page ready", func() bool {
						s, err := b.Source()
						return err == nil && strings.Contains(s, `DONE {"r":"ready"}`)
					})
					before := tooSoon()
					b.(doubleClicker).doubleClick(t, x, y, gap)
					// The second click's confirmation reaches blue, which shows
					// the page again; or, were it counted, the tab lands on
					// the service.
					testutil.Eventually(t, step, "the second click answered", func() bool {
						if tooSoon() > before {
							return true
						}
						u, err := b.URL()
						return err == nil && u == base+"/"
					})
					if u, err := b.URL(); err == nil && u == base+"/" {
						t.Fatalf("the double-click confirmed the attacker's link (%s)", attackerID)
					}

					// The visitor's session is the browser's still.
					open(base + "/after")
					got := ""
					for _, r := range w.svc.linkRequests() {
						if r.Path == "/after" {
							got = r.Header.Get("X-Portalgun-Link")
						}
					}
					if got != id {
						t.Fatalf("after the double-click the service saw X-Portalgun-Link %q; want the visitor's %q (the attacker's is %q)", got, id, attackerID)
					}
				})
			}
		})
	}
	run("chromium", chromium, startChromium)
	run("firefox", firefox, startFirefox)
}
