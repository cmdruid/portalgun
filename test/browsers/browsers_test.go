//go:build browsers

package browsers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// expectHeaderRemoval says whether blue already removes request headers
// that claim to be its own (SPEC §6) from requests to an `open` name. The
// integrator flips it to true when that removal is in.
const expectHeaderRemoval = true

// perBrowser bounds one browser's run.
const perBrowser = 90 * time.Second

// launcher builds the command that starts one browser at url.
type launcher func(t *testing.T, bin, pageURL string, proxyPort string) *exec.Cmd

// loopbackRoot is the issuing root of the test authority, which the gate's
// browsers trust.
func loopbackRoot(t *testing.T) []byte {
	t.Helper()
	root, err := authority.IssuerRootPEM()
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func chromiumCmd(t *testing.T, bin, pageURL, proxyPort string) *exec.Cmd {
	return chromiumCmdTrusting(t, bin, pageURL, proxyPort, loopbackRoot(t))
}

func firefoxCmd(t *testing.T, bin, pageURL, proxyPort string) *exec.Cmd {
	return firefoxCmdTrusting(t, bin, pageURL, proxyPort, loopbackRoot(t))
}

func startChromium(t *testing.T, bin, proxyPort string) driven {
	t.Helper()
	return startChromiumTrusting(t, bin, proxyPort, loopbackRoot(t))
}

func startFirefox(t *testing.T, bin, proxyPort string) driven {
	t.Helper()
	return startFirefoxTrusting(t, bin, proxyPort, loopbackRoot(t))
}

// outcome is what the page posts.
type outcome struct {
	Errors   map[string]string `json:"errors"`
	Ran      []string          `json:"ran"`
	Location string            `json:"location"`
	Fetch    struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	} `json:"fetch"`
	Post struct {
		Status int    `json:"status"`
		Sent   string `json:"sent"`
		Got    string `json:"got"`
		Length int    `json:"length"`
	} `json:"post"`
	Stream struct {
		Times []int  `json:"times"`
		Text  string `json:"text"`
	} `json:"stream"`
	Slow struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
		Ms     int    `json:"ms"`
	} `json:"slow"`
	WS struct {
		Count    int  `json:"count"`
		TextsOK  bool `json:"textsOK"`
		BinaryOK bool `json:"binaryOK"`
		Code     int  `json:"code"`
		WasClean bool `json:"wasClean"`
	} `json:"ws"`
	Reuse struct {
		OK int `json:"ok"`
	} `json:"reuse"`
	Forged struct {
		Status int `json:"status"`
	} `json:"forged"`
	Protocols []struct {
		Path  string `json:"path"`
		Proto string `json:"proto"`
	} `json:"protocols"`
}

// Proves SPEC §4 "Real browsers": a WebSocket passes through the portals in a real browser.
// Proves SPEC §4 "Real browsers": a page, a 200 kB POST and a streamed response pass over HTTP/2 in a real browser.
// Proves SPEC §4 "Real browsers": connections are reused, and a header that claims to be blue's own is not passed to the service.
func TestBrowserGate(t *testing.T) {
	// The tools are found before anything is started, so a missing one fails fast.
	chromium, firefox := findChromium(t), findFirefox(t)
	w := startWorld(t, quickConfirm)
	p := startProxy(t, fmt.Sprintf("127.0.0.1:%d", tlsPort), gateName)
	_, proxyPort, _ := net.SplitHostPort(p.ln.Addr().String())

	t.Run("chromium", func(t *testing.T) { runBrowser(t, w, p, chromium, proxyPort, chromiumCmd) })
	t.Run("firefox", func(t *testing.T) { runBrowser(t, w, p, firefox, proxyPort, firefoxCmd) })
}

func runBrowser(t *testing.T, w *world, p *proxy, bin, proxyPort string, launch launcher) {
	w.svc.reset()
	p.reset()
	start := time.Now()
	cmd := launch(t, bin, "https://"+gateName+"/", proxyPort)
	var stderr syncBuffer
	cmd.Stdout, cmd.Stderr = io.Discard, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 5 * time.Second
	if out, err := exec.Command(bin, "--version").CombinedOutput(); err == nil {
		t.Logf("browser: %s", strings.TrimSpace(string(out)))
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %s: %v", bin, err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			cmd.Wait()
		})
	}
	t.Cleanup(stop)

	var raw []byte
	ctx, cancel := context.WithTimeout(context.Background(), perBrowser)
	defer cancel()
	select {
	case raw = <-w.svc.results:
	case <-ctx.Done():
	}
	took := time.Since(start)
	stop()

	var o outcome
	decoded := raw != nil && json.Unmarshal(raw, &o) == nil
	refused, connects := p.report()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		t.Logf("browser stderr (tail):\n%s", tail(stderr.String(), 3000))
		if raw == nil {
			t.Logf("no result was posted within %s", perBrowser)
		} else {
			t.Logf("result JSON: %s", raw)
		}
		t.Logf("service saw: %s", w.svc.observed())
		t.Logf("proxy refused: %q; CONNECTs: %v", refused, connects)
		t.Logf("portal-red log:\n%s\nportal-blue log:\n%s", tail(w.redLog.String(), 4000), tail(w.blueLog.String(), 4000))
	})
	if !decoded {
		t.Fatalf("no usable result from the page")
	}
	t.Logf("run took %s; CONNECTs for %s: %d; refused by proxy: %q", took.Round(time.Millisecond), gateName, connects[gateName], refused)

	for name, msg := range o.Errors {
		t.Errorf("case %s failed in the page: %s", name, msg)
	}
	if o.Location != "https://"+gateName+"/" {
		t.Errorf("page loaded at %q", o.Location)
	}

	// 2: a fetch.
	w.svc.mu.Lock()
	small, forged, probed := append([]seen(nil), w.svc.small...), append([]string(nil), w.svc.forged...), w.svc.probed
	w.svc.mu.Unlock()
	if o.Fetch.Status != 200 || o.Fetch.Body != "small" {
		t.Errorf("fetch: %+v", o.Fetch)
	}
	if len(small) == 0 {
		t.Errorf("the service saw no /small request")
	}
	for _, s := range small {
		if s.Host != gateName && s.Host != gateName+":443" {
			t.Errorf("the service saw Host %q", s.Host)
		}
	}
	// Proves SPEC §11: blue tells the service the visitor came over HTTPS.
	if len(small) > 0 && small[0].Proto != "https" {
		t.Errorf("the service saw X-Forwarded-Proto %q, want https", small[0].Proto)
	}

	// 3: the protocol.
	seenPaths := 0
	for _, e := range o.Protocols {
		for _, want := range []string{"/small", "/echo", "/stream", "/slow", "/upgrade-probe"} {
			if strings.HasPrefix(e.Path, want) {
				seenPaths++
				if e.Proto != "h2" {
					t.Errorf("%s was fetched over %q, want h2", e.Path, e.Proto)
				}
			}
		}
	}
	if seenPaths < 24 {
		t.Errorf("the page reported the protocol of %d requests, want at least 24", seenPaths)
	}

	// 4: a 200 kB POST.
	if o.Post.Status != 200 || o.Post.Length != 200000 || o.Post.Sent == "" || o.Post.Sent != o.Post.Got {
		t.Errorf("post: %+v", o.Post)
	}

	// 5: streaming.
	if n := len(o.Stream.Times); n < 3 || o.Stream.Times[n-1]-o.Stream.Times[0] < 800 {
		t.Errorf("the response did not stream: arrival times (ms) %v", o.Stream.Times)
	}
	for i := 0; i < 5; i++ {
		if !strings.Contains(o.Stream.Text, fmt.Sprintf("chunk%d", i)) {
			t.Errorf("stream text %q lacks chunk %d", o.Stream.Text, i)
		}
	}

	// 6: a slow response.
	if o.Slow.Status != 200 || o.Slow.Body != "slow answer" || o.Slow.Ms < 2900 {
		t.Errorf("slow: %+v", o.Slow)
	}

	// 7: a WebSocket.
	if o.WS.Count != 4 || !o.WS.TextsOK || !o.WS.BinaryOK || o.WS.Code != 1000 || !o.WS.WasClean {
		t.Errorf("websocket: %+v", o.WS)
	}

	// 8: reuse.
	if o.Reuse.OK != 20 {
		t.Errorf("only %d of 20 fetches succeeded", o.Reuse.OK)
	}
	if connects[gateName] > 6 || connects[gateName] == 0 {
		t.Errorf("the browser made %d CONNECTs for %s, want 1 to 6", connects[gateName], gateName)
	}

	// 9: a forged header.
	if o.Forged.Status != 200 || !probed {
		t.Errorf("the probe did not arrive: status %d, probed %v", o.Forged.Status, probed)
	}
	if len(forged) > 0 {
		t.Logf("the service received forged header(s) %v (expectHeaderRemoval = %v)", forged, expectHeaderRemoval)
		if expectHeaderRemoval {
			t.Errorf("blue passed on header(s) %v that claim to be its own", forged)
		}
	}

	// The proxy refused nothing the browser should not have asked for.
	if len(refused) > 0 {
		t.Logf("the browser also asked for: %q (refused; not fatal)", refused)
	}
}
