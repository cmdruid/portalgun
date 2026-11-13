//go:build browsers

package browsers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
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

// proxy stands in for DNS and for port 443: it accepts CONNECT to a name of
// the test's world and pipes to red's listener; it refuses all else.
type proxy struct {
	ln      net.Listener
	srv     *http.Server
	target  string          // red's address
	allowed map[string]bool // names, no port

	mu       sync.Mutex
	refused  []string
	connects map[string]int
}

func startProxy(t *testing.T, target string, allowed ...string) *proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{ln: ln, target: target, allowed: map[string]bool{}, connects: map[string]int{}}
	for _, a := range allowed {
		p.allowed[a] = true
	}
	p.srv = &http.Server{Handler: http.HandlerFunc(p.serve)}
	go p.srv.Serve(ln)
	t.Cleanup(func() { p.srv.Close() })
	return p
}

func (p *proxy) refuse(rw http.ResponseWriter, what string) {
	p.mu.Lock()
	p.refused = append(p.refused, what)
	p.mu.Unlock()
	http.Error(rw, "refused", http.StatusForbidden)
}

func (p *proxy) serve(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		p.refuse(rw, r.Method+" "+r.Host+r.URL.Path)
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || port != "443" || !p.allowed[host] {
		p.refuse(rw, "CONNECT "+r.Host)
		return
	}
	up, err := net.DialTimeout("tcp", p.target, 5*time.Second)
	if err != nil {
		http.Error(rw, "red unreachable", http.StatusBadGateway)
		return
	}
	hj, ok := rw.(http.Hijacker)
	if !ok {
		up.Close()
		http.Error(rw, "no hijack", http.StatusInternalServerError)
		return
	}
	down, _, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	p.mu.Lock()
	p.connects[host]++
	p.mu.Unlock()
	io.WriteString(down, "HTTP/1.1 200 Connection Established\r\n\r\n")
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if c, ok := dst.(*net.TCPConn); ok {
			c.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(up, down)
	go pipe(down, up)
	<-done
	<-done
	up.Close()
	down.Close()
}

func (p *proxy) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refused, p.connects = nil, map[string]int{}
}

func (p *proxy) report() (refused []string, connects map[string]int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	count := map[string]int{}
	for _, r := range p.refused {
		if count[r]++; count[r] == 1 {
			refused = append(refused, r)
		}
	}
	for i, r := range refused {
		if count[r] > 1 {
			refused[i] = fmt.Sprintf("%s (x%d)", r, count[r])
		}
	}
	return refused, map[string]int{gateName: p.connects[gateName]}
}

// need fails the test, naming the variable that would fix it.
func need(t *testing.T, what, envVar string) {
	t.Helper()
	t.Fatalf("%s not found: install it or set %s to its path (this gate does not skip)", what, envVar)
}

func fromEnv(name string) string {
	if p := os.Getenv(name); p != "" {
		return p
	}
	return ""
}

func findChromium(t *testing.T) string {
	t.Helper()
	if p := fromEnv("PORTALGUN_CHROMIUM"); p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		m, _ := filepath.Glob(filepath.Join(home, ".cache", "ms-playwright", "chromium-*", "chrome-linux64", "chrome"))
		sort.Slice(m, func(i, j int) bool { return versionOf(m[i]) > versionOf(m[j]) })
		if len(m) > 0 {
			return m[0]
		}
	}
	for _, n := range []string{"chromium", "chromium-browser", "google-chrome"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	need(t, "Chromium", "PORTALGUN_CHROMIUM")
	return ""
}

// versionOf is the number in .../chromium-NNNN/..., for sorting.
func versionOf(path string) int {
	n := 0
	for _, part := range strings.Split(path, "/") {
		if v, ok := strings.CutPrefix(part, "chromium-"); ok {
			fmt.Sscanf(v, "%d", &n)
		}
	}
	return n
}

func findFirefox(t *testing.T) string {
	t.Helper()
	if p := fromEnv("PORTALGUN_FIREFOX"); p != "" {
		return p
	}
	if p, err := exec.LookPath("firefox"); err == nil {
		return p
	}
	need(t, "Firefox", "PORTALGUN_FIREFOX")
	return ""
}

// trustRoot makes an NSS database in dir that trusts the test authority's
// issuing root.
func trustRoot(t *testing.T, dir string) {
	t.Helper()
	certutil, err := exec.LookPath("certutil")
	if err != nil {
		if p := fromEnv("PORTALGUN_CERTUTIL"); p != "" {
			certutil = p
		} else {
			need(t, "certutil (from the NSS tools)", "PORTALGUN_CERTUTIL")
		}
	}
	root, err := authority.IssuerRootPEM()
	if err != nil {
		t.Fatal(err)
	}
	pemFile := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(pemFile, root, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"-d", "sql:" + dir, "-N", "--empty-password"},
		{"-d", "sql:" + dir, "-A", "-n", "portalgun-test", "-t", "C,,", "-i", pemFile},
	} {
		if out, err := exec.Command(certutil, args...).CombinedOutput(); err != nil {
			t.Fatalf("certutil %v: %v\n%s", args, err, out)
		}
	}
}

// launcher builds the command that starts one browser at url.
type launcher func(t *testing.T, bin, pageURL string, proxyPort string) *exec.Cmd

func chromiumCmd(t *testing.T, bin, pageURL, proxyPort string) *exec.Cmd {
	home := t.TempDir()
	trustRoot(t, filepath.Join(home, ".pki", "nssdb"))
	cmd := exec.Command(bin, "--headless", "--no-sandbox", "--disable-gpu",
		"--user-data-dir="+filepath.Join(home, "profile"),
		"--proxy-server=http://127.0.0.1:"+proxyPort,
		"--no-first-run", "--no-default-browser-check",
		"--disable-background-networking", "--disable-component-update",
		"--disable-sync", "--disable-breakpad", "--metrics-recording-only",
		pageURL)
	cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"),
		"XDG_CACHE_HOME="+filepath.Join(home, ".cache"))
	return cmd
}

func firefoxCmd(t *testing.T, bin, pageURL, proxyPort string) *exec.Cmd {
	home := t.TempDir()
	profile := filepath.Join(home, "profile")
	trustRoot(t, profile)
	prefs := []string{
		`user_pref("network.proxy.type", 1);`,
		`user_pref("network.proxy.http", "127.0.0.1");`,
		`user_pref("network.proxy.http_port", ` + proxyPort + `);`,
		`user_pref("network.proxy.ssl", "127.0.0.1");`,
		`user_pref("network.proxy.ssl_port", ` + proxyPort + `);`,
		`user_pref("network.proxy.no_proxies_on", "");`,
		`user_pref("network.proxy.allow_hijacking_localhost", true);`,
		`user_pref("browser.shell.checkDefaultBrowser", false);`,
		`user_pref("browser.startup.homepage", "about:blank");`,
		`user_pref("browser.startup.homepage_override.mstone", "ignore");`,
		`user_pref("startup.homepage_welcome_url", "");`,
		`user_pref("startup.homepage_welcome_url.additional", "");`,
		`user_pref("browser.aboutwelcome.enabled", false);`,
		`user_pref("browser.newtabpage.enabled", false);`,
		`user_pref("datareporting.policy.dataSubmissionEnabled", false);`,
		`user_pref("datareporting.healthreport.uploadEnabled", false);`,
		`user_pref("toolkit.telemetry.enabled", false);`,
		`user_pref("toolkit.telemetry.unified", false);`,
		`user_pref("app.update.enabled", false);`,
		`user_pref("app.update.auto", false);`,
		`user_pref("app.normandy.enabled", false);`,
		`user_pref("extensions.update.enabled", false);`,
		`user_pref("network.captive-portal-service.enabled", false);`,
		`user_pref("network.connectivity-service.enabled", false);`,
		`user_pref("network.http.speculative-parallel-limit", 0);`,
		`user_pref("network.prefetch-next", false);`,
		`user_pref("browser.safebrowsing.malware.enabled", false);`,
		`user_pref("browser.safebrowsing.phishing.enabled", false);`,
		`user_pref("browser.search.update", false);`,
		`user_pref("services.settings.server", "");`,
		`user_pref("browser.region.update.enabled", false);`,
		`user_pref("general.config.filename", "");`,
	}
	if err := os.WriteFile(filepath.Join(profile, "user.js"), []byte(strings.Join(prefs, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--headless", "--no-remote", "--profile", profile, pageURL)
	cmd.Env = append(os.Environ(), "HOME="+home, "MOZ_CRASHREPORTER_DISABLE=1", "MOZ_DISABLE_AUTO_SAFE_MODE=1")
	return cmd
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
