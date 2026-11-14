//go:build browsers || realbrowsers

package browsers

import (
	"bytes"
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
	"testing"
	"time"
)

// syncBuffer is a buffer two goroutines may use.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// tail is the last n bytes of s.
func tail(s string, n int) string {
	if len(s) > n {
		return "..." + s[len(s)-n:]
	}
	return s
}

// proxy stands in for DNS and for port 443: it accepts CONNECT to a name of
// the test's world and pipes to red's listener (or, with no target, to the
// name's own address); it refuses all else.
type proxy struct {
	ln      net.Listener
	srv     *http.Server
	target  string          // red's address; empty, the name's own address on port 443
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
	target := p.target
	if target == "" {
		target = net.JoinHostPort(host, "443")
	}
	up, err := net.DialTimeout("tcp", target, 5*time.Second)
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
	connects = map[string]int{}
	for k, v := range p.connects {
		connects[k] = v
	}
	return refused, connects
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

// trustRoot makes an NSS database in dir that trusts the roots in rootPEM.
func trustRoot(t *testing.T, dir string, rootPEM []byte) {
	t.Helper()
	certutil, err := exec.LookPath("certutil")
	if err != nil {
		if p := fromEnv("PORTALGUN_CERTUTIL"); p != "" {
			certutil = p
		} else {
			need(t, "certutil (from the NSS tools)", "PORTALGUN_CERTUTIL")
		}
	}
	pemFile := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(pemFile, rootPEM, 0o600); err != nil {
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

// chromiumCmdTrusting builds the command that starts Chromium at pageURL
// through the proxy, trusting the roots in rootPEM. A proxyPort of the form
// "direct:<port>" has no proxy: the browser resolves the test names to
// loopback and connects to that port itself, as it connects on the internet,
// so that it may reuse a connection for a second name. "direct:<port>@<hosts>"
// names the hosts (comma-separated, Chromium's patterns) to resolve to it, in
// place of *.example.test; Firefox sends every name to the port.
func chromiumCmdTrusting(t *testing.T, bin, pageURL, proxyPort string, rootPEM []byte) *exec.Cmd {
	home := t.TempDir()
	trustRoot(t, filepath.Join(home, ".pki", "nssdb"), rootPEM)
	networkFlag := "--proxy-server=http://127.0.0.1:" + proxyPort
	if spec, ok := strings.CutPrefix(proxyPort, "direct:"); ok {
		port, hosts, _ := strings.Cut(spec, "@")
		if hosts == "" {
			hosts = "*.example.test"
		}
		var rules []string
		for _, h := range strings.Split(hosts, ",") {
			rules = append(rules, "MAP "+h+" 127.0.0.1:"+port)
		}
		networkFlag = "--host-resolver-rules=" + strings.Join(rules, ", ")
	}
	cmd := exec.Command(bin, "--headless", "--no-sandbox", "--disable-gpu",
		"--user-data-dir="+filepath.Join(home, "profile"),
		networkFlag,
		"--no-first-run", "--no-default-browser-check",
		"--disable-background-networking", "--disable-component-update",
		"--disable-sync", "--disable-breakpad", "--metrics-recording-only",
		pageURL)
	cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"),
		"XDG_CACHE_HOME="+filepath.Join(home, ".cache"))
	return cmd
}

// firefoxCmdTrusting builds the command that starts Firefox at pageURL
// through the proxy, trusting the roots in rootPEM.
func firefoxCmdTrusting(t *testing.T, bin, pageURL, proxyPort string, rootPEM []byte) *exec.Cmd {
	home := t.TempDir()
	profile := filepath.Join(home, "profile")
	trustRoot(t, profile, rootPEM)
	network := []string{
		`user_pref("network.proxy.type", 1);`,
		`user_pref("network.proxy.http", "127.0.0.1");`,
		`user_pref("network.proxy.http_port", ` + proxyPort + `);`,
		`user_pref("network.proxy.ssl", "127.0.0.1");`,
		`user_pref("network.proxy.ssl_port", ` + proxyPort + `);`,
		`user_pref("network.proxy.no_proxies_on", "");`,
		`user_pref("network.proxy.allow_hijacking_localhost", true);`,
	}
	if spec, ok := strings.CutPrefix(proxyPort, "direct:"); ok {
		port, _, _ := strings.Cut(spec, "@")
		network = []string{
			`user_pref("network.proxy.type", 0);`,
			`user_pref("network.dns.native-is-localhost", true);`, `user_pref("network.socket.forcePort", "443=` + port + `");`,
		}
	}
	prefs := append(network,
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
		`user_pref("general.config.filename", "");`)
	if err := os.WriteFile(filepath.Join(profile, "user.js"), []byte(strings.Join(prefs, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--headless", "--no-remote", "--profile", profile, pageURL)
	cmd.Env = append(os.Environ(), "HOME="+home, "MOZ_CRASHREPORTER_DISABLE=1", "MOZ_DISABLE_AUTO_SAFE_MODE=1")
	return cmd
}
