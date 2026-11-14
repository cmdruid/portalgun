package testutil

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func eventually(tb testing.TB, within time.Duration, what string, cond func() bool) {
	deadline := time.Now().Add(within)
	for {
		if cond() {
			return
		}
		if !time.Now().Before(deadline) {
			tb.Helper()
			tb.Fatalf("timed out after %v waiting for: %s", within, what)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if data, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "module ") {
					if strings.TrimSpace(strings.TrimPrefix(line, "module ")) == "github.com/cmdruid/portalgun" {
						return dir, nil
					}
					break
				}
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("testutil: no go.mod for this module above the working directory")
		}
		dir = parent
	}
}

// dnsSockets binds one loopback port for both UDP and TCP. The kernel picks
// the UDP port; the same number may already be taken for TCP by another
// test, so it tries again with a new one.
func dnsSockets() (net.PacketConn, net.Listener, error) {
	var last error
	for range 20 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return nil, nil, err
		}
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, ln, nil
		}
		pc.Close()
		last = err
	}
	return nil, nil, last
}

func startDNS() (*DNS, error) {
	pc, ln, err := dnsSockets()
	if err != nil {
		return nil, err
	}
	addr := pc.LocalAddr().String()
	d := &DNS{Addr: addr}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			switch q.Qtype {
			case dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
					A:   net.IPv4(127, 0, 0, 1),
				})
			case dns.TypeTXT:
				target, ok := d.route(q.Name)
				if !ok {
					break
				}
				fq := new(dns.Msg)
				fq.SetQuestion(q.Name, dns.TypeTXT)
				c := &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
				in, _, err := c.Exchange(fq, target)
				if err != nil {
					m.Rcode = dns.RcodeServerFailure
					break
				}
				m.Rcode = in.Rcode
				m.Answer = append(m.Answer, in.Answer...)
			}
		}
		_ = w.WriteMsg(m)
	})
	var up sync.WaitGroup
	up.Add(2)
	udp := &dns.Server{PacketConn: pc, Handler: mux, NotifyStartedFunc: up.Done}
	tcp := &dns.Server{Listener: ln, Handler: mux, NotifyStartedFunc: up.Done}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	up.Wait()
	d.stop = func() error {
		e1 := udp.Shutdown()
		e2 := tcp.Shutdown()
		if e1 != nil {
			return e1
		}
		return e2
	}
	return d, nil
}

// errPebbleExited: the authority's process ended before it answered, which
// is what happens when another test took one of its ports between the
// moment it was chosen and the moment Pebble bound it.
var errPebbleExited = errors.New("testutil: pebble exited during start")

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func tailOf(s string, n int) string {
	if len(s) > n {
		return "..." + s[len(s)-n:]
	}
	return s
}

func apiClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true},
	}
}

func startPebble(opts PebbleOptions) (*Pebble, error) {
	if opts.WorkDir == "" {
		return nil, errors.New("testutil: PebbleOptions.WorkDir is required")
	}
	if opts.TLSPort == 0 {
		return nil, errors.New("testutil: PebbleOptions.TLSPort is required")
	}
	if opts.DNSAddr == "" {
		return nil, errors.New("testutil: PebbleOptions.DNSAddr is required")
	}
	root, err := RepoRoot()
	if err != nil {
		return nil, err
	}
	bin := filepath.Join(root, "bin", "pebble")
	certs := filepath.Join(root, "bin", "pebble-certs")
	if _, err := os.Stat(bin); err != nil {
		return nil, fmt.Errorf("testutil: %s is missing; run \"make tools\": %w", bin, err)
	}
	rootPEM, err := os.ReadFile(filepath.Join(certs, "pebble.minica.pem"))
	if err != nil {
		return nil, fmt.Errorf("testutil: reading the authority's root (run \"make tools\"): %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return nil, errors.New("testutil: pebble.minica.pem holds no certificate")
	}
	var ports [3]int
	for i := range ports {
		if ports[i], err = freePort(); err != nil {
			return nil, err
		}
	}
	acmePort, mgmtPort, httpPort := ports[0], ports[1], ports[2]

	cfg := map[string]any{"pebble": map[string]any{
		"listenAddress":                  "127.0.0.1:" + strconv.Itoa(acmePort),
		"managementListenAddress":        "127.0.0.1:" + strconv.Itoa(mgmtPort),
		"certificate":                    filepath.Join(certs, "cert.pem"),
		"privateKey":                     filepath.Join(certs, "key.pem"),
		"httpPort":                       httpPort,
		"tlsPort":                        opts.TLSPort,
		"ocspResponderURL":               "",
		"externalAccountBindingRequired": false,
		"keyAlgorithm":                   "ecdsa",
		"retryAfter":                     map[string]int{"authz": 1, "order": 1},
		"profiles": map[string]any{
			"default":    map[string]any{"description": "default", "validityPeriod": 7776000},
			"shortlived": map[string]any{"description": "short-lived", "validityPeriod": 518400},
			// For tests of renewal in real time: the library reckons a
			// certificate's age by the machine's clock.
			"brief": map[string]any{"description": "brief", "validityPeriod": 45},
		},
	}}
	cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(opts.WorkDir, "pebble-config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		return nil, err
	}
	logPath := filepath.Join(opts.WorkDir, "pebble.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	defer logFile.Close()

	cmd := exec.Command(bin, "-config", cfgPath, "-dnsserver", opts.DNSAddr)
	cmd.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0")
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	// If the test process dies without calling Stop, the kernel ends the
	// authority with it, so a killed test run leaves nothing listening.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()

	var once sync.Once
	stop := func() error {
		once.Do(func() {
			select {
			case <-exited:
			default:
				_ = cmd.Process.Signal(syscall.SIGTERM)
				select {
				case <-exited:
				case <-time.After(3 * time.Second):
					_ = cmd.Process.Kill()
					<-exited
				}
			}
		})
		return nil
	}

	p := &Pebble{
		DirectoryURL:  "https://127.0.0.1:" + strconv.Itoa(acmePort) + "/dir",
		APIRoots:      roots,
		managementURL: "https://127.0.0.1:" + strconv.Itoa(mgmtPort),
		logPath:       logPath,
		stop:          stop,
	}

	client := apiClient(roots)
	deadline := time.Now().Add(15 * time.Second)
	for {
		select {
		case <-exited:
			return nil, fmt.Errorf("%w; log tail:\n%s", errPebbleExited, tailOf(p.Log(), 4096))
		default:
		}
		if resp, err := client.Get(p.DirectoryURL); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return p, nil
			}
		}
		if !time.Now().Before(deadline) {
			_ = stop()
			return nil, fmt.Errorf("testutil: pebble's directory did not answer in 15s; log tail:\n%s", tailOf(p.Log(), 4096))
		}
		select {
		case <-exited:
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (p *Pebble) issuerRootPEM() ([]byte, error) {
	resp, err := apiClient(p.APIRoots).Get(p.managementURL + "/roots/0")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("testutil: /roots/0 answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return bytes.TrimSpace(body), nil
}

func (p *Pebble) issuerRoots() (*x509.CertPool, error) {
	body, err := p.issuerRootPEM()
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(body) {
		return nil, errors.New("testutil: /roots/0 held no certificate")
	}
	return pool, nil
}

func (p *Pebble) log() string {
	b, err := os.ReadFile(p.logPath)
	if err != nil {
		return ""
	}
	return string(b)
}

// quietPort tries ports below the kernel's own range until one binds.
func quietPort() (int, error) {
	low := 32768
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		if f := strings.Fields(string(b)); len(f) == 2 {
			if n, err := strconv.Atoi(f[0]); err == nil {
				low = n
			}
		}
	}
	const floor = 10000
	if low-floor < 1000 {
		// The kernel's range leaves no room below it; fall back.
		return freePort()
	}
	var last error
	for range 200 {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(low-floor)))
		if err != nil {
			return 0, err
		}
		port := floor + int(n.Int64())
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			last = err
			continue
		}
		l.Close()
		return port, nil
	}
	return 0, last
}
