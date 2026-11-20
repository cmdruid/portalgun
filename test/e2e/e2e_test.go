package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/miekg/dns"
)

// The one resolver and one authority shared by every test in the package.
var (
	resolver  *testutil.DNS
	authority *testutil.Pebble
	// front is before the authority: machines reach it through it, by the
	// gateway's relay (relayhooks_test.go).
	front   *testutil.AuthorityFront
	workDir string
	tlsPort int
)

func freeTCPPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func TestMain(m *testing.M) { os.Exit(run(m)) }

func run(m *testing.M) int {
	var err error
	workDir, err = os.MkdirTemp("", "portalgun-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2e: work directory:", err)
		return 1
	}
	defer os.RemoveAll(workDir)
	// Each test binds this port in turn, and the authority connects to it.
	// It is chosen outside the range the kernel hands out by itself, so
	// that no other test process can be given it between two of ours.
	if tlsPort, err = testutil.QuietPort(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e: free port:", err)
		return 1
	}
	if resolver, err = testutil.StartDNS(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e: starting resolver:", err)
		return 1
	}
	defer resolver.Stop()
	authority, err = testutil.StartPebble(testutil.PebbleOptions{WorkDir: workDir, TLSPort: tlsPort, DNSAddr: resolver.Addr})
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2e: starting authority:", err)
		return 1
	}
	defer authority.Stop()
	if front, err = testutil.StartAuthorityFront(authority); err != nil {
		fmt.Fprintln(os.Stderr, "e2e: starting the authority's front:", err)
		return 1
	}
	defer front.Close()
	code := m.Run()
	if code != 0 {
		fmt.Fprintln(os.Stderr, "authority log:\n"+authority.Log())
	}
	return code
}

func httpClient(p *testutil.Pebble) *http.Client {
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p.APIRoots}, DisableKeepAlives: true},
	}
}

// Proves SPEC §13: the test authority's directory answers and offers both profiles.
func TestDirectory(t *testing.T) {
	resp, err := httpClient(authority).Get(authority.DirectoryURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var dir struct {
		NewOrder string `json:"newOrder"`
		Meta     struct {
			Profiles map[string]string `json:"profiles"`
		} `json:"meta"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&dir); err != nil {
		t.Fatal(err)
	}
	if dir.NewOrder == "" {
		t.Error("directory has no newOrder")
	}
	for _, name := range []string{"default", "shortlived"} {
		if _, ok := dir.Meta.Profiles[name]; !ok {
			t.Errorf("profile %q not listed: %v", name, dir.Meta.Profiles)
		}
	}
}

// Proves SPEC §13: the authority's issuing root can be fetched.
func TestIssuerRoots(t *testing.T) {
	pool, err := authority.IssuerRoots()
	if err != nil {
		t.Fatal(err)
	}
	if pool.Equal(x509.NewCertPool()) {
		t.Fatal("empty pool")
	}
}

// Proves SPEC §13: the test resolver answers A with 127.0.0.1 and other types with nothing.
func TestResolver(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		c := &dns.Client{Net: network, Timeout: 5 * time.Second}

		q := new(dns.Msg)
		q.SetQuestion("anything.example.test.", dns.TypeA)
		r, _, err := c.Exchange(q, resolver.Addr)
		if err != nil {
			t.Fatalf("%s A: %v", network, err)
		}
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
			t.Fatalf("%s A: rcode %d, %d answers", network, r.Rcode, len(r.Answer))
		}
		a, ok := r.Answer[0].(*dns.A)
		if !ok || !a.A.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Fatalf("%s A: got %v", network, r.Answer[0])
		}

		q = new(dns.Msg)
		q.SetQuestion("anything.example.test.", dns.TypeTXT)
		r, _, err = c.Exchange(q, resolver.Addr)
		if err != nil {
			t.Fatalf("%s TXT: %v", network, err)
		}
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
			t.Fatalf("%s TXT: rcode %d, %d answers", network, r.Rcode, len(r.Answer))
		}
	}
}

// Proves SPEC §13: stopping the authority ends its process and Stop is safe to repeat.
func TestPebbleStop(t *testing.T) {
	dir := t.TempDir()
	port, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	p, err := testutil.StartPebble(testutil.PebbleOptions{WorkDir: dir, TLSPort: port, DNSAddr: resolver.Addr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Stop() })
	c := httpClient(p)
	if resp, err := c.Get(p.DirectoryURL); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	testutil.Eventually(t, 5*time.Second, "directory stops answering", func() bool {
		resp, err := c.Get(p.DirectoryURL)
		if err == nil {
			resp.Body.Close()
		}
		return err != nil
	})
	done := make(chan struct{})
	go func() { defer close(done); p.Stop() }()
	testutil.Eventually(t, 5*time.Second, "second Stop returns", func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	})
}
