// Command standin provides what loopback lacks for the smoke script: the test
// certificate authority with its DNS, and a DNS-over-HTTPS endpoint that
// answers for the names the script uses. It runs until it is killed.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/testutil"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "standin:", err)
		os.Exit(1)
	}
}

func run() error {
	dir := flag.String("dir", "", "work directory")
	tlsPort := flag.Int("tls-port", 0, "port the authority connects to when it validates")
	// A wildcard's challenge name, delegated to the tunnel name, is answered
	// by red's DNS listener: the authority's resolver puts its TXT questions
	// there, as the delegation would.
	forward := flag.String("forward-txt", "", "<challenge name>=<address of red's DNS listener>")
	flag.Parse()
	if *dir == "" || *tlsPort == 0 {
		return fmt.Errorf("--dir and --tls-port are required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	root, err := testutil.RepoRoot()
	if err != nil {
		return err
	}
	resolver, err := testutil.StartDNS()
	if err != nil {
		return err
	}
	defer resolver.Stop()
	if *forward != "" {
		name, addr, ok := strings.Cut(*forward, "=")
		if !ok {
			return fmt.Errorf("--forward-txt is <name>=<address>")
		}
		defer resolver.ForwardTXT(name, addr)()
	}
	authority, err := testutil.StartPebble(testutil.PebbleOptions{WorkDir: *dir, TLSPort: *tlsPort, DNSAddr: resolver.Addr})
	if err != nil {
		return err
	}
	defer authority.Stop()

	apiRoot := filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem")
	issuerPath := filepath.Join(*dir, "issuer-root.pem")
	if err := fetchIssuer(authority, *dir, issuerPath); err != nil {
		return err
	}

	recordsPath := filepath.Join(*dir, "caa-records")
	dohRoot := filepath.Join(*dir, "doh-root.pem")
	dohURL, shutdown, err := startDoH(recordsPath, dohRoot)
	if err != nil {
		return err
	}
	defer shutdown()

	env := fmt.Sprintf("AUTHORITY_URL=%s\nAUTHORITY_API_ROOT=%s\nAUTHORITY_ISSUER_ROOT=%s\nDOH_URL=%s\nDOH_ROOT=%s\n",
		authority.DirectoryURL, apiRoot, issuerPath, dohURL, dohRoot)
	tmp := filepath.Join(*dir, "ready.env.tmp")
	if err := os.WriteFile(tmp, []byte(env), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(*dir, "ready.env")); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

// fetchIssuer saves the authority's issuing root. testutil does not expose
// the management URL or the root's bytes, so the management address is read
// from the configuration testutil wrote into the work directory.
func fetchIssuer(p *testutil.Pebble, dir, out string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "pebble-config.json"))
	if err != nil {
		return err
	}
	var cfg struct {
		Pebble struct {
			Management string `json:"managementListenAddress"`
		} `json:"pebble"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.Pebble.Management == "" {
		return fmt.Errorf("no management address in the authority's configuration")
	}
	c := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p.APIRoots}, DisableKeepAlives: true},
	}
	resp, err := c.Get("https://" + cfg.Pebble.Management + "/roots/0")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetching the issuing root: status %s", resp.Status)
	}
	return os.WriteFile(out, body, 0o600)
}

// startDoH serves RFC 8484 POST on a loopback port with a self-made
// certificate, written as a PEM root to rootPath.
func startDoH(recordsPath, rootPath string) (string, func(), error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "smoke doh"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(rootPath, pemBytes, 0o600); err != nil {
		return "", nil, err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveDoH(w, r, recordsPath) }),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.ServeTLS(l, "", "") }()
	url := "https://127.0.0.1:" + strconv.Itoa(l.Addr().(*net.TCPAddr).Port) + "/dns-query"
	return url, func() { _ = srv.Close() }, nil
}

func serveDoH(w http.ResponseWriter, r *http.Request, recordsPath string) {
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var q dns.Msg
	if q.Unpack(body) != nil || len(q.Question) != 1 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	qq := q.Question[0]
	m := new(dns.Msg)
	m.SetReply(&q)
	m.AuthenticatedData = true // a validating resolver vouches for its answers
	switch qq.Qtype {
	case dns.TypeA:
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: qq.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(127, 0, 0, 1),
		})
	case dns.TypeNS:
		// A wildcard's challenge name is delegated to the tunnel name, as
		// the operator's records for `machine wildcard` do.
		if n := strings.ToLower(dns.Fqdn(qq.Name)); strings.HasPrefix(n, "_acme-challenge.") && strings.HasSuffix(n, ".example.test.") {
			m.Answer = append(m.Answer, &dns.NS{
				Hdr: dns.RR_Header{Name: qq.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60},
				Ns:  "tunnel.example.test.",
			})
		}
		if strings.EqualFold(dns.Fqdn(qq.Name), "example.test.") {
			m.Answer = append(m.Answer, &dns.NS{
				Hdr: dns.RR_Header{Name: qq.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60},
				Ns:  "ns1.example.test.",
			})
		}
	case dns.TypeDS:
		if strings.EqualFold(dns.Fqdn(qq.Name), "example.test.") {
			m.Answer = append(m.Answer, &dns.DS{
				Hdr:        dns.RR_Header{Name: qq.Name, Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 60},
				KeyTag:     12345,
				Algorithm:  13,
				DigestType: 2,
				Digest:     "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			})
		}
	case dns.TypeCAA:
		for _, v := range caaValues(recordsPath, qq.Name) {
			m.Answer = append(m.Answer, &dns.CAA{
				Hdr:   dns.RR_Header{Name: qq.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 60},
				Flag:  0,
				Tag:   "issue",
				Value: v,
			})
		}
	}
	wire, err := m.Pack()
	if err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(wire)
}

// caaValues reads the records file afresh: one "<name> <value>" per line.
func caaValues(path, name string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		if ok && strings.EqualFold(dns.Fqdn(n), dns.Fqdn(name)) {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}
