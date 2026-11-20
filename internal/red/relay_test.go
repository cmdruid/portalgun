package red

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// relayHost is the authority host of the tests: it resolves to loopback.
const relayHost = "localhost"

// relayGrant returns the envelope of a grant for p with one static name and
// the authorities given.
func (f *fixture) relayGrant(p *testPortal, serial int64, name string, authorities ...string) []byte {
	f.t.Helper()
	authorities = slices.Clone(authorities)
	slices.Sort(authorities)
	at, exp := f.times()
	g := &grant.Grant{
		Format: grant.Format, Portal: p.name, PortalKey: p.pub.String(),
		Tunnel: tunnelHost, Serial: serial, Signed: at, Expires: exp, CredentialsUntil: grant.CredentialsUntil(at, exp),
		Entries:     []grant.Entry{{Kind: grant.KindStatic, Name: name, Access: grant.AccessOpen, Port: 8080}},
		Authorities: authorities,
	}
	payload, err := g.Marshal()
	if err != nil {
		f.t.Fatal(err)
	}
	env, err := signed.Seal(signed.Grant, payload, f.admin)
	if err != nil {
		f.t.Fatal(err)
	}
	return env
}

// authority is a fake certificate authority on loopback: TLS for
// "localhost", then echo or an HTTP answer. It counts the connections it
// accepts.
type authority struct {
	ln       net.Listener
	port     uint16
	pool     *x509.CertPool
	accepted atomic.Int64
	probes   int64 // the connections dialled made of its own
}

func startAuthority(t *testing.T, serveHTTP bool) *authority {
	t.Helper()
	cert, pool := selfSigned(t, relayHost)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &authority{ln: ln, port: uint16(ln.Addr().(*net.TCPAddr).Port), pool: pool}
	t.Cleanup(func() { ln.Close() })
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	if serveHTTP {
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, "directory of "+r.Host+r.URL.Path)
			}),
			TLSConfig: cfg,
			ConnState: func(_ net.Conn, s http.ConnState) {
				if s == http.StateNew {
					a.accepted.Add(1)
				}
			},
		}
		go func() { _ = srv.ServeTLS(ln, "", "") }()
		t.Cleanup(func() { srv.Close() })
		return a
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			a.accepted.Add(1)
			go func() {
				defer c.Close()
				tc := tls.Server(c, cfg)
				if tc.Handshake() != nil {
					return
				}
				_, _ = io.Copy(tc, tc)
			}()
		}
	}()
	return a
}

// dialled reports how many connections reached the authority, after making
// sure every one red made has been accepted: it makes one of its own and
// waits for it, which the listener accepts after any made before it.
func (a *authority) dialled(t *testing.T) int64 {
	t.Helper()
	before := a.accepted.Load()
	c, err := net.Dial("tcp", a.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	testutil.Eventually(t, within, "the probe is accepted", func() bool { return a.accepted.Load() > before })
	a.probes++
	return a.accepted.Load() - a.probes
}

// relayWorld is a red with a file in force, its port 80 with the relay, and
// a fake authority on loopback.
type relayWorld struct {
	f    *fixture
	rs   *redirectServer
	auth *authority
	jail *testPortal
	edge *testPortal
}

// newRelayWorld starts a world. Machine "jail" may relay to "localhost";
// machine "edge" to "other.example.test" only. admit says whether the test
// hook admits loopback.
func newRelayWorld(t *testing.T, admit bool, serveHTTP bool, change func(*RelayTest)) *relayWorld {
	t.Helper()
	auth := startAuthority(t, serveHTTP)
	rt := &RelayTest{Port: auth.port}
	if admit {
		rt.Admit = func(a netip.Addr) bool { return a.IsLoopback() }
	}
	if change != nil {
		change(rt)
	}
	f := newFixture(t, fixtureOpts{config: func(c *Config) { c.RelayTest = rt }})
	w := &relayWorld{f: f, auth: auth, jail: newPortal(t, "jail"), edge: newPortal(t, "edge")}
	f.load(f.goodStatement(1),
		f.relayGrant(w.jail, 1, "notes.example.test", relayHost),
		f.relayGrant(w.edge, 1, "sites.example.test", "other.example.test"))
	w.rs = startRedirect(t, RedirectConfig{Relay: f.r})
	return w
}

// credential is the Proxy-Authorization value of p asking for host in the
// unix minute m, with a fresh nonce.
func credential(p *testPortal, host string, m int64) string {
	return credentialWith(p, host, m, freshNonce())
}

// credentialWith is credential with the nonce given.
func credentialWith(p *testPortal, host string, m int64, nonce relayNonce) string {
	sig := ed25519.Sign(p.key, relayMessage(host, m, nonce))
	return credentialText(p.pub.String(), m, nonce, sig)
}

// credentialText is the Proxy-Authorization value of the parts given.
func credentialText(key string, m int64, nonce relayNonce, sig []byte) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(key+":"+strconv.FormatInt(m, 10)+"."+signed.EncodeText(nonce[:])+"."+signed.EncodeText(sig)))
}

// freshNonce is a nonce from crypto/rand.
func freshNonce() relayNonce {
	var n relayNonce
	_, _ = rand.Read(n[:])
	return n
}

func nowMinute() int64 { return unixMinute(time.Now()) }

// ask sends a CONNECT request head on a new connection and returns the
// connection, a reader over it, and red's answer.
func (w *relayWorld) ask(t *testing.T, head string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	c := w.rs.dialFrom("127.0.0.1")
	_ = c.SetDeadline(time.Now().Add(within))
	if _, err := io.WriteString(c, head); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	return c, br, resp
}

// connectHead is a CONNECT request head for target with the credential.
func connectHead(target, cred string) string {
	h := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nUser-Agent: Go-http-client/1.1\r\n"
	if cred != "" {
		h += "Proxy-Authorization: " + cred + "\r\n"
	}
	return h + "\r\n"
}

// target is host with the world's authority port.
func (w *relayWorld) target(host string) string {
	return host + ":" + strconv.Itoa(int(w.auth.port))
}

// open asks for a relay of p to host and expects it taken.
func (w *relayWorld) open(t *testing.T, p *testPortal) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, br, resp := w.ask(t, connectHead(w.target(relayHost), credential(p, relayHost, nowMinute())))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("relay refused: %d", resp.StatusCode)
	}
	return c, br
}

// tlsOver does TLS with the authority over c, whose reader is br.
func (w *relayWorld) tlsOver(t *testing.T, c net.Conn, br *bufio.Reader) *tls.Conn {
	t.Helper()
	if br.Buffered() > 0 {
		t.Fatal("red sent bytes after its answer before the authority did")
	}
	tc := tls.Client(c, &tls.Config{ServerName: relayHost, RootCAs: w.auth.pool})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS through the relay: %v", err)
	}
	return tc
}

func (w *relayWorld) openRelays() int {
	s := w.f.r.impl
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.relays.total
}

// expectCut waits for c to be closed by red.
func expectCut(t *testing.T, c io.Reader) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, c)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(within):
		t.Fatal("red did not cut the relay")
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a machine whose signature is good relays to its listed host, and a TLS exchange with the authority passes through byte for byte (D-12.1, D-12.3).
func TestRelayCarriesTLS(t *testing.T) {
	w := newRelayWorld(t, true, false, nil)
	c, br := w.open(t, w.jail)
	tc := w.tlsOver(t, c, br)
	msg := make([]byte, 100<<10)
	_, _ = rand.Read(msg)
	go func() { _, _ = tc.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(tc, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Error("the bytes came back changed")
	}
	_ = tc.Close()
	testutil.Eventually(t, within, "the relay ends", func() bool { return w.openRelays() == 0 })
	if strings.Contains(w.f.log.String(), string(msg[:16])) {
		t.Error("relayed bytes were logged")
	}
}

// Proves SPEC §11 ("Proposed for phase P"): Go's transport, given the proxy URL blue builds ("http://<key>:<m>.<nonce>.<signature>@<gateway>:80"), reaches the authority over HTTPS through the relay (D-12.1, D-12.2).
func TestRelayGoTransport(t *testing.T) {
	w := newRelayWorld(t, true, true, nil)
	tr := &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) {
			m := nowMinute()
			n := freshNonce()
			sig := ed25519.Sign(w.jail.key, relayMessage(relayHost, m, n))
			return &url.URL{Scheme: "http", User: url.UserPassword(w.jail.pub.String(), strconv.FormatInt(m, 10)+"."+signed.EncodeText(n[:])+"."+signed.EncodeText(sig)), Host: w.rs.addr}, nil
		},
		TLSClientConfig: &tls.Config{RootCAs: w.auth.pool},
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get("https://" + w.target(relayHost) + "/dir")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "directory of "+w.target(relayHost)+"/dir" {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
}

// why is the reason red's checks give for refusing the request head: the
// word it logs. It must be a refusal.
func (w *relayWorld) why(t *testing.T, head string) string {
	t.Helper()
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(head)))
	if err != nil {
		t.Fatal(err)
	}
	s := w.f.r.impl
	run := relayRunOf(s.cfg.RelayTest).forTarget(req.RequestURI)
	ask, word := parseRelayAsk(req.RequestURI, req.Header.Values("Proxy-Authorization"), run.port)
	if word != "" {
		return word
	}
	lv, _, logWord := s.relayAdmit(ask)
	if lv != nil {
		s.relayDone(lv)
		t.Fatal("the request was taken")
	}
	return logWord
}

// refusal is what red must answer for a refused relay request.
func expectRefusal(t *testing.T, resp *http.Response, br *bufio.Reader, status int, word string) {
	t.Helper()
	body, _ := io.ReadAll(br)
	if resp.StatusCode != status {
		t.Errorf("status %d, want %d", resp.StatusCode, status)
	}
	if got := string(body); got != word+"\n" {
		t.Errorf("body %q, want %q", got, word+"\n")
	}
	if status == http.StatusProxyAuthRequired && resp.Header.Get("Proxy-Authenticate") != `Basic realm="portalgun-relay"` {
		t.Errorf("Proxy-Authenticate %q", resp.Header.Get("Proxy-Authenticate"))
	}
}

func TestRelayRefusals(t *testing.T) {
	w := newRelayWorld(t, true, false, nil)
	m := nowMinute()
	port := strconv.Itoa(int(w.auth.port))
	good := credential(w.jail, relayHost, m)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	stranger := &testPortal{name: "stranger", key: otherKey}
	ss, _ := signed.Ed25519Signer(otherKey)
	stranger.pub = ss.Public()
	badSig := credential(w.jail, "other.example.test", m) // signed for another host
	nonce := freshNonce()
	// Each case is refused before a valid signature of a known machine:
	// answered "407 credential", byte for byte the same as every other,
	// with why the reason red's own checks give (and log).
	cases := []struct {
		name, head string
		why        string
	}{
		// Proves SPEC §11 ("Proposed for phase P"): a CONNECT to another port is refused, nothing dialled (D-12.3).
		{"port", connectHead(relayHost+":8443", good), relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): a CONNECT whose target has no port is refused (D-12.3).
		{"no port", connectHead(relayHost, good), relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): an IPv4 address as the target is no listed host, and is refused (D-12.4).
		{"address", connectHead("127.0.0.1:"+port, credential(w.jail, "127.0.0.1", m)), relayRefuseHost},
		// Proves SPEC §11 ("Proposed for phase P"): an IPv6 address as the target is refused (D-12.3).
		{"address v6", connectHead("[::1]:"+port, good), relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): a target with capitals is not in canonical form, and is refused (D-12.2).
		{"capitals", connectHead("LOCALHOST:"+port, good), relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): a target with a trailing dot is refused (D-12.2).
		{"trailing dot", connectHead("localhost.:"+port, good), relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): a target with user information is refused (D-12.3).
		{"userinfo", strings.Replace(connectHead(w.target(relayHost), good), "CONNECT ", "CONNECT x@", 1), relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): a request with no credential is refused (D-12.3).
		{"no credential", connectHead(w.target(relayHost), ""), relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a credential not of the Basic scheme is refused (D-12.3).
		{"scheme", connectHead(w.target(relayHost), "Bearer "+strings.TrimPrefix(good, "Basic ")), relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a credential that is not base64 is refused (D-12.3).
		{"not base64", connectHead(w.target(relayHost), "Basic !!!!"), relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a credential with no colon is refused (D-12.3).
		{"no colon", connectHead(w.target(relayHost), "Basic "+base64.StdEncoding.EncodeToString([]byte(w.jail.pub.String()))), relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a credential given twice is refused (D-12.3).
		{"twice", strings.Replace(connectHead(w.target(relayHost), good), "\r\n\r\n", "\r\nProxy-Authorization: "+good+"\r\n\r\n", 1), relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a credential over 256 bytes is refused (D-12.3).
		{"long", connectHead(w.target(relayHost), good+strings.Repeat("A", 200)), relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a key that is no machine's in the file in force is refused before any signature check (D-12.3).
		{"unknown key", connectHead(w.target(relayHost), credential(stranger, relayHost, m)), relayRefuseMachine},
		// Proves SPEC §11 ("Proposed for phase P"): a host not in the machine's grant's authorities is refused (D-12.3, D-12.4).
		{"unlisted host", connectHead(w.target("acme.example.test"), credential(w.jail, "acme.example.test", m)), relayRefuseHost},
		// Proves SPEC §11 ("Proposed for phase P"): another machine's listed host is refused to this machine (D-12.4).
		{"another's host", connectHead(w.target("other.example.test"), credential(w.jail, "other.example.test", m)), relayRefuseHost},
		// Proves SPEC §11 ("Proposed for phase P"): a signature for another host is refused (D-12.2).
		{"bad signature", connectHead(w.target(relayHost), badSig), relayRefuseSignature},
		// Proves SPEC §11 ("Proposed for phase P"): a signature by another key than the one named is refused (D-12.2).
		{"other signer", connectHead(w.target(relayHost), credentialText(w.jail.pub.String(), m, nonce, ed25519.Sign(otherKey, relayMessage(relayHost, m, nonce)))), relayRefuseSignature},
		// Proves SPEC §11 ("Proposed for phase P"): a signature over another minute than the one sent is refused (D-12.2).
		{"other minute signed", connectHead(w.target(relayHost), swapMinute(w.jail, relayHost, m, m-1)), relayRefuseSignature},
		// Proves SPEC §10: a signature over another nonce than the one sent is refused.
		{"other nonce signed", connectHead(w.target(relayHost), credentialText(w.jail.pub.String(), m, freshNonce(), ed25519.Sign(w.jail.key, relayMessage(relayHost, m, nonce)))), relayRefuseSignature},
		// Proves SPEC §11 ("Proposed for phase P"): a minute six behind red's is refused with its own word, before any signature check (D-12.3).
		{"stale minute", connectHead(w.target(relayHost), credential(w.jail, relayHost, m-6)), relayRefuseMinute},
		// Proves SPEC §11 ("Proposed for phase P"): a minute six ahead of red's is refused (D-12.3).
		{"future minute", connectHead(w.target(relayHost), credential(w.jail, relayHost, m+6)), relayRefuseMinute},
		// Proves SPEC §11 ("Proposed for phase P"): a credential of the old form, "<key>:<signature>" with no minute, is refused (D-12.2, a hard cut).
		{"old form", connectHead(w.target(relayHost), "Basic "+base64.StdEncoding.EncodeToString([]byte(w.jail.pub.String()+":"+signed.EncodeText(ed25519.Sign(w.jail.key, relayMessage(relayHost, m, nonce)))))), relayRefuseCredential},
		// Proves SPEC §10: a credential of the minute form with no nonce, "<key>:<m>.<signature>" over "portalgun-relay|<host>|<m>", is refused (a hard cut).
		{"minute form", connectHead(w.target(relayHost), "Basic "+base64.StdEncoding.EncodeToString([]byte(w.jail.pub.String()+":"+strconv.FormatInt(m, 10)+"."+signed.EncodeText(ed25519.Sign(w.jail.key, []byte("portalgun-relay|"+relayHost+"|"+strconv.FormatInt(m, 10))))))), relayRefuseCredential},
	}
	var first string
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Proves SPEC §10: every refusal before a valid signature of a machine in the pushed file in force is the same answer, 407 and the word credential, so a stranger cannot tell an unknown machine, an unlisted host, a stale minute, a bad signature or a malformed request apart.
			got := w.rs.exchange(c.head)
			if first == "" {
				first = got
			}
			if got != first || !strings.HasPrefix(got, "HTTP/1.1 407 Proxy Authentication Required\r\n") || !strings.HasSuffix(got, "\r\n\r\ncredential\n") {
				t.Errorf("answer %q; want the one refusal %q", got, first)
			}
			// Proves SPEC §10: red itself still tells the reasons apart, in the word it logs.
			if why := w.why(t, c.head); why != c.why {
				t.Errorf("reason %q, want %q", why, c.why)
			}
		})
	}
	if n := w.auth.dialled(t); n != 0 {
		t.Errorf("the authority was dialled %d times for refused requests", n)
	}
	if strings.Contains(w.f.log.String(), w.jail.pub.String()) || strings.Contains(w.f.log.String(), "Basic") {
		t.Error("a refusal logged what the request carried")
	}
	// Proves SPEC §11 ("Proposed for phase P"): refusals are logged through the gate, not once each (D-12.6).
	if n := strings.Count(w.f.log.String(), "relay refused"); n != 1 {
		t.Errorf("%d refusal lines for %d refusals", n, len(cases))
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a minute up to five from red's, either side, is accepted (D-12.3).
func TestRelayMinuteWindow(t *testing.T) {
	w := newRelayWorld(t, true, false, nil)
	for _, d := range []int64{-5, 5} {
		c, br, resp := w.ask(t, connectHead(w.target(relayHost), credential(w.jail, relayHost, nowMinute()+d)))
		if resp.StatusCode != 200 {
			t.Errorf("minute %+d: %d", d, resp.StatusCode)
			continue
		}
		_ = w.tlsOver(t, c, br).Close()
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a host the machine may relay to that resolves to loopback is refused when no test hook admits it, whatever the list says; nothing is reached (D-12.5).
func TestRelayRefusesPrivateEvenWhenListed(t *testing.T) {
	w := newRelayWorld(t, false, false, nil)
	_, br, resp := w.ask(t, connectHead(w.target(relayHost), credential(w.jail, relayHost, nowMinute())))
	expectRefusal(t, resp, br, 502, relayRefuseDial)
	if n := w.auth.dialled(t); n != 0 {
		t.Errorf("the authority was reached %d times", n)
	}
	if w.openRelays() != 0 {
		t.Error("a refused relay kept its place")
	}
}

// Proves SPEC §10: with no red behind port 80, or no file in force, a CONNECT is refused with the one answer of a refusal before a signature, 407 credential, and other requests are answered as before.
func TestRelayOff(t *testing.T) {
	rs := startRedirect(t, RedirectConfig{})
	got := rs.exchange(connectHead("localhost:443", "Basic eA=="))
	if !strings.HasPrefix(got, "HTTP/1.1 407 Proxy Authentication Required\r\n") || !strings.HasSuffix(got, "\r\n\r\ncredential\n") {
		t.Errorf("%q", got)
	}
	if got := rs.exchange("GET /a?b=c HTTP/1.1\r\nHost: app.example.test\r\n\r\n"); got != strings.ReplaceAll(redirect308, "NAME", "app.example.test") {
		t.Errorf("GET: %q", got)
	}
	f := newFixture(t, fixtureOpts{})
	rs2 := startRedirect(t, RedirectConfig{Relay: f.r})
	got = rs2.exchange(connectHead("localhost:443", credential(newPortal(t, "jail"), "localhost", nowMinute())))
	if !strings.HasPrefix(got, "HTTP/1.1 407 Proxy Authentication Required\r\n") || !strings.HasSuffix(got, "\r\n\r\ncredential\n") {
		t.Errorf("no file: %q", got)
	}
	if !strings.Contains(f.log.String(), "reason=relay") {
		t.Errorf("the reason was not logged: %s", f.log.String())
	}
}

func TestRelayAnswerWord(t *testing.T) {
	for _, c := range []struct{ why, answer string }{
		// Proves SPEC §10: a refusal for no relay is answered 407 credential.
		{relayRefuseOff, relayRefuseCredential},
		// Proves SPEC §10: a refusal for the target is answered 407 credential.
		{relayRefuseTarget, relayRefuseCredential},
		// Proves SPEC §10: a refusal for the credential's form is answered 407 credential.
		{relayRefuseCredential, relayRefuseCredential},
		// Proves SPEC §10: a refusal for an unknown machine is answered 407 credential.
		{relayRefuseMachine, relayRefuseCredential},
		// Proves SPEC §10: a refusal for an unlisted host is answered 407 credential.
		{relayRefuseHost, relayRefuseCredential},
		// Proves SPEC §10: a refusal for the minute is answered 407 credential.
		{relayRefuseMinute, relayRefuseCredential},
		// Proves SPEC §10: a refusal for the signature is answered 407 credential.
		{relayRefuseSignature, relayRefuseCredential},
		// Proves SPEC §10: a refusal for a credential taken before is answered 407 credential.
		{relayRefuseReplay, relayRefuseCredential},
		// Proves SPEC §10: a refusal after the signature, for the limits, keeps its word, 429 limit.
		{relayRefuseLimit, relayRefuseLimit},
		// Proves SPEC §10: a refusal after the signature, for the dial, keeps its word, 502 dial.
		{relayRefuseDial, relayRefuseDial},
	} {
		if got := relayAnswerWord(c.why); got != c.answer {
			t.Errorf("%s: %q, want %q", c.why, got, c.answer)
		}
	}
	if relayStatus(relayRefuseCredential) != 407 || relayStatus(relayRefuseLimit) != 429 || relayStatus(relayRefuseDial) != 502 {
		t.Error("the statuses are not 407, 429 and 502")
	}
}

// Proves SPEC §11 ("Proposed for phase P"): port 80's answers to requests that are not CONNECT are unchanged with the relay on: the redirect, and 403 for Authorization (D-12.3).
func TestRelayLeavesPort80(t *testing.T) {
	w := newRelayWorld(t, true, false, nil)
	if got := w.rs.exchange("GET /a?b=c HTTP/1.1\r\nHost: app.example.test\r\n\r\n"); got != strings.ReplaceAll(redirect308, "NAME", "app.example.test") {
		t.Errorf("GET: %q", got)
	}
	got := w.rs.exchange("GET / HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Basic eA==\r\n\r\n")
	if !strings.HasPrefix(got, "HTTP/1.1 403 Forbidden\r\n") || !strings.HasSuffix(got, redirectAuthorizationRefusal) {
		t.Errorf("Authorization: %q", got)
	}
	if got := w.rs.exchange("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"); got != redirect400 {
		t.Errorf("400: %q", got)
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a machine has at most four relays open at once; a fifth is refused 429 before anything is dialled, and one more is taken once one ends (D-12.6).
func TestRelayFifthAtOnce(t *testing.T) {
	w := newRelayWorld(t, true, false, nil)
	var open []*tls.Conn
	for i := 0; i < relayMaxOpenPerMachine; i++ {
		c, br := w.open(t, w.jail)
		open = append(open, w.tlsOver(t, c, br))
	}
	before := w.auth.dialled(t)
	_, br, resp := w.ask(t, connectHead(w.target(relayHost), credential(w.jail, relayHost, nowMinute())))
	expectRefusal(t, resp, br, 429, relayRefuseLimit)
	if after := w.auth.dialled(t); after != before {
		t.Errorf("the fifth was dialled")
	}
	_ = open[0].Close()
	testutil.Eventually(t, within, "a relay ends", func() bool { return w.openRelays() == relayMaxOpenPerMachine-1 })
	c, br2 := w.open(t, w.jail)
	_ = w.tlsOver(t, c, br2).Close()
}

func TestRelayEndWord(t *testing.T) {
	end := time.Unix(1_800_000_600, 0)
	timeout := &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	for _, c := range []struct {
		name string
		err  error
		now  time.Time
		want string
	}{
		// Proves SPEC §11: a relay's copy that passed its deadline before the relay's life ended stopped for the idle time, by the caller's clock.
		{"idle", timeout, end.Add(-time.Second), "idle"},
		// Proves SPEC §11: a relay's copy that passed its deadline at the end of the relay's life stopped for its life, by the caller's clock.
		{"life", timeout, end, "life"},
		// Proves SPEC §11: a copy that stopped for anything but a deadline was closed.
		{"closed", io.EOF, end, "closed"},
	} {
		if got := endWord(c.err, c.now, end); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a relay with no byte either way for the idle time is cut (D-12.6).
func TestRelayIdleCut(t *testing.T) {
	w := newRelayWorld(t, true, false, func(rt *RelayTest) { rt.Idle = 200 * time.Millisecond })
	c, br := w.open(t, w.jail)
	tc := w.tlsOver(t, c, br)
	expectCut(t, tc)
	testutil.Eventually(t, within, "the relay ends", func() bool { return w.openRelays() == 0 })
	if !strings.Contains(w.f.log.String(), "end=idle") {
		t.Errorf("log: %s", w.f.log.String())
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a relay that keeps talking is cut at its lifetime (D-12.6).
func TestRelayLifeCut(t *testing.T) {
	w := newRelayWorld(t, true, false, func(rt *RelayTest) { rt.Life = 300 * time.Millisecond })
	c, br := w.open(t, w.jail)
	tc := w.tlsOver(t, c, br)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := tc.Write([]byte("x")); err != nil {
				return
			}
		}
	}()
	expectCut(t, tc)
	testutil.Eventually(t, within, "the relay ends", func() bool { return w.openRelays() == 0 })
	if !strings.Contains(w.f.log.String(), "end=life") {
		t.Errorf("log: %s", w.f.log.String())
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a relay that carries more than its bytes one way is cut (D-12.6).
func TestRelayBytesCut(t *testing.T) {
	w := newRelayWorld(t, true, false, func(rt *RelayTest) { rt.MaxBytes = 64 << 10 })
	c, br := w.open(t, w.jail)
	tc := w.tlsOver(t, c, br)
	go func() { _, _ = tc.Write(make([]byte, 128<<10)) }()
	expectCut(t, tc)
	testutil.Eventually(t, within, "the relay ends", func() bool { return w.openRelays() == 0 })
	if !strings.Contains(w.f.log.String(), "end=bytes") {
		t.Errorf("log: %s", w.f.log.String())
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a relay whose machine leaves the file in force is cut at once, and one whose host its new grant no longer lists as well (D-12.4).
func TestRelayCutWhenUngranted(t *testing.T) {
	w := newRelayWorld(t, true, false, nil)
	c, br := w.open(t, w.jail)
	tc := w.tlsOver(t, c, br)
	w.f.load(w.f.goodStatement(2), w.f.relayGrant(w.edge, 2, "sites.example.test", "other.example.test"))
	expectCut(t, tc)

	w.f.load(w.f.goodStatement(3), w.f.relayGrant(w.jail, 3, "notes.example.test", relayHost))
	c, br = w.open(t, w.jail)
	tc = w.tlsOver(t, c, br)
	w.f.load(w.f.goodStatement(4), w.f.relayGrant(w.jail, 4, "notes.example.test", "other.example.test"))
	expectCut(t, tc)
	testutil.Eventually(t, within, "the relays end", func() bool { return w.openRelays() == 0 })
}

// Proves SPEC §11 ("Proposed for phase P"): a relay is cut when port 80 stops, and ServeRedirect waits for it (D-12).
func TestRelayCutAtStop(t *testing.T) {
	auth := startAuthority(t, false)
	f := newFixture(t, fixtureOpts{config: func(c *Config) {
		c.RelayTest = &RelayTest{Port: auth.port, Admit: func(a netip.Addr) bool { return a.IsLoopback() }}
	}})
	jail := newPortal(t, "jail")
	f.load(f.goodStatement(1), f.relayGrant(jail, 1, "notes.example.test", relayHost))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeRedirect(ctx, ln, RedirectConfig{Zone: mustName(t, zone), Relay: f.r}) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(within))
	target := relayHost + ":" + strconv.Itoa(int(auth.port))
	_, _ = io.WriteString(c, connectHead(target, credential(jail, relayHost, nowMinute())))
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(within):
		t.Fatal("ServeRedirect did not return")
	}
	expectCut(t, c)
}

// Proves SPEC §11 ("Proposed for phase P"): the relay's limits are D-12's: 4 a machine at once, 64 a machine an hour, 10 s to connect, 60 s idle, 10 minutes in all, 4 MiB each way, a minute within five of red's (D-12.6).
func TestRelayLimitConstants(t *testing.T) {
	if relayMaxOpenPerMachine != 4 || relayBurst != 64 || relayEvery*relayBurst != time.Hour ||
		relayDialTimeout != 10*time.Second || relayIdle != time.Minute || relayLife != 10*time.Minute ||
		relayMaxBytes != 4<<20 || relayMinuteSlack != 5 || relayPort != 443 {
		t.Error("a relay limit differs from D-12")
	}
	run := relayRunOf(nil)
	if run.port != 443 || run.admit != nil || run.idle != relayIdle || run.life != relayLife || run.maxBytes != relayMaxBytes {
		t.Errorf("without the test hook the relay runs with %+v", run)
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a fifth relay of one machine at once is refused, the 65th within an hour is refused and the next is taken 56.25 s later, the 65th of all at once is refused, and a refused relay spends nothing of the hour's (D-12.6).
func TestRelayBook(t *testing.T) {
	keys := make([]signed.PublicKey, 20)
	for i := range keys {
		keys[i] = newPortal(t, "m").pub
	}
	b := newRelayBook()
	now := time.Duration(0)
	for i := 0; i < 4; i++ {
		if w := b.admit(keys[0], now); w != "" {
			t.Fatalf("relay %d: %s", i, w)
		}
	}
	if w := b.admit(keys[0], now); w != "open-machine" {
		t.Errorf("fifth at once: %q", w)
	}
	for i := 0; i < 4; i++ {
		b.done(keys[0])
	}
	for i := 4; i < relayBurst; i++ {
		if w := b.admit(keys[0], now); w != "" {
			t.Fatalf("relay %d of the hour: %s", i+1, w)
		}
		b.done(keys[0])
	}
	if w := b.admit(keys[0], now+time.Minute/2); w != "pace" {
		t.Errorf("65th within the hour: %q", w)
	}
	if w := b.admit(keys[0], now+relayEvery); w != "" {
		t.Errorf("one more after 56.25 s: %q", w)
	}
	b.done(keys[0])

	b = newRelayBook()
	for i := 0; i < relayMaxOpen; i++ {
		if w := b.admit(keys[1+i/4], now); w != "" {
			t.Fatalf("relay %d of all: %s", i, w)
		}
	}
	if w := b.admit(keys[17], now); w != "open" {
		t.Errorf("65th of all: %q", w)
	}
	// Refused for being full, it spent nothing: after one ends, it is taken.
	b.done(keys[1])
	if w := b.admit(keys[17], now); w != "" {
		t.Errorf("after one ended: %q", w)
	}
}

// swapMinute is p's credential for host signed over minute signedM but
// naming minute sentM.
func swapMinute(p *testPortal, host string, sentM, signedM int64) string {
	n := freshNonce()
	return credentialText(p.pub.String(), sentM, n, ed25519.Sign(p.key, relayMessage(host, signedM, n)))
}

// Proves SPEC §11 ("Proposed for phase P"): failed signatures in a machine's name do not hold back the machine: no pace of checks stands between it and its relay (D-12.3).
func TestRelayNoVerifyPace(t *testing.T) {
	w := newRelayWorld(t, true, false, nil)
	bad := credential(w.jail, "other.example.test", nowMinute())
	for i := 0; i < 40; i++ {
		_, br, resp := w.ask(t, connectHead(w.target(relayHost), bad))
		expectRefusal(t, resp, br, 407, relayRefuseCredential)
	}
	c, br := w.open(t, w.jail)
	_ = w.tlsOver(t, c, br).Close()
}

// Proves SPEC §11 ("Proposed for phase P"): the address red answers DNS on, its public address, is among its own and refused, even when it is on no interface (behind a one-to-one NAT) (D-12.5).
func TestRelayOwnHasDNSAddress(t *testing.T) {
	own := relayOwn(nil, "192.0.2.10:53")
	if !slices.Contains(own, netip.MustParseAddr("192.0.2.10")) || relayAddress(netip.MustParseAddr("192.0.2.10"), own) != "own" {
		t.Errorf("own %v", own)
	}
	own = relayOwn(nil, "[2001:db8::10]:53")
	if relayAddress(netip.MustParseAddr("2001:db8::10"), own) != "own" {
		t.Errorf("own %v", own)
	}
	for _, a := range relayOwn(nil, "") {
		if a == netip.MustParseAddr("192.0.2.10") {
			t.Error("an address with no DNS address given")
		}
	}
}

func TestParseRelayAsk(t *testing.T) {
	key := newPortal(t, "jail")
	sig := make([]byte, 64)
	st := signed.EncodeText(sig)
	nonce := make([]byte, relayNonceSize)
	nt := signed.EncodeText(nonce)
	good := "Basic " + base64.StdEncoding.EncodeToString([]byte(key.pub.String()+":29916666."+nt+"."+st))
	b64 := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	cases := []struct {
		target string
		auth   []string
		want   string
	}{
		// Proves SPEC §11 ("Proposed for phase P"): "<host>:443" with one good credential is a request (D-12.2).
		{"acme-v02.api.letsencrypt.org:443", []string{good}, ""},
		// Proves SPEC §11 ("Proposed for phase P"): the port is 443 written exactly so (D-12.3).
		{"localhost:0443", []string{good}, relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): another port is refused (D-12.3).
		{"localhost:80", []string{good}, relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): an IPv6 address is not a name (D-12.3).
		{"[::1]:443", []string{good}, relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): an origin-form target is refused (D-12.3).
		{"/x:443", []string{good}, relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): an empty host is refused (D-12.3).
		{":443", []string{good}, relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): a name over 253 bytes is refused before anything else (D-12.3).
		{strings.Repeat("a.", 130) + "test:443", []string{good}, relayRefuseTarget},
		// Proves SPEC §11 ("Proposed for phase P"): no credential is refused (D-12.3).
		{"localhost:443", nil, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): two credentials are refused (D-12.3).
		{"localhost:443", []string{good, good}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): the scheme is "Basic " exactly (D-12.3).
		{"localhost:443", []string{"basic " + strings.TrimPrefix(good, "Basic ")}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): base64 without its padding is not the one spelling (D-12.2).
		{"localhost:443", []string{"Basic " + base64.RawStdEncoding.EncodeToString([]byte(key.pub.String()+":29916666."+nt+"."+st+"x"))}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a signature of 85 characters is refused (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ":29916666." + nt + "." + st[:85])}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a signature in padded base64url is refused (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ":29916666." + nt + "." + base64.URLEncoding.EncodeToString(sig))}, relayRefuseCredential},
		// Proves SPEC §10: a credential with no nonce, "<key>:<m>.<signature>", is refused.
		{"localhost:443", []string{b64(key.pub.String() + ":29916666." + st)}, relayRefuseCredential},
		// Proves SPEC §10: a nonce of 21 characters is refused.
		{"localhost:443", []string{b64(key.pub.String() + ":29916666." + nt[:21] + "." + st)}, relayRefuseCredential},
		// Proves SPEC §10: a nonce of 23 characters is refused.
		{"localhost:443", []string{b64(key.pub.String() + ":29916666." + nt + "A." + st)}, relayRefuseCredential},
		// Proves SPEC §10: a nonce in padded base64url is refused.
		{"localhost:443", []string{b64(key.pub.String() + ":29916666." + base64.URLEncoding.EncodeToString(nonce) + "." + st)}, relayRefuseCredential},
		// Proves SPEC §10: a nonce with stray bits, not in its one spelling, is refused.
		{"localhost:443", []string{b64(key.pub.String() + ":29916666." + nt[:21] + "B." + st)}, relayRefuseCredential},
		// Proves SPEC §10: a nonce outside the base64url alphabet is refused.
		{"localhost:443", []string{b64(key.pub.String() + ":29916666." + strings.Repeat("+", 22) + "." + st)}, relayRefuseCredential},
		// Proves SPEC §10: the nonce and the signature swapped are refused.
		{"localhost:443", []string{b64(key.pub.String() + ":29916666." + st + "." + nt)}, relayRefuseCredential},
		// Proves SPEC §10: a third dot is refused.
		{"localhost:443", []string{b64(key.pub.String() + ":29916666." + nt + "." + st + ".")}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a key that is not base64url is refused (D-12.2).
		{"localhost:443", []string{b64(strings.Repeat("+", 43) + ":29916666." + nt + "." + st)}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): the user name and password swapped is refused (D-12.2).
		{"localhost:443", []string{b64("29916666." + st + ":" + key.pub.String())}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): the old form, a signature with no minute, is refused (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ":" + st)}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): the minute 0 is "0" (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ":0." + nt + "." + st)}, ""},
		// Proves SPEC §11 ("Proposed for phase P"): a minute of ten digits is taken (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ":9999999999." + nt + "." + st)}, ""},
		// Proves SPEC §11 ("Proposed for phase P"): a minute of eleven digits is refused (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ":10000000000." + nt + "." + st)}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a minute with a leading zero is refused (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ":029916666." + nt + "." + st)}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a signed minute is refused (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ":-1." + nt + "." + st)}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a minute with a sign is refused (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ":+29916666." + nt + "." + st)}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): an empty minute is refused (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ":." + nt + "." + st)}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): a minute with a space is refused (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ": 29916666." + nt + "." + st)}, relayRefuseCredential},
		// Proves SPEC §11 ("Proposed for phase P"): two dots are refused (D-12.2).
		{"localhost:443", []string{b64(key.pub.String() + ":29916666.." + nt + "." + st)}, relayRefuseCredential},
	}
	for _, c := range cases {
		ask, got := parseRelayAsk(c.target, c.auth, 443)
		if got != c.want {
			t.Errorf("%.60q %.40q: %q, want %q", c.target, c.auth, got, c.want)
		}
		if got == "" && (ask.key != key.pub || len(ask.sig) != 64 || ask.nonce != relayNonce(nonce) || ask.host+":443" != c.target) {
			t.Errorf("%q: parsed %+v", c.target, ask)
		}
	}
}

// Proves SPEC §10: the bytes signed are "portalgun-relay|<host>|<m>|<nonce>", m the decimal unix minute and nonce the credential's 16 bytes as base64url, both sent in the credential as "<key>:<m>.<nonce>.<signature>", and a fixed key and nonce give a fixed signature and header.
func TestRelaySignedBytes(t *testing.T) {
	at := time.Unix(1795000000, 0)
	m := unixMinute(at)
	if m != 29916666 {
		t.Fatalf("minute %d", m)
	}
	var nonce relayNonce
	for i := range nonce {
		nonce[i] = byte(i)
	}
	msg := relayMessage("acme-v02.api.letsencrypt.org", m, nonce)
	if string(msg) != "portalgun-relay|acme-v02.api.letsencrypt.org|29916666|AAECAwQFBgcICQoLDA0ODw" || len(msg) != 76 {
		t.Errorf("%q", msg)
	}
	if unixMinute(time.Unix(59, 0)) != 0 || unixMinute(time.Unix(60, 0)) != 1 || unixMinute(time.Unix(-1, 0)) != -1 {
		t.Error("the minute is not floor(seconds / 60)")
	}
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	s, _ := signed.Ed25519Signer(priv)
	sig := signed.EncodeText(ed25519.Sign(priv, msg))
	if s.Public().String() != relayVectorKey || sig != relayVectorSig {
		t.Errorf("key %s\nsig %s", s.Public().String(), sig)
	}
	header := "Basic " + base64.StdEncoding.EncodeToString([]byte(relayVectorKey+":29916666.AAECAwQFBgcICQoLDA0ODw."+relayVectorSig))
	if header != relayVectorHeader || len(header) != 222 {
		t.Errorf("header %s", header)
	}
	ask, word := parseRelayAsk("acme-v02.api.letsencrypt.org:443", []string{relayVectorHeader}, 443)
	if word != "" || ask.minute != m || ask.nonce != nonce || !relayVerify(ask) {
		t.Errorf("the vector's header: %q %+v", word, ask)
	}
	if !relayInWindow(m+5, m) || !relayInWindow(m-5, m) || relayInWindow(m+6, m) || relayInWindow(m-6, m) {
		t.Error("the window is not five minutes either side")
	}
	other := ask
	other.minute++
	if relayVerify(other) {
		t.Error("a signature verified over another minute")
	}
	other = ask
	other.nonce[0] ^= 1
	if relayVerify(other) {
		t.Error("a signature verified over another nonce")
	}
}

// The fixed vector: the Ed25519 key whose seed is the bytes 1 to 32, and its
// signature over
// "portalgun-relay|acme-v02.api.letsencrypt.org|29916666|AAECAwQFBgcICQoLDA0ODw".
const (
	relayVectorKey    = "ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ"
	relayVectorSig    = "kqhebsR-Ecc_KNifH_wjt-abcfp2jId-AhsPbzhRevYrDur8u7a4_CpvO8_OBgTIadG9hqXrzG_QZAJHJFSCBQ"
	relayVectorHeader = "Basic ZWJWV0xvX21WUGxBZUxFUzZLbUxwNUFmaFRybWxiN1g0T09SQzYwRWxtUToyOTkxNjY2Ni5BQUVDQXdRRkJnY0lDUW9MREEwT0R3LmtxaGVic1ItRWNjX0tOaWZIX3dqdC1hYmNmcDJqSWQtQWhzUGJ6aFJldllyRHVyOHU3YTRfQ3B2TzhfT0JnVElhZEc5aHFYcnpHX1FaQUpISkZTQ0JR"
)

func TestRelayAddress(t *testing.T) {
	own := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("8.8.4.4"), netip.MustParseAddr("2a00:1450::4")}
	cases := []struct {
		addr string
		want string
	}{
		// Proves SPEC §11 ("Proposed for phase P"): a public IPv4 address is admitted (D-12.5).
		{"23.215.0.1", ""},
		// Proves SPEC §11 ("Proposed for phase P"): a public IPv6 address is admitted (D-12.5).
		{"2606:4700::1", ""},
		// Proves SPEC §11 ("Proposed for phase P"): unspecified, both families (D-12.5).
		{"0.0.0.0", "unspecified"}, {"0.1.2.3", "unspecified"}, {"::", "unspecified"},
		// Proves SPEC §11 ("Proposed for phase P"): loopback, both families (D-12.5).
		{"127.0.0.1", "loopback"}, {"127.255.255.254", "loopback"}, {"::1", "loopback"},
		// Proves SPEC §11 ("Proposed for phase P"): private, RFC 1918 and fc00::/7 (D-12.5).
		{"10.0.0.1", "private"}, {"172.16.0.1", "private"}, {"172.31.255.255", "private"}, {"192.168.1.1", "private"}, {"fc00::1", "private"}, {"fd12:3456::1", "private"},
		// Proves SPEC §11 ("Proposed for phase P"): the edges of 172.16.0.0/12 are public (D-12.5).
		{"172.15.255.255", ""}, {"172.32.0.0", ""},
		// Proves SPEC §11 ("Proposed for phase P"): link-local, both families (D-12.5).
		{"169.254.169.254", "link-local"}, {"fe80::1", "link-local"}, {"fe80::1%eth0", "link-local"},
		// Proves SPEC §11 ("Proposed for phase P"): site-local IPv6 (D-12.5).
		{"fec0::1", "site-local"},
		// Proves SPEC §11 ("Proposed for phase P"): CGNAT 100.64.0.0/10, and its edges public (D-12.5).
		{"100.64.0.1", "cgnat"}, {"100.127.255.255", "cgnat"}, {"100.63.255.255", ""}, {"100.128.0.0", ""},
		// Proves SPEC §11 ("Proposed for phase P"): multicast, both families (D-12.5).
		{"224.0.0.1", "multicast"}, {"239.255.255.250", "multicast"}, {"ff02::1", "multicast"},
		// Proves SPEC §11 ("Proposed for phase P"): reserved and broadcast IPv4 (D-12.5).
		{"240.0.0.1", "reserved"}, {"255.255.255.255", "reserved"},
		// Proves SPEC §11 ("Proposed for phase P"): documentation ranges, both families (D-12.5).
		{"192.0.2.1", "documentation"}, {"198.51.100.1", "documentation"}, {"203.0.113.1", "documentation"}, {"2001:db8::1", "documentation"}, {"3fff::1", "documentation"},
		// Proves SPEC §11 ("Proposed for phase P"): benchmarking ranges, both families (D-12.5).
		{"198.18.0.1", "benchmarking"}, {"198.19.255.255", "benchmarking"}, {"2001:2::1", "benchmarking"},
		// Proves SPEC §11 ("Proposed for phase P"): IETF protocol assignments, both families (D-12.5).
		{"192.0.0.1", "protocol"}, {"2001:1::1", "protocol"},
		// Proves SPEC §11 ("Proposed for phase P"): NAT64, both prefixes (D-12.5).
		{"64:ff9b::7f00:1", "nat64"}, {"64:ff9b::808:808", "nat64"}, {"64:ff9b:1::1", "nat64"},
		// Proves SPEC §11 ("Proposed for phase P"): 6to4, and its relays' IPv4 anycast (D-12.5).
		{"2002:7f00:1::1", "6to4"}, {"2002:808:808::1", "6to4"}, {"192.88.99.1", "6to4"},
		// Proves SPEC §11 ("Proposed for phase P"): Teredo 2001::/32 (D-12.5).
		{"2001::1", "teredo"}, {"2001:0:4136:e378:8000:63bf:3fff:fdd2", "teredo"},
		// Proves SPEC §11 ("Proposed for phase P"): IPv4-mapped IPv6 is refused whatever IPv4 address it holds, public or not (D-12.5).
		{"::ffff:127.0.0.1", "mapped"}, {"::ffff:10.0.0.1", "mapped"}, {"::ffff:8.8.8.8", "mapped"}, {"::ffff:198.51.100.7", "mapped"},
		// Proves SPEC §11 ("Proposed for phase P"): the discard prefix and IPv6 outside global unicast (D-12.5).
		{"100::1", "discard"}, {"::2", "reserved"}, {"4000::1", "reserved"}, {"::127.0.0.1", "reserved"},
		// Proves SPEC §11 ("Proposed for phase P"): red's own addresses are refused, though public, both families (D-12.5).
		{"8.8.4.4", "own"}, {"2a00:1450::4", "own"},
		// Proves SPEC §11 ("Proposed for phase P"): an own address in a refused range is refused all the same (D-12.5).
		{"198.51.100.7", "own"},
	}
	for _, c := range cases {
		if got := relayAddress(netip.MustParseAddr(c.addr), own); got != c.want {
			t.Errorf("%s: %q, want %q", c.addr, got, c.want)
		}
	}
	// Proves SPEC §11 ("Proposed for phase P"): an address that is not valid is refused (D-12.5).
	if relayAddress(netip.Addr{}, nil) == "" {
		t.Error("the zero address was admitted")
	}
}
