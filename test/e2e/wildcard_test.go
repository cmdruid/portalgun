package e2e

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// blueLog is blue's log as a test sees it: each record's message, and red's
// DNS counts at the moment it was logged, so that the order of what blue did
// and what red's responder was asked can be read afterwards.
type blueLog struct {
	red  atomic.Pointer[red.Red]
	mu   sync.Mutex
	recs []blueRecord
}

type blueRecord struct {
	msg string
	// name is the record's "name" attribute, if it has one.
	name   string
	counts red.DNSCounts
}

func (l *blueLog) Enabled(context.Context, slog.Level) bool { return true }
func (l *blueLog) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *blueLog) WithGroup(string) slog.Handler            { return l }
func (l *blueLog) Handle(_ context.Context, r slog.Record) error {
	var c red.DNSCounts
	if rd := l.red.Load(); rd != nil {
		c = rd.DNSCounts()
	}
	var name string
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "name" {
			name = a.Value.String()
			return false
		}
		return true
	})
	l.mu.Lock()
	l.recs = append(l.recs, blueRecord{msg: r.Message, name: name, counts: c})
	l.mu.Unlock()
	return nil
}

// records returns the records whose message is msg, in order.
func (l *blueLog) records(msg string) []blueRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []blueRecord
	for _, r := range l.recs {
		if r.msg == msg {
			out = append(out, r)
		}
	}
	return out
}

// wildcardGrant returns the envelope of a grant for the world's portal that
// holds its static name, the wildcard label and the fixed name of mode open
// under it, both names leading to the world's service.
func (w *world) wildcardGrant(serial, signedAt, expires int64, label, fixed string) []byte {
	w.t.Helper()
	port := w.service.Listener.Addr().(*net.TCPAddr).Port
	es := []grant.Entry{
		{Kind: grant.KindStatic, Name: w.name, Access: grant.AccessOpen, Port: port},
		{Kind: grant.KindFixed, Name: fixed, Access: grant.AccessOpen, Port: port},
	}
	slices.SortFunc(es, func(a, b grant.Entry) int { return strings.Compare(a.Name, b.Name) })
	g := &grant.Grant{Format: grant.Format, Portal: "private",
		PortalKey: w.keys.Portal.String(), Tunnel: tunnelName, Serial: serial, Signed: signedAt, Expires: expires,
		CredentialsUntil: grant.CredentialsUntil(signedAt, expires), Wildcard: label, Authorities: testAuthorities(), Entries: es}
	payload, err := g.Marshal()
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := signed.Seal(signed.Grant, payload, w.admin)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

// startWildcardWorld starts a world for the static name, with red's DNS
// listener on a loopback port of its own, and blue logging to lg and
// changed by blueCfg; then it pushes a grant that adds the wildcard label
// and the fixed name. The resolver the authority asks forwards the
// wildcard's challenge name to forwardTo (red's DNS address if empty), until
// the function returned is called or the test ends.
func startWildcardWorld(t *testing.T, static, label, fixed, forwardTo string, lg *blueLog, blueCfg func(*blue.Config)) (*world, func()) {
	t.Helper()
	port, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", port)
	if forwardTo == "" {
		forwardTo = dnsAddr
	}
	// Registered before any grant names the wildcard, so that the
	// authority's first question already reaches red.
	remove := resolver.ForwardTXT("_acme-challenge."+label+".example.test", forwardTo)
	t.Cleanup(remove)
	w := startWorld(t, static,
		withRedConfig(func(c *red.Config) { c.DNSAddr = dnsAddr }),
		withBlueConfig(func(c *blue.Config) {
			c.Log = slog.New(lg)
			if blueCfg != nil {
				blueCfg(c)
			}
		}))
	lg.red.Store(w.red)
	now := w.adminNow()
	w.push(w.wildcardGrant(now+1, now, now+30*24*3600, label, fixed))
	testutil.Eventually(t, 10*time.Second, "red's DNS listener open on its address", func() bool { return w.red.DNSAddr() == dnsAddr })
	return w, remove
}

// servedLeafFor completes a handshake for name through red and returns the
// names of the certificate blue served.
func (w *world) servedLeafFor(name string) ([]string, error) {
	roots, err := authority.IssuerRoots()
	if err != nil {
		return nil, err
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", tlsPort),
		&tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0].DNSNames, nil
}

// askResolver puts a TXT question for name to the resolver the authority
// uses.
func askResolver(t *testing.T, name string) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeTXT)
	in, _, err := (&dns.Client{Net: "tcp", Timeout: 5 * time.Second}).Exchange(q, resolver.Addr)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// validationAccounts reads the test authority's log and returns, for each of
// the identifiers asked about, the account of each validation task it took
// for that identifier, in order, as the authority's log names it.
func validationAccounts(log string, ids ...string) map[string][]string {
	out := map[string][]string{}
	for _, l := range strings.Split(log, "\n") {
		if !strings.Contains(l, "Pulled a task from the Tasks queue") {
			continue
		}
		for _, id := range ids {
			if !strings.Contains(l, `Value:"`+id+`"`) {
				continue
			}
			_, acct, ok := strings.Cut(l, "Account:(*core.Account)(")
			if !ok {
				continue
			}
			acct, _, _ = strings.Cut(acct, ")")
			out[id] = append(out[id], acct)
		}
	}
	return out
}

// expiries returns when the certificates in hand for the static name and
// the wildcard expire, as `portal-blue portals` would show them.
func expiries(o blue.Overview, static string) (staticExp, wildExp int64) {
	for _, n := range o.Names {
		if n.Name == static {
			staticExp = n.CertificateExpires
		}
	}
	if o.Wildcard != nil {
		wildExp = o.Wildcard.CertificateExpires
	}
	return staticExp, wildExp
}

// Proves SPEC §5: a wildcard grant is served with one certificate, "*.<label>.<zone>", obtained by DNS through red's responder with the value sent up the tunnel, and a fixed name under it reaches its service; blue asks the authority to look only after red confirmed the value; red's resolver path only forwards; a static name on the same portal still gets its own certificate by its own challenge; and a forced renewal of each goes by the same challenge as its first issue.
func TestWildcardEndToEnd(t *testing.T) {
	const (
		static    = "site.example.test"
		label     = "apps"
		wildBase  = label + ".example.test"
		fixed     = "web." + wildBase
		challenge = "_acme-challenge." + wildBase
	)
	began := time.Now()
	// Only what the shared authority logs from now on is about this test.
	logStart := len(authority.Log())
	lg := &blueLog{}
	// Certificates that live 45 seconds, and a library that looks every
	// second: each is renewed within the test, which is how the lifetime
	// tests force a renewal (internal/blue TestRenewalReplacesCertificate).
	w, removeForward := startWildcardWorld(t, static, label, fixed, "", lg, func(c *blue.Config) {
		c.Authority.Profile = "brief"
		c.CertCheckEvery = time.Second
	})
	defer func() {
		if t.Failed() {
			t.Logf("authority log:\n%s", authority.Log())
		}
	}()

	// a. The wildcard's certificate is obtained, and a request through the
	// fixed name reaches the service.
	testutil.Eventually(t, 60*time.Second, "blue to serve the static and the fixed name", func() bool {
		s := w.blue.Serving()
		return slices.Contains(s, mustName(t, static)) && slices.Contains(s, mustName(t, fixed))
	})
	t.Logf("both certificates in hand %v after the world started", time.Since(began).Round(100*time.Millisecond))
	client := w.browser()
	defer client.CloseIdleConnections()
	resp, err := client.Get("https://" + fixed + "/through-the-wildcard")
	if err != nil {
		t.Fatalf("request through the fixed name: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "service saw GET /through-the-wildcard host="+fixed+" body=" {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
	select {
	case r := <-w.seen:
		if r.Host != fixed {
			t.Errorf("the service saw host %q", r.Host)
		}
	default:
		t.Error("the service saw no request")
	}
	// Proves SPEC §5: the fixed name is served with the wildcard's certificate, which names "*.<label>.<zone>" alone.
	if got := resp.TLS.PeerCertificates[0].DNSNames; !slices.Equal(got, []string{"*." + wildBase}) {
		t.Errorf("the fixed name was served a certificate for %v", got)
	}
	// Proves SPEC §5: a request whose host is another entry's name, on the fixed name's connection, gets 421.
	req, _ := http.NewRequest("GET", "https://"+fixed+"/", nil)
	req.Host = static
	if resp, err := client.Do(req); err != nil {
		t.Errorf("request with another entry's host: %v", err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("got %d, want 421", resp.StatusCode)
		}
	}
	// Proves SPEC §5: a name under the wildcard that is not provisioned is not served.
	if _, err := w.servedLeafFor("nobody." + wildBase); err == nil {
		t.Error("a name under the wildcard that is not provisioned completed a handshake")
	}

	// b. Red answered the authority's questions.
	counts := w.red.DNSCounts()
	t.Logf("red's DNS counts after the first issue: answered %d, refused %d", counts.Answered, counts.Refused)
	if counts.Answered == 0 {
		t.Error("red answered no DNS question")
	}

	// c. The static name's certificate is its own, obtained by its own
	// challenge: red was asked about no other name, and the resolver, which
	// holds no TXT record and forwards only the wildcard's challenge name,
	// could not have answered a DNS challenge for it; HTTP is disabled, so
	// TLS-ALPN through the tunnel is what validated it.
	if got, err := w.servedLeafFor(static); err != nil || !slices.Equal(got, []string{static}) {
		t.Errorf("the static name was served %v (%v)", got, err)
	}
	if counts.Refused != 0 {
		t.Errorf("red refused %d DNS questions: something asked it about another name", counts.Refused)
	}

	// d. No validation was asked before red confirmed: when blue had red's
	// confirmation of the first value, red had been asked nothing.
	confirmed := lg.records("challenge confirmed by red")
	sent := lg.records("challenge sent to red")
	if len(confirmed) == 0 || len(sent) == 0 {
		t.Fatalf("blue logged %d challenges sent and %d confirmed", len(sent), len(confirmed))
	}
	t.Logf("first challenge: sent with red's answers at %d, confirmed with red's answers at %d", sent[0].counts.Answered, confirmed[0].counts.Answered)
	if confirmed[0].counts.Answered != 0 || confirmed[0].counts.Refused != 0 {
		t.Errorf("red had answered %d questions before blue had its confirmation", confirmed[0].counts.Answered)
	}

	// g. A forced renewal of each: the 45-second certificates are renewed
	// by the library's maintenance, the wildcard by DNS through red again,
	// the static name by its own challenge.
	firstStatic, firstWild := expiries(w.blue.Overview(), static)
	answeredBefore, confirmedBefore := w.red.DNSCounts().Answered, len(lg.records("challenge confirmed by red"))
	renewStart := time.Now()
	// The test authority (Pebble) reuses a name's valid authorization on
	// about 1 order in 100 even when told never to (it takes the order
	// when rand.Intn(100) > 0 is false), and a renewal that reuses one
	// has no challenge. So a renewal is waited for that went by a
	// challenge: a certificate renewed, red answering the authority again,
	// and a second validation of each name in the authority's log. A
	// renewal that reuses an authorization is followed by another within
	// the 45-second lives.
	testutil.Eventually(t, 90*time.Second, "both certificates renewed, each by its own challenge", func() bool {
		s, wd := expiries(w.blue.Overview(), static)
		if s <= firstStatic || wd <= firstWild {
			return false
		}
		if w.red.DNSCounts().Answered <= answeredBefore || len(lg.records("challenge confirmed by red")) <= confirmedBefore {
			return false
		}
		accounts := validationAccounts(authority.Log()[logStart:], static, wildBase)
		return len(accounts[static]) >= 2 && len(accounts[wildBase]) >= 2
	})
	t.Logf("both renewed %v after the first were in hand", time.Since(renewStart).Round(100*time.Millisecond))
	after := w.red.DNSCounts()
	confirmedAfter := len(lg.records("challenge confirmed by red"))
	t.Logf("renewal: red's answers %d -> %d, refused %d; confirmations %d -> %d", answeredBefore, after.Answered, after.Refused, confirmedBefore, confirmedAfter)
	if after.Answered <= answeredBefore || confirmedAfter <= confirmedBefore {
		t.Error("the wildcard was renewed without a DNS answer from red")
	}
	if after.Refused != 0 {
		t.Errorf("red refused %d questions", after.Refused)
	}
	o := w.blue.Overview()
	if o.Wildcard == nil || o.Wildcard.Failures != 0 || o.Wildcard.LastError != "" {
		t.Errorf("wildcard state after renewal %+v", o.Wildcard)
	}
	if got, err := w.servedLeafFor(static); err != nil || !slices.Equal(got, []string{static}) {
		t.Errorf("after renewal the static name was served %v (%v)", got, err)
	}

	// Proves SPEC §5: one account obtains both kinds of certificate: every validation the authority made for either name was for the same account.
	accounts := validationAccounts(authority.Log()[logStart:], static, wildBase)
	t.Logf("validations by the authority: %d for the static name, %d for the wildcard; accounts %v",
		len(accounts[static]), len(accounts[wildBase]), slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(accounts[static]), accounts[wildBase]...)))))
	if len(accounts[static]) < 2 || len(accounts[wildBase]) < 2 {
		t.Errorf("the authority's log shows %d validations for the static name and %d for the wildcard; want an issue and a renewal of each", len(accounts[static]), len(accounts[wildBase]))
	}
	for _, a := range append(slices.Clone(accounts[static]), accounts[wildBase]...) {
		if a != accounts[static][0] {
			t.Errorf("validations for more than one account: %v", accounts)
			break
		}
	}

	// b, end. The resolver holds no TXT record of its own: while the
	// challenge name is registered its question goes to red; once the
	// registration is removed it is answered with nothing, and red is not
	// asked; nor is any other challenge name answered.
	before := w.red.DNSCounts().Answered
	if in := askResolver(t, challenge); in.Rcode != dns.RcodeSuccess {
		t.Errorf("the resolver answered the registered name with %s", dns.RcodeToString[in.Rcode])
	}
	if got := w.red.DNSCounts().Answered; got <= before {
		t.Errorf("red's answers stayed at %d on a forwarded question", got)
	}
	// With red stopped, a question still forwarded would fail (SERVFAIL);
	// with the registration removed the resolver answers it itself, with
	// nothing.
	client.CloseIdleConnections()
	w.stop()
	removeForward()
	for _, name := range []string{challenge, "_acme-challenge.nobody.example.test", "_acme-challenge." + static} {
		if in := askResolver(t, name); len(in.Answer) != 0 || in.Rcode != dns.RcodeSuccess {
			t.Errorf("the resolver answered %s with %s %v", name, dns.RcodeToString[in.Rcode], in.Answer)
		}
	}
}

// Proves SPEC §5: with red's responder out of the authority's reach, no wildcard certificate is issued: the attempt is counted as failed, by the challenge, and the fixed name under it is not served; the static name on the same portal is.
func TestWildcardResponderUnreachable(t *testing.T) {
	const (
		static = "dim.example.test"
		label  = "dark"
		fixed  = "web." + label + ".example.test"
	)
	// The challenge name is forwarded to a port where nothing listens.
	port, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	lg := &blueLog{}
	w, _ := startWildcardWorld(t, static, label, fixed, fmt.Sprintf("127.0.0.1:%d", port), lg, nil)
	defer func() {
		if t.Failed() {
			t.Logf("authority log:\n%s", authority.Log())
		}
	}()
	testutil.Eventually(t, 60*time.Second, "the wildcard's first attempt failed", func() bool {
		o := w.blue.Overview()
		return o.Wildcard != nil && o.Wildcard.Failures >= 1
	})
	o := w.blue.Overview()
	t.Logf("wildcard state: %+v", *o.Wildcard)
	if o.Wildcard.LastError != "the challenge failed" || o.Wildcard.CertificateExpires != 0 || o.Wildcard.LastAttempt == 0 {
		t.Errorf("wildcard state %+v; want a failed challenge and no certificate", *o.Wildcard)
	}
	// Red held the value and confirmed it: it is the authority's question
	// that could not reach it.
	if n := len(lg.records("challenge confirmed by red")); n == 0 {
		t.Error("red did not confirm the value")
	}
	if c := w.red.DNSCounts(); c.Answered != 0 || c.Refused != 0 {
		t.Errorf("red was asked %d questions", c.Answered+c.Refused)
	}
	testutil.Eventually(t, 60*time.Second, "blue to serve the static name", func() bool {
		return slices.Contains(w.blue.Serving(), mustName(t, static))
	})
	if slices.Contains(w.blue.Serving(), mustName(t, fixed)) {
		t.Fatal("the fixed name is served without a wildcard certificate")
	}
	if names, err := w.servedLeafFor(fixed); err == nil {
		t.Fatalf("a handshake for the fixed name completed, with a certificate for %v", names)
	}
	for _, n := range o.Names {
		if n.Name == fixed && (!n.Served || n.CertificateExpires != 0) {
			t.Errorf("the fixed name's state %+v", n)
		}
	}
}
