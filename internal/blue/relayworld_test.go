package blue

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// txtResponder answers TXT questions over TCP with the values it is given,
// as the gateway's name server answers the wildcard's challenge.
type txtResponder struct {
	mu     sync.Mutex
	values []string
	addr   string
}

func startTXT(t *testing.T) *txtResponder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &txtResponder{addr: ln.Addr().String()}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		r.mu.Lock()
		for _, v := range r.values {
			for _, qq := range q.Question {
				m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: qq.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 1}, Txt: []string{v}})
			}
		}
		r.mu.Unlock()
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return r
}

func (r *txtResponder) set(v string) {
	r.mu.Lock()
	r.values = append(r.values, v)
	r.mu.Unlock()
}

// Proves SPEC §5 ("Proposed for phase P"): the wildcard's certificate is
// obtained by the DNS challenge, through the tunnel, with every request to
// the authority through the gateway's relay and no other dial (D-12, D-10).
func TestWildcardThroughRelay(t *testing.T) {
	w := startRelayedWorld(t, fixtureOpts{config: fastReports(50*time.Millisecond, time.Hour)})
	f := w.f
	txt := startTXT(t)
	t.Cleanup(w.dns.ForwardTXT("_acme-challenge."+hiveBase, txt.addr))

	svc := okService(t)
	f.sendGrant(fixedEntry(hiveFixed, servicePort(t, svc)))
	m := f.waitChallenge(tunnel.TypeChallenge, 1)
	txt.set(m.Value)
	f.served(m.Value)
	testutil.Eventually(t, 25*time.Second, "the wildcard's certificate obtained", func() bool { return f.servingIs(hiveFixed) })
	leaf := servedLeaf(t, f, hiveFixed)
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != hiveWild {
		t.Fatalf("certificate names %v; want %s", leaf.DNSNames, hiveWild)
	}
	carried, refused := w.relay.counts()
	if carried == 0 || refused != 0 || len(f.dialledOther()) != 0 {
		t.Fatalf("relay carried %d, refused %d; other dials %v", carried, refused, f.dialledOther())
	}
	t.Logf("relay connections for the wildcard's order: %d", carried)
}

// Proves SPEC §5 ("Proposed for phase P"): when the gateway's relay refuses,
// the certificate attempt fails with blue's fixed text "the authority could
// not be reached", never the gateway's words, and nothing is dialled
// directly; once the relay carries again, the attempt started again by the
// existing rule (a new grant) obtains the certificate (D-12).
func TestRelayRefusedFailsAndRecovers(t *testing.T) {
	w := startRelayedWorld(t, fixtureOpts{config: func(c *Config) {
		c.ReportSoon, c.ReportEvery = 50*time.Millisecond, time.Hour
		c.CertRestartEvery = time.Millisecond
	}})
	f := w.f
	w.relay.refuse.Store(true)
	svc := okService(t)
	entry := static("app.example.test", grant.AccessOpen, servicePort(t, svc))
	f.sendGrant(entry)
	start := time.Now()
	failedWith(t, f, certErrUnreachable)
	t.Logf("the first attempt failed after %v", time.Since(start).Round(time.Millisecond))
	if carried, refused := w.relay.counts(); carried != 0 || refused == 0 {
		t.Fatalf("relay carried %d, refused %d", carried, refused)
	}
	if d := f.dialledOther(); len(d) != 0 {
		t.Fatalf("blue dialled %v", d)
	}
	if f.servingIs("app.example.test") {
		t.Fatal("served without a certificate")
	}

	w.relay.refuse.Store(false)
	f.sendGrant(entry)
	testutil.Eventually(t, 25*time.Second, "certificate obtained", func() bool { return f.servingIs("app.example.test") })
}

// Proves SPEC §5 ("Proposed for phase P"): blue started again with a
// stored grant in force, and no grant from red yet, reaches the authority
// through the relay for the hosts that grant lists, and obtains the
// certificate it did not have (D-12, the grant in force's authorities).
func TestRestartStoredGrantThroughRelay(t *testing.T) {
	w := startRelayedWorld(t, fixtureOpts{config: fastReports(50*time.Millisecond, time.Hour)})
	f := w.f
	w.relay.refuse.Store(true)
	svc := okService(t)
	f.sendGrant(static("app.example.test", grant.AccessOpen, servicePort(t, svc)))
	f.waitAccepted()
	failedWith(t, f, certErrUnreachable)
	f.stop()

	w.relay.refuse.Store(false)
	// The same red presents the same statement: one signed again in another
	// second is another object with the same serial, which blue refuses
	// (SPEC §4), and the tunnel would never come up.
	stmt := *f.stmt.Load()
	g := w.start(fixtureOpts{
		state: f.blue.impl.cfg.State, admin: f.admin, redID: f.redID, config: fastReports(50*time.Millisecond, time.Hour),
		statement: func(*fixture) []byte { return stmt },
	})
	testutil.Eventually(t, 25*time.Second, "certificate obtained with the stored grant", func() bool { return g.servingIs("app.example.test") })
	if g.serial != 0 {
		t.Fatal("the test sent the second blue a grant")
	}
}

// Proves SPEC §5 ("Proposed for phase P"): a burst of names at once keeps
// inside the gateway's limits for a machine (4 relays open at once, 64
// opened an hour): the library's connection, kept with its credential,
// carries every order (D-12.6).
func TestRelayBurstWithinLimits(t *testing.T) {
	w := startRelayedWorld(t, fixtureOpts{config: fastReports(50*time.Millisecond, time.Hour)})
	f := w.f
	svc := okService(t)
	port := servicePort(t, svc)
	var es []grant.Entry
	var want []string
	for i := range 8 {
		n := fmt.Sprintf("n%d.example.test", i)
		es = append(es, static(n, grant.AccessOpen, port))
		want = append(want, n)
	}
	f.sendGrant(es...)
	testutil.Eventually(t, 60*time.Second, "every certificate obtained", func() bool { return f.servingIs(want...) })
	carried, _ := w.relay.counts()
	t.Logf("relay connections for %d orders at once: %d, at most %d open at once", len(es), carried, w.relay.most())
	if carried > 4 || w.relay.most() > 4 {
		t.Fatalf("relay connections %d, %d at once; want at most 4", carried, w.relay.most())
	}
}

// failedWith waits until a report shows a failed attempt for app.example.test
// with the fixed text want.
func failedWith(t *testing.T, f *fixture, want string) {
	t.Helper()
	testutil.Eventually(t, within, "a failed attempt", func() bool {
		for _, r := range f.reports() {
			if c, ok := certFor(r, "app.example.test"); ok && c.Failures >= 1 && c.LastError == want {
				return true
			}
		}
		return false
	})
}
