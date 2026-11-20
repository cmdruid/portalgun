package blue

import (
	"context"
	"crypto/x509"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// authorityFixture starts the test authority with a public port whose
// connections are relayed into the tunnel, as red would, and blue against
// it with config, asking for profile.
func authorityFixture(t *testing.T, profile string, config func(*Config)) *fixture {
	t.Helper()
	dns, err := testutil.StartDNS()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Stop() })
	public, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { public.Close() })
	// The authority through the gateway's relay ("Proposed for phase P",
	// D-12), as run reaches it.
	pebble, rel, runA, setupA := relayedPebble(t, public.Addr().(*net.TCPAddr).Port, dns.Addr)
	runA.Profile, setupA.Profile = profile, profile
	f := startFixture(t, fixtureOpts{opened: true, authority: &runA, setupAuthority: &setupA, relay: rel, config: config})
	if f.roots, err = pebble.IssuerRoots(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("blue's log:\n%s", strings.Join(f.log.all(), "\n"))
		}
	})
	var relays sync.WaitGroup
	// Cleanups run last first: the relays end before blue's fixture does.
	t.Cleanup(func() { public.Close(); relays.Wait() })
	go func() {
		for {
			c, err := public.Accept()
			if err != nil {
				return
			}
			relays.Add(1)
			go func() {
				defer relays.Done()
				relay(f, c)
			}()
		}
	}()
	return f
}

// servedLeaf completes a handshake for name as a browser would and returns
// the certificate blue served.
func servedLeaf(t *testing.T, f *fixture, name string) *x509.Certificate {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	tc, err := f.dialTLS(ctx, name)
	if err != nil {
		t.Fatalf("handshake for %s: %v", name, err)
	}
	defer tc.Close()
	return tc.ConnectionState().PeerCertificates[0]
}

// Proves SPEC §5: a certificate is renewed when the authority's renewal
// information says so, and otherwise when half of its lifetime remains, well
// before it expires, the library looking as often as configured; the renewed
// certificate replaces the old one: it is served to a fresh handshake, and
// reported, from then on.
//
// It takes real time: the library reckons a certificate's age by the
// machine's clock. The test authority's "brief" profile issues certificates
// that live 45 seconds.
func TestRenewalReplacesCertificate(t *testing.T) {
	const name = "renew.example.test"
	f := authorityFixture(t, "brief", func(c *Config) {
		c.CertCheckEvery = time.Second
		c.ReportSoon, c.ReportEvery = 50*time.Millisecond, time.Hour
	})
	svc := okService(t)
	f.sendGrant(static(name, grant.AccessOpen, servicePort(t, svc)))
	testutil.Eventually(t, 25*time.Second, "certificate obtained", func() bool { return f.servingIs(name) })
	first := servedLeaf(t, f, name)
	if life := first.NotAfter.Sub(first.NotBefore); life < 40*time.Second || life > 50*time.Second {
		t.Fatalf("certificate lifetime %v; want the brief profile's 45 seconds", life)
	}
	f.waitReport("a report with the first certificate", func(r *grant.Report) bool {
		c, ok := certFor(r, name)
		return ok && c.NotAfter == first.NotAfter.Unix()
	})

	// The gateway's limits (4 relays open, 64 an hour for a machine) are
	// to be kept: the relay's connections for an order and a renewal are
	// counted.
	ordered, _ := f.relay.counts()
	m := currentMagic(t, f)
	n := nameSub(t, name)
	testutil.Eventually(t, time.Minute, "a renewed certificate in hand", func() bool {
		exp, ok := m.expiry(n)
		return ok && exp.After(first.NotAfter)
	})
	seen := time.Now()
	t.Logf("renewal taken up %v after the first certificate's NotBefore, %v before its NotAfter",
		seen.Sub(first.NotBefore).Round(time.Second), first.NotAfter.Sub(seen).Round(time.Second))
	// The authority's renewal window for a 45-second certificate spans
	// nearly all of its life, and the library renews at a random time in it
	// or at half-life, whichever is first: anywhere from a second to about
	// 25 seconds after issuance. Ten seconds before expiry is well before
	// the library's emergency rule (five checks before expiry) would act.
	if left := first.NotAfter.Sub(seen); left < 10*time.Second {
		t.Fatalf("the certificate was renewed only %v before it expired", left)
	}

	second := servedLeaf(t, f, name)
	if second.SerialNumber.Cmp(first.SerialNumber) == 0 || !second.NotAfter.After(first.NotAfter) {
		t.Fatalf("a fresh handshake was served serial %v until %v; the first was %v until %v",
			second.SerialNumber, second.NotAfter, first.SerialNumber, first.NotAfter)
	}
	f.waitReport("a report with the renewed certificate", func(r *grant.Report) bool {
		c, ok := certFor(r, name)
		return ok && c.NotAfter >= second.NotAfter.Unix() && c.Failures == 0
	})
	if f.log.count("certificate renewed") == 0 {
		t.Fatal("blue did not log the renewal")
	}
	renewed, _ := f.relay.counts()
	t.Logf("relay connections: %d for the first order, %d more for the renewal", ordered, renewed-ordered)
	if ordered > 4 || renewed-ordered > 4 {
		t.Fatalf("relay connections: %d for an order, %d for a renewal; want at most 4 each", ordered, renewed-ordered)
	}
}

// Proves SPEC §5: a name whose only certificate has expired by blue's time is
// not served: the handshake is refused, and the report shows no expiry but
// keeps its failed attempts.
func TestExpiredCertificateNotServed(t *testing.T) {
	const name = "old.example.test"
	clk := testutil.NewClock(time.Now())
	// An authority that cannot be reached: every attempt fails.
	f := startFixture(t, fixtureOpts{
		authority: &Authority{DirectoryURL: "https://127.0.0.1:1/dir", Profile: "shortlived"},
		config: func(c *Config) {
			c.Clock = clk
			c.ReportSoon, c.ReportEvery = 50*time.Millisecond, 100*time.Millisecond
		},
	})
	svc := okService(t)
	f.sendGrant(static(name, grant.AccessOpen, servicePort(t, svc)))
	f.waitReport("a failed attempt", func(r *grant.Report) bool {
		c, ok := certFor(r, name)
		return ok && c.Failures >= 1 && c.LastError != ""
	})

	// A certificate valid for an hour is in hand, as one obtained earlier
	// would be.
	m := currentMagic(t, f)
	c, err := f.ca.issueFor(name, f.blue.impl.keys.cert, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.cfg.CacheUnmanagedTLSCertificate(context.Background(), *c, nil); err != nil {
		t.Fatal(err)
	}
	f.waitServing(name)
	if leaf := servedLeaf(t, f, name); leaf.SerialNumber.Cmp(c.Leaf.SerialNumber) != 0 {
		t.Fatal("not the certificate in hand")
	}

	// Two hours later by blue's clock it has expired.
	clk.Advance(2 * time.Hour)
	f.waitServing()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if tc, err := f.dialTLS(ctx, name); err == nil {
		tc.Close()
		t.Fatal("an expired certificate was served")
	} else if !isRemoteRefusal(err) {
		t.Fatalf("handshake: %v; want blue to refuse it", err)
	}
	r := f.waitReport("a report without the expired certificate", func(r *grant.Report) bool {
		c, ok := certFor(r, name)
		return ok && c.NotAfter == 0 && r.Time >= clk.Now().Unix()
	})
	got, _ := certFor(r, name)
	if got.Failures < 1 || got.LastError == "" || got.LastAttempt == 0 {
		t.Fatalf("report %+v; want its failed attempts kept", got)
	}
}
