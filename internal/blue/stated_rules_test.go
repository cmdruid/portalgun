package blue

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §11: with nothing configured, blue's TLS handshake takes 15 s, its request headers 15 s and at most 64 kB, an idle connection 2 min, the wait for a service 120 s, and the slowest body accepted is 1 kB a second over 30 s.
// Proves SPEC §11: the limits the reviews added are 100 streams on an HTTP/2 connection, a 30 s write stall, 1000 requests in flight, and 5 s for a challenge handshake.
// Proves SPEC §6 ("Proposed for phase K"): [K-38] at most 250 requests by key at once for one name.
func TestDefaultsAreTheTable(t *testing.T) {
	got := Config{}.limits()
	want := limits{
		handshake: 15 * time.Second, header: 15 * time.Second, idle: 2 * time.Minute,
		maxHeaderBytes: 64 << 10, serviceWait: 120 * time.Second,
		bodyRate: 1000, bodyWindow: 30 * time.Second,
		challengeHandshake: 5 * time.Second, maxStreams: 100,
		writeStall: 30 * time.Second, pingTimeout: 15 * time.Second, maxRequests: 1000,
		confirmAfter: time.Second, maxKeyRequests: 250,
	}
	if got != want {
		t.Errorf("defaults\n got %+v\nwant %+v", got, want)
	}
}

// Proves SPEC §11: TLS toward browsers is version 1.2 or later.
func TestTLSVersionFloor(t *testing.T) {
	f := startFixture(t, fixtureOpts{})
	svc := okService(t)
	f.sendGrant(static("app.example.test", grant.AccessOpen, servicePort(t, svc)))
	f.waitServing("app.example.test")
	dial := func(min, max uint16) (*tls.Conn, error) {
		ctx := ctxWithin(t)
		c, err := f.red.Open(ctx, browserAddr)
		if err != nil {
			t.Fatal(err)
		}
		tc := tls.Client(c, &tls.Config{ServerName: "app.example.test", RootCAs: f.roots, MinVersion: min, MaxVersion: max})
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, err
		}
		return tc, nil
	}
	if tc, err := dial(tls.VersionTLS10, tls.VersionTLS11); err == nil {
		tc.Close()
		t.Fatalf("a client offering only TLS 1.1 completed a handshake")
	}
	tc, err := dial(tls.VersionTLS12, tls.VersionTLS12)
	if err != nil {
		t.Fatalf("a client offering TLS 1.2: %v", err)
	}
	if v := tc.ConnectionState().Version; v != tls.VersionTLS12 {
		t.Errorf("version %x", v)
	}
	tc.Close()
}

// Proves SPEC §5 "Certificates": a certificate is asked for when a name is granted, before any visitor, and never because a visitor arrived.
func TestCertificateAskedAtTheGrantNotTheVisitor(t *testing.T) {
	f := startFixture(t, fixtureOpts{})
	granted := nameSub(t, "app.example.test")
	svc := okService(t)
	f.sendGrant(static("app.example.test", grant.AccessOpen, servicePort(t, svc)))
	// Asked for at the grant: no visitor has come yet.
	testutil.Eventually(t, within, "the granted name is asked for", func() bool {
		f.fake.mu.Lock()
		defer f.fake.mu.Unlock()
		return f.fake.kept[granted]
	})
	if issued, _ := f.fake.counts(); issued != 1 {
		t.Fatalf("%d certificates issued at the grant; want 1", issued)
	}
	f.waitServing("app.example.test")

	snapshot := func() (map[certSubject]bool, map[certSubject]certAttempts, int) {
		f.fake.mu.Lock()
		defer f.fake.mu.Unlock()
		kept, tried := map[certSubject]bool{}, map[certSubject]certAttempts{}
		for k, v := range f.fake.kept {
			kept[k] = v
		}
		for k, v := range f.fake.tried {
			tried[k] = v
		}
		return kept, tried, f.fake.issued
	}
	keptBefore, triedBefore, issuedBefore := snapshot()

	// Visitors for names the grant does not hold, however many.
	for i := 0; i < 20; i++ {
		for _, sni := range []string{"nope.example.test", "other.example.test", "app.example.test.evil.test"} {
			if tc, err := f.dialTLS(ctxWithin(t), sni); err == nil {
				tc.Close()
				t.Fatalf("%s completed a handshake", sni)
			}
		}
	}
	// A visitor for the granted name changes nothing either.
	tc, err := f.dialTLS(ctxWithin(t), "app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	tc.Close()

	keptAfter, triedAfter, issuedAfter := snapshot()
	if len(keptAfter) != len(keptBefore) || len(triedAfter) != len(triedBefore) || issuedAfter != issuedBefore {
		t.Fatalf("visitors changed what the certificate source holds: kept %v -> %v, tried %v -> %v, issued %d -> %d",
			keptBefore, keptAfter, triedBefore, triedAfter, issuedBefore, issuedAfter)
	}
	for n := range keptAfter {
		if n != granted {
			t.Errorf("the certificate source was asked to keep %s", n)
		}
	}
	for n := range triedAfter {
		if n != granted {
			t.Errorf("an attempt was made for %s", n)
		}
	}
}
