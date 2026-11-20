package blue

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// unlistedFixed is an unlisted name under the wildcard "hive": a grant that names a
// wildcard issuer holds unlisted names only.
const unlistedFixed = "abcdefghijklmnopqrstuvwxyz." + hiveBase

func TestChooseWildcardIssuer(t *testing.T) {
	const first, second = "https://a.example.test/acct/1", "https://b.example.test/acct/2"
	cases := []struct {
		what                 string
		named, first, second string
		want                 issuerChoice
	}{
		// Proves SPEC §6 ("The consumer's certificate"): a grant naming no issuer has the wildcard issued under the machine's first account, as before.
		{"none named", "", first, second, issuerFirst},
		// Proves SPEC §6 ("The consumer's certificate"): a grant naming no issuer has the wildcard issued under the machine's first account, as before.
		{"none named, no second account", "", first, "", issuerFirst},
		// Proves SPEC §6 ("The consumer's certificate"): the second account named is the second authority's.
		{"second named", second, first, second, issuerSecond},
		// Proves SPEC §6 ("The consumer's certificate"): the first account named is the first authority's.
		{"first named", first, first, second, issuerFirst},
		// Proves SPEC §6 ("The consumer's certificate"): the first account named is the first authority's.
		{"first named, no second account", first, first, "", issuerFirst},
		// Proves SPEC §6 ("The consumer's certificate"): an account blue does not hold is no attempt at all.
		{"unknown account", "https://c.example.test/acct/3", first, second, issuerNone},
		// Proves SPEC §6 ("The consumer's certificate"): a second account named when blue holds none is no attempt at all.
		{"second named, none held", second, first, "", issuerNone},
		// Proves SPEC §6 ("The consumer's certificate"): a first account blue cannot read matches nothing named.
		{"first unknown to blue", first, "", second, issuerNone},
	}
	for _, c := range cases {
		if got := chooseWildcardIssuer(c.named, c.first, c.second); got != c.want {
			t.Errorf("%s: %v; want %v", c.what, got, c.want)
		}
	}
}

// issuerRig is blue with both accounts, its certificate source made but its
// jobs played by the test (fakeWork), against two fake authorities.
type issuerRig struct {
	*magicRig
	a, b *fakeAuthority
}

func newIssuerRig(t *testing.T, withSecond bool) *issuerRig {
	t.Helper()
	a := startFakeAuthority(t, firstAddr, false)
	b := startFakeAuthority(t, secondAddr, false)
	b.caa = []string{"fake-ca2.example.test"}
	// The first authority is asked for the profile init chose; the second
	// for its own default.
	a.profiles = map[string]string{"shortlived": "short"}
	dir := newState(t)
	if _, err := Setup(setupCtx(t), dir, newInvite(t), a.opts()); err != nil {
		t.Fatal(err)
	}
	// Run reaches both authorities through the gateway's relay, by name
	// ("Proposed for phase P", D-12).
	an, aa := a.route()
	bn, ba := b.route()
	relay := startRelay(t, map[string]string{an: aa, bn: ba})
	cfg := Config{Relay: relay.addr(), SendProbe: confinedProbe}
	if withSecond {
		if _, err := SetupWildcard(setupCtx(t), dir, b.wildOpts()); err != nil {
			t.Fatal(err)
		}
		cfg.WildcardAuthority = b.runAuthority()
		cfg.WildcardAuthority.Profile = b.wildOpts().Authority.Profile
	}
	r := &magicRig{t: t, clock: testutil.NewClock(time.Now()), admin: newAdmin(t), log: &recorder{}, ca: newTestCA(t)}
	cfg.State, cfg.TunnelAddr, cfg.TunnelName, cfg.AdminKey = dir, testTunnel+":443", mustName(t, testTunnel), r.admin.Public()
	cfg.Authority = a.runAuthority()
	cfg.Clock, cfg.Log = r.clock, slog.New(r.log)
	cfg.AllowPorts = true
	bl, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.p = bl.impl
	relay.setKey(r.p.pub.Portal)
	if withSecond {
		// Setup reached the second authority by its address, run by its
		// name: the same authority.
		r.p.keys.wildcard.rec.Authority = cfg.WildcardAuthority.DirectoryURL
	}
	r.authorities = []string{an, bn}
	slices.Sort(r.authorities)
	src, err := newMagic(r.p)
	if err != nil {
		t.Fatal(err)
	}
	r.m = src.(*magic)
	r.w = &fakeWork{ctxs: map[string][]context.Context{}, open: map[context.Context]bool{}}
	r.m.jobs.work = r.w.work
	t.Cleanup(r.m.stop)
	r.p.mu.Lock()
	r.p.certs = r.m
	r.p.mu.Unlock()
	return &issuerRig{magicRig: r, a: a, b: b}
}

// sendUnlistedGrant puts in force a grant serving the static name app and the
// unlisted name under the wildcard "hive", naming issuer.
func (r *issuerRig) sendUnlistedGrant(issuer string) {
	r.t.Helper()
	r.grant++
	unlisted := fixedEntry(unlistedFixed, 3000)
	unlisted.Unlisted, unlisted.Access = true, grant.AccessRestricted
	es := []grant.Entry{unlisted, static("app.example.test", grant.AccessOpen, 8080)}
	env := grantFor(r.t, r.admin, r.p.pub.Portal, r.grant, es, func(g *grant.Grant) {
		g.WildcardIssuer = issuer
		g.Authorities = r.authorities
	})
	if !r.p.applyGrant(env, r.m) {
		r.t.Fatal("grant not accepted")
	}
}

// manageFor runs one real job of s until the authority has seen an order or
// a moment has passed, and returns when it has ended.
func (r *issuerRig) manageFor(s certSubject, until func() bool) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); r.m.manage(ctx, s) }()
	if until != nil {
		testutil.Eventually(r.t, 15*time.Second, "the order", until)
	}
	cancel()
	<-done
}

// Proves SPEC §6 ("The consumer's certificate"): with the grant naming the second account, the wildcard's order goes to the second authority and the static name's to the first; the configuration that issues it carries the second authority's directory as its only CA, retries included, its account key, the DNS challenge through the tunnel and the machine's certificate key.
func TestWildcardOrderGoesToSecondAuthority(t *testing.T) {
	r := newIssuerRig(t, true)
	r.sendUnlistedGrant(secondAddr)
	wild := wildSub(t, hiveBase)

	iss := r.m.wildCfg.Issuers[0].(*certmagic.ACMEIssuer)
	bURL := r.b.runAuthority().DirectoryURL
	if iss.CA != bURL || iss.TestCA != bURL {
		t.Fatalf("second issuer CA %q TestCA %q", iss.CA, iss.TestCA)
	}
	if iss.AccountKeyPEM != string(r.p.keys.wildcard.pem) || iss.AccountKeyPEM == string(r.p.keys.accountPEM) {
		t.Fatal("the second issuer does not use the second account's key alone")
	}
	if _, ok := iss.DNS01Solver.(challengeSolver); !ok || !iss.DisableTLSALPNChallenge || !iss.DisableHTTPChallenge {
		t.Fatal("the second issuer's only challenge is not DNS through the tunnel")
	}
	if k, _ := r.m.wildCfg.KeySource.(keySource); k.key != r.p.keys.cert {
		t.Fatal("the second issuer does not use the machine's certificate key")
	}
	if r.m.configFor(wild) != r.m.wildCfg || r.m.configFor(nameSubject(mustName(t, "app.example.test"))) != r.m.cfg {
		t.Fatal("the configurations chosen are not the second's for the wildcard and the first's for the static name")
	}

	_, aOrders := r.a.counts()
	r.manageFor(wild, func() bool { _, n := r.b.counts(); return n > 0 })
	if _, n := r.a.counts(); n != aOrders {
		t.Fatal("the wildcard's order reached the first authority")
	}
	_, bOrders := r.b.counts()
	r.manageFor(nameSubject(mustName(t, "app.example.test")), func() bool { _, n := r.a.counts(); return n > aOrders })
	if _, n := r.b.counts(); n != bOrders {
		t.Fatal("the static name's order reached the second authority")
	}
}

// Proves SPEC §6 ("The consumer's certificate"): with no issuer named, the wildcard's order goes to the first authority under the first account, as before, even when blue holds a second account.
func TestWildcardWithoutIssuerStaysFirst(t *testing.T) {
	r := newIssuerRig(t, true)
	r.sendUnlistedGrant("")
	wild := wildSub(t, hiveBase)
	if r.m.configFor(wild) != r.m.dnsCfg {
		t.Fatal("not the first account's configuration")
	}
	r.manageFor(wild, func() bool { _, n := r.a.counts(); return n > 0 })
	if _, n := r.b.counts(); n != 0 {
		t.Fatal("an order reached the second authority")
	}
}

// Proves SPEC §6 ("The consumer's certificate"): a grant naming an account blue does not hold places no order with either authority; the wildcard's certificate records a fixed error and as many failures as raise the alarm at once, and no attempt time; the library's maintenance gets no configuration for it.
func TestWildcardUnknownIssuerNoOrder(t *testing.T) {
	for _, withSecond := range []bool{true, false} {
		r := newIssuerRig(t, withSecond)
		named := "https://fake-ca3.example.test/acct/3"
		if !withSecond {
			// The second account named while blue holds none.
			named = secondAddr
		}
		r.sendUnlistedGrant(named)
		wild := wildSub(t, hiveBase)
		aReq, _ := r.a.counts()
		bReq, _ := r.b.counts()
		r.manageFor(wild, nil)
		if n, _ := r.a.counts(); n != aReq {
			t.Fatal("a request reached the first authority")
		}
		if n, _ := r.b.counts(); n != bReq {
			t.Fatal("a request reached the second authority")
		}
		got := r.m.attempts(wild)
		if got.lastError != certErrNoAccount || got.failures < certificateFailures || !got.last.IsZero() {
			t.Fatalf("attempts %+v", got)
		}
		if !certificateTrouble(0, got.failures, time.Now().Unix()) {
			t.Fatal("the alarm's rule does not hold at once")
		}
		rep := r.p.currentReport()
		found := false
		for _, c := range rep.Certificates {
			if c.Wildcard && c.LastError == certErrNoAccount && c.LastAttempt == 0 {
				found = true
			}
		}
		if !found {
			t.Fatalf("report's certificates %+v", rep.Certificates)
		}
		if _, err := r.m.configForCert(certmagic.Certificate{Names: []string{hiveWild}}); err == nil {
			t.Fatal("maintenance was given a configuration")
		}
		if cfg, err := r.m.configForCert(certmagic.Certificate{Names: []string{"app.example.test"}}); err != nil || cfg != r.m.cfg {
			t.Fatal("the static name lost its configuration")
		}
	}
}

// Proves SPEC §6 ("The consumer's certificate"): a new grant that names another account starts the wildcard's attempts again at once, under that account, with its failures forgotten; one that names the same account starts nothing.
func TestWildcardIssuerChangeRestarts(t *testing.T) {
	r := newIssuerRig(t, true)
	r.sendUnlistedGrant("https://fake-ca3.example.test/acct/3")
	r.waitStarts(hiveWild, 1)
	r.m.noAccount(wildSub(t, hiveBase))
	first := r.w.last(t, hiveWild)

	r.sendUnlistedGrant(secondAddr)
	r.waitStarts(hiveWild, 2)
	if first.Err() == nil {
		t.Fatal("the job under the old choice goes on")
	}
	if got := r.m.attempts(wildSub(t, hiveBase)); got.failures != 0 || got.lastError != "" {
		t.Fatalf("attempts not forgotten: %+v", got)
	}
	if r.m.configFor(wildSub(t, hiveBase)) != r.m.wildCfg {
		t.Fatal("not the second account's configuration")
	}
	r.sendUnlistedGrant(secondAddr)
	if n := r.w.starts(hiveWild); n != 2 {
		t.Fatalf("the same account named again started the job (%d starts)", n)
	}
	r.sendUnlistedGrant("")
	r.waitStarts(hiveWild, 3)
	if r.m.configFor(wildSub(t, hiveBase)) != r.m.dnsCfg {
		t.Fatal("not the first account's configuration")
	}
}

// storeCert writes c for name in the library's storage under cfg's issuer,
// as the library does once it has obtained it.
func storeCert(t *testing.T, cfg *certmagic.Config, name string, c *tls.Certificate) {
	t.Helper()
	ctx := context.Background()
	k := issuerKey(cfg)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})
	keyPEM, err := encodeKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := json.Marshal(certmagic.CertificateResource{SANs: []string{name}, IssuerData: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	for key, v := range map[string][]byte{
		certmagic.StorageKeys.SiteCert(k, name):       certPEM,
		certmagic.StorageKeys.SitePrivateKey(k, name): keyPEM,
		certmagic.StorageKeys.SiteMeta(k, name):       meta,
	} {
		if err := cfg.Storage.Store(ctx, key, v); err != nil {
			t.Fatal(err)
		}
	}
}

// servedSerial is the serial number of the certificate blue serves for s.
func (r *issuerRig) servedSerial(s certSubject) string {
	c, ok := r.m.served(s)
	if !ok {
		return ""
	}
	return c.Leaf.SerialNumber.String()
}

// Proves SPEC §6 ("The consumer's certificate"): the library keeps the two accounts' certificates for the wildcard in two files, one under each authority, and each configuration loads only its own; when the grant names the second account, the first account's certificate is served until the second's is in hand, is never renewed under the first account, and is no longer served once the second's is.
func TestWildcardCertificatesKeptApart(t *testing.T) {
	r := newIssuerRig(t, true)
	wild := wildSub(t, hiveBase)
	ca := newTestCA(t)
	certA, err := ca.issueFor(hiveWild, r.p.keys.cert, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certB, err := ca.issueFor(hiveWild, r.p.keys.cert, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	storeCert(t, r.m.dnsCfg, hiveWild, certA)
	storeCert(t, r.m.wildCfg, hiveWild, certB)
	var crts []string
	_ = filepath.WalkDir(filepath.Join(r.p.cfg.State.Path(), certStorageDir), func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".crt") {
			crts = append(crts, p)
		}
		return nil
	})
	if len(crts) != 2 || filepath.Dir(filepath.Dir(crts[0])) == filepath.Dir(filepath.Dir(crts[1])) {
		t.Fatalf("certificate files %q; want two, under two authorities", crts)
	}
	for _, c := range []struct {
		cfg  *certmagic.Config
		want *tls.Certificate
	}{{r.m.dnsCfg, certA}, {r.m.wildCfg, certB}} {
		got, err := c.cfg.CacheManagedCertificate(context.Background(), hiveWild)
		if err != nil || got.Leaf.SerialNumber.Cmp(c.want.Leaf.SerialNumber) != 0 {
			t.Fatalf("a configuration loaded another's certificate (%v)", err)
		}
	}
	r.cache().RemoveManaged([]certmagic.SubjectIssuer{{Subject: hiveWild}})
	_ = os.RemoveAll(filepath.Dir(crts[0]))
	_ = os.RemoveAll(filepath.Dir(crts[1]))

	// The first account's certificate in hand, the grant names the second:
	// the first's is served while the second is asked for, and maintenance
	// would renew it under the second account only.
	storeCert(t, r.m.dnsCfg, hiveWild, certA)
	r.sendUnlistedGrant(secondAddr)
	r.manageFor(wild, func() bool { _, n := r.b.counts(); return n > 0 })
	if got := r.servedSerial(wild); got != certA.Leaf.SerialNumber.String() {
		t.Fatalf("served %q; want the first account's certificate until the second's is in hand", got)
	}
	if cfg, err := r.m.configForCert(certmagic.Certificate{Names: []string{hiveWild}}); err != nil || cfg != r.m.wildCfg {
		t.Fatal("maintenance would renew the wildcard under the first account")
	}
	if _, n := r.a.counts(); n != 0 {
		t.Fatal("an order reached the first authority")
	}
	// The second's arrives: it alone is served.
	storeCert(t, r.m.wildCfg, hiveWild, certB)
	r.manageFor(wild, nil)
	if got := r.servedSerial(wild); got != certB.Leaf.SerialNumber.String() {
		t.Fatalf("served %q; want the second account's certificate", got)
	}
	for _, c := range r.cache().AllMatchingCertificates(hiveWild) {
		if c.Leaf.SerialNumber.Cmp(certA.Leaf.SerialNumber) == 0 {
			t.Fatal("the first account's certificate is still in the cache")
		}
	}
}

func (r *issuerRig) cache() *certmagic.Cache { return r.m.cache }

// Proves SPEC §6 ("The consumer's certificate"): Run does not start when the second authority it is given is not the one the second account was opened at, or is given without a second account.
func TestRunNeedsTheSecondAuthority(t *testing.T) {
	r := newIssuerRig(t, true)
	p := r.p
	saved := p.cfg.WildcardAuthority
	for _, a := range []Authority{{}, {DirectoryURL: "https://127.0.0.1:1/other"}} {
		p.cfg.WildcardAuthority = a
		if _, err := newMagic(p); !errors.Is(err, errWildcardAuthority) {
			t.Fatalf("%q: %v", a.DirectoryURL, err)
		}
	}
	p.cfg.WildcardAuthority = saved

	r2 := newIssuerRig(t, false)
	r2.p.cfg.WildcardAuthority = saved
	if _, err := newMagic(r2.p); !errors.Is(err, errWildcardAuthority) {
		t.Fatalf("given without a second account: %v", err)
	}
}
