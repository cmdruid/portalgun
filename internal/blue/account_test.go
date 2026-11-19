package blue

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §5: blue registers no account of its own making; the account is the one set up. Without the account key there is no certificate source, so the library has no occasion to register one under an email it finds for itself.
func TestNoCertificateSourceWithoutAccountKey(t *testing.T) {
	dir := newState(t)
	if _, err := Init(dir); err != nil {
		t.Fatal(err)
	}
	b, err := New(Config{
		State: dir, TunnelAddr: testTunnel + ":443", TunnelName: mustName(t, testTunnel), AdminKey: newAdmin(t).Public(),
		Authority: Authority{DirectoryURL: "https://127.0.0.1:1/dir", Profile: "shortlived"},
		Clock:     testutil.NewClock(time.Now()), Log: slog.New(&recorder{}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newMagic(b.impl); !errors.Is(err, errNoAccountKey) {
		t.Fatalf("newMagic without an account key: %v, want errNoAccountKey", err)
	}
}

// Proves SPEC §5: blue registers no account of its own making; the account is the one set up. Each issuer is given the account's key, so the library only looks the account up, and none carries an email or a function that makes accounts.
func TestIssuersAreGivenTheAccountKey(t *testing.T) {
	r := newMagicRig(t)
	want := string(r.p.keys.accountPEM)
	if want == "" {
		t.Fatal("the rig has no account key")
	}
	for name, cfg := range map[string]*certmagic.Config{"tls-alpn": r.m.cfg, "dns": r.m.dnsCfg} {
		if len(cfg.Issuers) != 1 {
			t.Fatalf("%s: %d issuers, want 1", name, len(cfg.Issuers))
		}
		iss, ok := cfg.Issuers[0].(*certmagic.ACMEIssuer)
		if !ok {
			t.Fatalf("%s: issuer is not the library's ACME issuer", name)
		}
		if iss.AccountKeyPEM != want {
			t.Errorf("%s issuer: account key is not the account's", name)
		}
		if iss.Email != "" || iss.NewAccountFunc != nil || iss.ExternalAccount != nil {
			t.Errorf("%s issuer: email %q, account function set %v, external account set %v; want none", name, iss.Email, iss.NewAccountFunc != nil, iss.ExternalAccount != nil)
		}
	}
}
