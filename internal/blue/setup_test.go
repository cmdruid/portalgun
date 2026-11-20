package blue

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const testCAA = "ca.example.test"

func newInvite(t testing.TB) *pairing.Invite {
	t.Helper()
	inv := &pairing.Invite{Format: pairing.Format, Tunnel: testTunnel, AdminKey: newAdmin(t).Public().String()}
	if err := inv.Validate(); err != nil {
		t.Fatal(err)
	}
	return inv
}

// startPebble starts the test authority, validating TLS-ALPN challenges at
// tlsPort (any port for tests that obtain no certificate).
func startPebble(t testing.TB, tlsPort int) *testutil.Pebble {
	t.Helper()
	dns, err := testutil.StartDNS()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Stop() })
	p, err := testutil.StartPebble(testutil.PebbleOptions{WorkDir: t.TempDir(), TLSPort: tlsPort, DNSAddr: dns.Addr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("pebble log:\n%s", p.Log())
		}
		p.Stop()
	})
	return p
}

func pebbleOpts(p *testutil.Pebble) SetupOptions {
	return SetupOptions{
		Authority:   Authority{DirectoryURL: p.DirectoryURL, Roots: p.APIRoots, Profile: "shortlived"},
		AgreeTOS:    true,
		CAAIdentity: testCAA,
	}
}

func setupCtx(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// snapshot reads every file under root, by path relative to it.
func snapshot(t testing.TB, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			out[rel+"/"] = ""
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[rel] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameSnapshot(t testing.TB, a, b map[string]string) {
	t.Helper()
	if len(a) != len(b) {
		t.Fatalf("files differ: %d before, %d after", len(a), len(b))
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			t.Fatalf("file %s changed", k)
		}
	}
}

// Proves SPEC §4 "Pairing": init makes the keys, opens the account with the
// authority, and prints a pairing string that holds the machine's key, the
// certificate key's fingerprint, the authority's CAA name and the address
// of an account the authority knows, opened with the account key.
func TestSetupOpensAccount(t *testing.T) {
	p := startPebble(t, 1)
	dir := newState(t)
	pair, err := Setup(setupCtx(t), dir, newInvite(t), pebbleOpts(p))
	if err != nil {
		t.Fatal(err)
	}
	if err := pair.Validate(); err != nil {
		t.Fatalf("pair: %v", err)
	}
	if _, err := pair.Encode(); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if pair.PortalKey != keys.Portal.String() || pair.CertificateKey != keys.CertificateKeyFingerprint {
		t.Fatal("pair does not carry the machine's keys")
	}
	if pair.Authority != testCAA {
		t.Fatalf("authority %q; want the CAA identity given", pair.Authority)
	}
	priv, err := loadPrivate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if priv.account == nil {
		t.Fatal("no account key")
	}
	client := &acme.Client{Directory: p.DirectoryURL, HTTPClient: authorityHTTPClient(p.APIRoots)}
	acct, err := client.GetAccount(setupCtx(t), acme.Account{PrivateKey: priv.account})
	if err != nil {
		t.Fatalf("authority does not know the account key: %v", err)
	}
	if acct.Location != pair.Account || acct.Status != "valid" {
		t.Fatalf("account %q status %q; pair names %q", acct.Location, acct.Status, pair.Account)
	}
	if len(acct.Contact) != 0 {
		t.Fatal("account has a contact address")
	}

	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TunnelName.String() != testTunnel || cfg.DirectoryURL != p.DirectoryURL || cfg.Profile != "shortlived" || cfg.RootsFile != "" {
		t.Fatalf("config %+v", cfg)
	}
}

// Proves SPEC §9 ("Proposed for phase P"): setup records the machine's two
// choices, --allow-ports and --allow-unconfined, in its configuration
// (allow_ports, host_confines, always written) and in the pairing string;
// without either the machine takes sockets only and its host confines it.
// Setup again with another choice refuses as with another invite and
// changes nothing; with the same choices it gives the same string (D-1,
// D-2).
func TestSetupRecordsChoices(t *testing.T) {
	p := startPebble(t, 1)
	for _, c := range []struct {
		name                        string
		allowPorts, allowUnconfined bool
	}{
		{"neither", false, false},
		{"allow ports", true, false},
		{"allow unconfined", false, true},
		{"both", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := newState(t)
			inv := newInvite(t)
			opts := pebbleOpts(p)
			opts.AllowPorts, opts.AllowUnconfined = c.allowPorts, c.allowUnconfined
			pair, err := Setup(setupCtx(t), dir, inv, opts)
			if err != nil {
				t.Fatal(err)
			}
			if pair.AllowPorts != c.allowPorts || pair.HostConfines != !c.allowUnconfined {
				t.Fatalf("pair allow_ports %v host_confines %v", pair.AllowPorts, pair.HostConfines)
			}
			cfg, err := LoadConfig(dir)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.AllowPorts != c.allowPorts || cfg.HostConfines != !c.allowUnconfined {
				t.Fatalf("config %+v", cfg)
			}
			raw, err := dir.Read(configFile, maxConfig)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), `"allow_ports":`) || !strings.Contains(string(raw), `"host_confines":`) {
				t.Fatalf("a choice is not written: %s", raw)
			}
			before := snapshot(t, dir.Path())
			for _, other := range []func(o *SetupOptions){
				func(o *SetupOptions) { o.AllowPorts = !o.AllowPorts },
				func(o *SetupOptions) { o.AllowUnconfined = !o.AllowUnconfined },
			} {
				o := opts
				other(&o)
				if _, err := Setup(setupCtx(t), dir, inv, o); !errors.Is(err, ErrConfigDiffers) {
					t.Fatalf("another choice: %v; want ErrConfigDiffers", err)
				}
			}
			again, err := Setup(setupCtx(t), dir, inv, opts)
			if err != nil {
				t.Fatal(err)
			}
			a, _ := pair.Encode()
			b, _ := again.Encode()
			if a != b {
				t.Fatal("the same choices gave another pairing string")
			}
			sameSnapshot(t, before, snapshot(t, dir.Path()))
		})
	}
}

// Proves SPEC §9 (Proposed, `portal-blue setup`): run again on a directory
// that already has keys, init gives the same pairing string and changes
// nothing; it asks the authority nothing more.
func TestSetupTwiceIsTheSame(t *testing.T) {
	p := startPebble(t, 1)
	dir := newState(t)
	inv := newInvite(t)
	first, err := Setup(setupCtx(t), dir, inv, pebbleOpts(p))
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, dir.Path())
	p.Stop()
	opts := pebbleOpts(p)
	opts.CAAIdentity = "" // the recorded one is used
	second, err := Setup(setupCtx(t), dir, inv, opts)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := first.Encode()
	b, _ := second.Encode()
	if a != b {
		t.Fatal("second Setup gave another pairing string")
	}
	sameSnapshot(t, before, snapshot(t, dir.Path()))
}

// Proves SPEC §9 (Proposed, `portal-blue setup`): given a different invite,
// or another authority, init refuses and changes nothing.
func TestSetupOtherInviteRefused(t *testing.T) {
	p := startPebble(t, 1)
	dir := newState(t)
	inv := newInvite(t)
	if _, err := Setup(setupCtx(t), dir, inv, pebbleOpts(p)); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, dir.Path())

	if _, err := Setup(setupCtx(t), dir, newInvite(t), pebbleOpts(p)); !errors.Is(err, ErrConfigDiffers) {
		t.Fatalf("other invite: %v; want ErrConfigDiffers", err)
	}
	other := *inv
	other.Tunnel = "tunnel.other.example.test"
	if _, err := Setup(setupCtx(t), dir, &other, pebbleOpts(p)); !errors.Is(err, ErrConfigDiffers) {
		t.Fatalf("other tunnel: %v; want ErrConfigDiffers", err)
	}
	opts := pebbleOpts(p)
	opts.Authority.Profile = "default"
	if _, err := Setup(setupCtx(t), dir, inv, opts); !errors.Is(err, ErrConfigDiffers) {
		t.Fatalf("other profile: %v; want ErrConfigDiffers", err)
	}
	opts = pebbleOpts(p)
	opts.CAAIdentity = "other-ca.example.test"
	if _, err := Setup(setupCtx(t), dir, inv, opts); !errors.Is(err, ErrCAAIdentity) {
		t.Fatalf("other CAA identity: %v; want ErrCAAIdentity", err)
	}
	sameSnapshot(t, before, snapshot(t, dir.Path()))
}

// Proves SPEC §4 "Pairing" step 2: opening the account means accepting the
// authority's subscriber agreement, by an explicit flag; without it nothing
// is created.
func TestSetupNeedsAgreement(t *testing.T) {
	dir := newState(t)
	opts := SetupOptions{Authority: Authority{DirectoryURL: "https://127.0.0.1:1/dir", Profile: "shortlived"}, CAAIdentity: testCAA}
	if _, err := Setup(setupCtx(t), dir, newInvite(t), opts); !errors.Is(err, ErrNotAgreed) {
		t.Fatalf("%v; want ErrNotAgreed", err)
	}
	ents, err := os.ReadDir(dir.Path())
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("Setup without agreement created %d entries", len(ents))
	}
}

// Proves SPEC §9 (Proposed, the invite and the pairing string): blue takes
// the authority's CAA name from its directory where it lists one.
func TestSetupCAAIdentityFromDirectory(t *testing.T) {
	p := startPebble(t, 1) // its directory lists pebble.letsencrypt.org
	opts := pebbleOpts(p)
	opts.CAAIdentity = ""
	pair, err := Setup(setupCtx(t), newState(t), newInvite(t), opts)
	if err != nil {
		t.Fatal(err)
	}
	if pair.Authority != "pebble.letsencrypt.org" {
		t.Fatalf("authority %q; want the directory's first CAA identity", pair.Authority)
	}
}

// Proves SPEC §9 (Proposed, the invite and the pairing string): where the
// authority's directory gives no CAA name, blue takes it from
// --caa-identity; with neither it refuses before making anything, and a
// CAA identity that is not a name of two labels or more is refused.
func TestSetupNeedsCAAIdentity(t *testing.T) {
	f := startFakeAuthority(t, "https://fake-ca.example.test/acct/1", false)
	f.caa = nil
	dir := newState(t)
	opts := f.opts()
	if _, err := Setup(setupCtx(t), dir, newInvite(t), opts); !errors.Is(err, ErrNoCAAIdentity) {
		t.Fatalf("%v; want ErrNoCAAIdentity", err)
	}
	if _, err := LoadKeys(dir); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("keys were made: %v", err)
	}
	for _, bad := range []string{"Not A Name!", "single", "CA.example.test"} {
		opts.CAAIdentity = bad
		if _, err := Setup(setupCtx(t), dir, newInvite(t), opts); !errors.Is(err, ErrCAAIdentity) {
			t.Fatalf("%q: %v; want ErrCAAIdentity", bad, err)
		}
	}
	opts.CAAIdentity = testCAA
	pair, err := Setup(setupCtx(t), dir, newInvite(t), opts)
	if err != nil {
		t.Fatal(err)
	}
	if pair.Authority != testCAA {
		t.Fatalf("authority %q; want the one given", pair.Authority)
	}
}

// Proves SPEC §4 "Pairing": the account key is never replaced quietly. With
// an account recorded and its key gone, init and the service refuse; with
// only the account key left, Init makes no new machine keys beside it.
func TestAccountKeyNotReplaced(t *testing.T) {
	p := startPebble(t, 1)
	dir := newState(t)
	inv := newInvite(t)
	if _, err := Setup(setupCtx(t), dir, inv, pebbleOpts(p)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir.Path(), keysDir, accountKeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Setup(setupCtx(t), dir, inv, pebbleOpts(p)); err == nil {
		t.Fatal("Setup went on without the account key")
	}
	if _, err := loadPrivate(dir); err == nil {
		t.Fatal("the service would run without the account key")
	}
	if _, err := os.Stat(filepath.Join(dir.Path(), keysDir, accountKeyFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a new account key was made")
	}

	dir2 := newState(t)
	if _, err := Setup(setupCtx(t), dir2, inv, pebbleOpts(p)); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{portalKeyFile, certKeyFile} {
		if err := os.Remove(filepath.Join(dir2.Path(), keysDir, f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(dir2.Path(), accountFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir2); err == nil {
		t.Fatal("Init made new keys beside an old account key")
	}
}

// Proves SPEC §4 "Pairing": a crash after the authority opened the account
// and before blue recorded it is recovered by running init again, which
// finds the same account (RFC 8555 §7.3.1).
func TestSetupAfterCrashFindsSameAccount(t *testing.T) {
	p := startPebble(t, 1)
	dir := newState(t)
	inv := newInvite(t)
	first, err := Setup(setupCtx(t), dir, inv, pebbleOpts(p))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir.Path(), accountFile)); err != nil {
		t.Fatal(err)
	}
	second, err := Setup(setupCtx(t), dir, inv, pebbleOpts(p))
	if err != nil {
		t.Fatal(err)
	}
	if first.Account != second.Account || first.PortalKey != second.PortalKey {
		t.Fatal("init after a crash gave another account or key")
	}
}

// Proves SPEC §7 and AGENTS.md rule 2: the configuration is read with a
// size limit and strictly; a missing one is reported as such.
func TestLoadConfigStrict(t *testing.T) {
	dir := newState(t)
	if _, err := LoadConfig(dir); !errors.Is(err, ErrNoConfig) {
		t.Fatalf("%v; want ErrNoConfig", err)
	}
	good := configJSON{Format: configFormat, Tunnel: testTunnel, AdminKey: newAdmin(t).Public().String(), Authority: "https://ca.example.test/dir", Profile: "shortlived"}
	b, _ := json.Marshal(good)
	for _, tc := range []struct {
		name string
		data string
	}{
		// Proves SPEC §7: an unknown field is refused.
		{"unknown field", strings.Replace(string(b), `"format":3`, `"format":3,"x":1`, 1)},
		// Proves SPEC §7: something after the object is refused.
		{"trailing", string(b) + "{}"},
		// Proves SPEC §7: an authority that is not https is refused.
		{"http authority", strings.Replace(string(b), "https://", "http://", 1)},
		// Proves SPEC §7: a tunnel name that is not tunnel.<zone> is refused.
		{"bad tunnel", strings.Replace(string(b), testTunnel, "app.example.test", 1)},
		// Proves SPEC §7: a relative roots path is refused.
		{"relative roots", strings.Replace(string(b), `"roots":""`, `"roots":"roots.pem"`, 1)},
		// Proves SPEC §7: a file over the limit is not read.
		{"too large", string(b) + strings.Repeat(" ", maxConfig)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newState(t)
			if err := d.Write(configFile, []byte(tc.data)); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfig(d); !errors.Is(err, ErrConfig) {
				t.Fatalf("%v; want ErrConfig", err)
			}
		})
	}
	// Proves SPEC §6 ("Proposed for phase O"): a configuration of another format is of another version of portalgun, told apart from one that cannot be read.
	for _, f := range []string{`"format":1`, `"format":2`, `"format":0`} {
		d := newState(t)
		if err := d.Write(configFile, []byte(strings.Replace(string(b), `"format":3`, f, 1))); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(d); !errors.Is(err, ErrOtherVersion) {
			t.Fatalf("%s: %v; want ErrOtherVersion", f, err)
		}
	}
	if err := dir.Write(configFile, b); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), `{"format":3,`) {
		t.Fatalf("the configuration is written in format %s", b)
	}
	if _, err := LoadConfig(dir); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the rule of a configuration's
// format, read before anything else: format 3 passes; any other number is
// another version; a file with no format, or not JSON, cannot be read; a
// state directory with no configuration, or none at all, passes for setup,
// to be set up, and is not set up for any other command; a configuration
// that is not a regular file, or a symbolic link, cannot be read; a
// configuration over the limit cannot be read.
func TestCheckVersion(t *testing.T) {
	for _, tc := range []struct {
		data string
		want error
	}{
		{`{"format":3}`, nil},
		{`{"format":3,"tunnel":"x"}`, nil},
		{`{"format":1,"tunnel":"x"}`, ErrOtherVersion},
		{`{"format":2}`, ErrOtherVersion},
		{`{"format":4}`, ErrOtherVersion},
		{`{"format":-1}`, ErrOtherVersion},
		{`{"tunnel":"x"}`, ErrConfig},
		{`{"format":"2"}`, ErrConfig},
		{`{"format":null}`, ErrConfig},
		{`format`, ErrConfig},
		{``, ErrConfig},
	} {
		if err := configVersion([]byte(tc.data)); !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("%s: %v; want %v", tc.data, err, tc.want)
		}
	}
	root := t.TempDir()
	if err := CheckVersion(filepath.Join(root, "missing"), false); err != nil {
		t.Fatalf("no directory, for setup: %v", err)
	}
	if err := CheckVersion(filepath.Join(root, "missing"), true); !errors.Is(err, ErrNoConfig) {
		t.Fatalf("no directory: %v", err)
	}
	empty := filepath.Join(root, "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckVersion(empty, false); err != nil {
		t.Fatalf("no configuration, for setup: %v", err)
	}
	if err := CheckVersion(empty, true); !errors.Is(err, ErrNoConfig) {
		t.Fatalf("no configuration: %v", err)
	}
	link := filepath.Join(root, "link")
	if err := os.Mkdir(link, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "elsewhere.json")
	if err := os.WriteFile(target, []byte(`{"format":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(link, configFile)); err != nil {
		t.Fatal(err)
	}
	if err := CheckVersion(link, true); !errors.Is(err, ErrConfig) {
		t.Fatalf("a symbolic link: %v", err)
	}
	dirConfig := filepath.Join(root, "dirconfig")
	if err := os.MkdirAll(filepath.Join(dirConfig, configFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckVersion(dirConfig, true); !errors.Is(err, ErrConfig) {
		t.Fatalf("a directory: %v", err)
	}
	large := filepath.Join(root, "large")
	if err := os.Mkdir(large, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(large, configFile), []byte(`{"format":3}`+strings.Repeat(" ", maxConfig)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckVersion(large, true); !errors.Is(err, ErrConfig) {
		t.Fatalf("too large: %v", err)
	}
}

// fakeAuthority is a hostile certificate authority: it answers a directory,
// nonces and new accounts, with an account address chosen by the test, or
// a directory larger than blue reads.
type fakeAuthority struct {
	srv *httptest.Server
	// dirPath is the directory's path, different for every fake authority.
	// The ACME client library keeps each directory it has read for the
	// whole process, by its address; a fake authority that came up on a
	// port an earlier authority had used would otherwise be given that
	// one's directory.
	dirPath string
	// name is the host the authority answers as through the test relay
	// (runAuthority), which its certificate holds beside 127.0.0.1.
	name     string
	location string
	hugeDir  bool
	caa      []string // the directory's CAA identities; set before Setup
	// profiles and terms, if set (before use), are the directory's
	// profiles and terms of service.
	profiles map[string]string
	terms    string
	mu       sync.Mutex
	accounts int
	// orders counts the new orders asked for (each refused), and requests
	// every request of any kind.
	orders   int
	requests int
}

// counts returns the requests and the orders the authority has had.
func (f *fakeAuthority) counts() (requests, orders int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests, f.orders
}

func startFakeAuthority(t *testing.T, location string, hugeDir bool) *fakeAuthority {
	t.Helper()
	f := &fakeAuthority{location: location, hugeDir: hugeDir, caa: []string{"fake-ca.example.test"}}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	f.dirPath = "/dir/" + hex.EncodeToString(id[:])
	f.name = "fake-ca-" + hex.EncodeToString(id[:4]) + ".example.test"
	mux := http.NewServeMux()
	mux.HandleFunc(f.dirPath, func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		if f.hugeDir {
			_, _ = w.Write([]byte(`{"newNonce":"` + base + `/nonce","newAccount":"` + base + `/acct","newOrder":"` + base + `/order","x":"`))
			_, _ = w.Write([]byte(strings.Repeat("a", 2<<20)))
			_, _ = w.Write([]byte(`"}`))
			return
		}
		d := map[string]any{"newNonce": base + "/nonce", "newAccount": base + "/acct", "newOrder": base + "/order"}
		meta := map[string]any{}
		if f.caa != nil {
			meta["caaIdentities"] = f.caa
		}
		if f.profiles != nil {
			meta["profiles"] = f.profiles
		}
		if f.terms != "" {
			meta["termsOfService"] = f.terms
		}
		if len(meta) > 0 {
			d["meta"] = meta
		}
		_ = json.NewEncoder(w).Encode(d)
	})
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.orders++
		f.mu.Unlock()
		w.Header().Set("Replay-Nonce", "nonce-"+time.Now().Format("150405.000000000"))
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:unauthorized","detail":"refused by the test"}`))
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-"+time.Now().Format("150405.000000000"))
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.accounts++
		f.mu.Unlock()
		w.Header().Set("Replay-Nonce", "nonce-"+time.Now().Format("150405.000000000"))
		w.Header().Set("Location", f.location)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests++
		f.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{selfSigned(t, f.name)}}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

// runAuthority is the authority as run reaches it: through the test relay,
// by its name.
func (f *fakeAuthority) runAuthority() Authority {
	a := f.opts().Authority
	a.DirectoryURL = "https://" + f.name + f.dirPath
	return a
}

// route is the relay's route to the authority.
func (f *fakeAuthority) route() (string, string) {
	return f.name, f.srv.Listener.Addr().String()
}

// selfSigned is a certificate for name and 127.0.0.1, signed by itself.
func selfSigned(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (f *fakeAuthority) opts() SetupOptions {
	roots := x509.NewCertPool()
	roots.AddCert(f.srv.Certificate())
	return SetupOptions{
		Authority: Authority{DirectoryURL: f.srv.URL + f.dirPath, Roots: roots, Profile: "shortlived"},
		AgreeTOS:  true,
	}
}

// Proves SPEC §9 (Proposed, the invite and the pairing string) and AGENTS.md
// rule 2: an account address from the authority that the pairing format
// refuses fails init with a fixed error that does not repeat it, and
// nothing is recorded; the format is not loosened.
func TestSetupRefusesBadAccountAddress(t *testing.T) {
	for _, loc := range []string{
		"https://fake-ca.example.test/acct/1; validationmethods=dns-01",
		"http://fake-ca.example.test/acct/1",
		"",
		"https://fake-ca.example.test/acct/\"1\"",
	} {
		f := startFakeAuthority(t, loc, false)
		dir := newState(t)
		_, err := Setup(setupCtx(t), dir, newInvite(t), f.opts())
		if !errors.Is(err, ErrAccountAddress) {
			t.Fatalf("location %q: %v; want ErrAccountAddress", loc, err)
		}
		if loc != "" && strings.Contains(err.Error(), loc) {
			t.Fatal("error repeats the address")
		}
		if _, err := LoadConfig(dir); !errors.Is(err, ErrNoConfig) {
			t.Fatalf("configuration recorded: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir.Path(), accountFile)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("account recorded")
		}
	}

	// A good address from the same kind of authority, with the CAA
	// identity from its directory.
	f := startFakeAuthority(t, "https://fake-ca.example.test/acct/1", false)
	pair, err := Setup(setupCtx(t), newState(t), newInvite(t), f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if pair.Authority != "fake-ca.example.test" || pair.Account != "https://fake-ca.example.test/acct/1" {
		t.Fatalf("pair %+v", pair)
	}
}

// Proves AGENTS.md rule 2: an authority's answer larger than blue reads is
// refused with a fixed error, and no account is asked for.
func TestSetupRefusesHugeDirectory(t *testing.T) {
	f := startFakeAuthority(t, "https://fake-ca.example.test/acct/1", true)
	dir := newState(t)
	opts := f.opts()
	opts.CAAIdentity = testCAA
	if _, err := Setup(setupCtx(t), dir, newInvite(t), opts); !errors.Is(err, ErrDirectory) {
		t.Fatalf("%v; want ErrDirectory", err)
	}
	f.mu.Lock()
	n := f.accounts
	f.mu.Unlock()
	if n != 0 {
		t.Fatal("an account was asked for")
	}
}

// Proves SPEC §4 "Pairing": the service obtains its certificates with the
// very account named in the pairing string, which is what the CAA record
// names, and makes no account of its own.
func TestRunUsesSetupAccount(t *testing.T) {
	public, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()
	dns, err := testutil.StartDNS()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Stop() })
	p, rel, runA, _ := relayedPebble(t, public.Addr().(*net.TCPAddr).Port, dns.Addr)

	dir := newState(t)
	pair, err := Setup(setupCtx(t), dir, newInvite(t), pebbleOpts(p))
	if err != nil {
		t.Fatal(err)
	}
	f := startFixture(t, fixtureOpts{state: dir, authority: &runA, relay: rel})
	var relays sync.WaitGroup
	defer relays.Wait()
	defer public.Close()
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
	svc := okService(t)
	f.sendGrant(static("app.example.test", grant.AccessOpen, servicePort(t, svc)))
	testutil.Eventually(t, 25*time.Second, "certificate obtained", func() bool { return f.servingIs("app.example.test") })

	o := f.blue.Overview()
	if !o.TunnelUp || o.Grant == nil || len(o.Names) != 1 || o.Names[0].Name != "app.example.test" || !o.Names[0].Served || o.Names[0].CertificateExpires == 0 {
		t.Fatalf("overview %+v", o)
	}

	// certmagic keeps the account it used in its storage: exactly one, the
	// one in the pairing string.
	var locations []string
	root := filepath.Join(dir.Path(), certStorageDir)
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.Contains(path, string(filepath.Separator)+"users"+string(filepath.Separator)) || !strings.HasSuffix(path, ".json") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var a acme.Account
		if err := json.Unmarshal(b, &a); err != nil {
			return err
		}
		locations = append(locations, a.Location)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Setup reached the authority by its address, run through the relay
	// by another name: the account is the same, at the same path.
	if len(locations) != 1 || accountPath(t, locations[0]) != accountPath(t, pair.Account) {
		t.Fatalf("accounts in certmagic's storage %q; want only %q", locations, pair.Account)
	}
}

// accountPath is the path of an account's address.
func accountPath(t *testing.T, addr string) string {
	t.Helper()
	u, err := url.Parse(addr)
	if err != nil || u.Path == "" {
		t.Fatalf("account address %q", addr)
	}
	return u.Path
}
