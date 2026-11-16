package blue

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/state"
)

const (
	firstAddr  = "https://fake-ca.example.test/acct/1"
	secondAddr = "https://fake-ca2.example.test/acct/2"
)

// twoAuthorities starts a first and a second fake authority and sets up a
// state directory with an account at each.
func twoAuthorities(t *testing.T) (a, b *fakeAuthority, dir string, line *pairing.WildcardAccount) {
	t.Helper()
	a = startFakeAuthority(t, firstAddr, false)
	b = startFakeAuthority(t, secondAddr, false)
	b.caa = []string{"fake-ca2.example.test"}
	d := newState(t)
	if _, err := Setup(setupCtx(t), d, newInvite(t), a.opts()); err != nil {
		t.Fatal(err)
	}
	line, err := SetupWildcard(setupCtx(t), d, b.wildOpts())
	if err != nil {
		t.Fatal(err)
	}
	return a, b, d.Path(), line
}

func (f *fakeAuthority) wildOpts() WildcardOptions {
	o := f.opts()
	return WildcardOptions{Authority: Authority{DirectoryURL: o.Authority.DirectoryURL, Roots: o.Authority.Roots}, AgreeTOS: true}
}

// Proves SPEC §6 ("The consumer's certificate"): wildcard-authority opens a second account at a second authority with a key of its own, writes its key and record once in private files, and gives the line that carries the machine's key, the authority's CAA name and the account's address; nothing of the first account changes; run again with the same authority it gives the same line and changes nothing.
func TestSetupWildcardOpensSecondAccount(t *testing.T) {
	a := startFakeAuthority(t, firstAddr, false)
	b := startFakeAuthority(t, secondAddr, false)
	b.caa = []string{"fake-ca2.example.test"}
	dir := newState(t)
	pair, err := Setup(setupCtx(t), dir, newInvite(t), a.opts())
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, dir.Path())

	line, err := SetupWildcard(setupCtx(t), dir, b.wildOpts())
	if err != nil {
		t.Fatal(err)
	}
	if line.PortalKey != pair.PortalKey || line.Authority != "fake-ca2.example.test" || line.Account != secondAddr {
		t.Fatalf("line %+v", line)
	}
	if _, err := line.Encode(); err != nil {
		t.Fatal(err)
	}
	after := snapshot(t, dir.Path())
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("%s changed", k)
		}
	}
	key, rec := after[filepath.Join(keysDir, wildcardKeyFile)], after[wildcardAccountFile]
	if key == "" || rec == "" || key == after[filepath.Join(keysDir, accountKeyFile)] {
		t.Fatal("the second account's key and record are not both written, or the key is the first account's")
	}
	for _, f := range []string{filepath.Join(keysDir, wildcardKeyFile), wildcardAccountFile} {
		st, err := os.Stat(filepath.Join(dir.Path(), f))
		if err != nil || st.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s: %v, mode %v", f, err, st.Mode())
		}
	}
	wc, ok, err := LoadWildcardConfig(dir)
	if err != nil || !ok || wc.Account != secondAddr || wc.DirectoryURL != b.wildOpts().Authority.DirectoryURL || wc.CAAIdentity != "fake-ca2.example.test" {
		t.Fatalf("recorded %+v %v %v", wc, ok, err)
	}

	requests, _ := b.counts()
	again, err := SetupWildcard(setupCtx(t), dir, b.wildOpts())
	if err != nil || *again != *line {
		t.Fatalf("second run: %+v, %v", again, err)
	}
	sameSnapshot(t, after, snapshot(t, dir.Path()))
	if now, _ := b.counts(); now != requests {
		t.Fatal("a second run asked the authority")
	}

	// blue starts with both accounts.
	priv, err := loadPrivate(dir)
	if err != nil || priv.wildcard == nil || priv.wildcard.rec.Account != secondAddr || priv.accountAddress != firstAddr {
		t.Fatalf("loaded %+v, %v", priv, err)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): the second account is refused without consent, on a machine never set up, at the first authority, with another authority once one is opened, with a profile the authority does not offer, and with an address the line cannot carry or that is the first account's; and each refusal changes nothing.
func TestSetupWildcardRefusals(t *testing.T) {
	type row struct {
		what string
		run  func(t *testing.T) (dirPath string, before map[string]string, err error)
		want error
	}
	// prepared is a state directory set up at a first authority.
	prepared := func(t *testing.T) (*fakeAuthority, string) {
		a := startFakeAuthority(t, firstAddr, false)
		d := newState(t)
		if _, err := Setup(setupCtx(t), d, newInvite(t), a.opts()); err != nil {
			t.Fatal(err)
		}
		return a, d.Path()
	}
	rows := []row{
		// Proves SPEC §6 ("The consumer's certificate"): the second account means accepting its authority's subscriber agreement; without the consent nothing is made.
		{"no consent", func(t *testing.T) (string, map[string]string, error) {
			_, p := prepared(t)
			b := startFakeAuthority(t, secondAddr, false)
			o := b.wildOpts()
			o.AgreeTOS = false
			before := snapshot(t, p)
			_, err := SetupWildcard(setupCtx(t), reopen(t, p), o)
			return p, before, err
		}, ErrNotAgreed},
		// Proves SPEC §6 ("The consumer's certificate"): a machine never set up gets no second account.
		{"never set up", func(t *testing.T) (string, map[string]string, error) {
			d := newState(t)
			b := startFakeAuthority(t, secondAddr, false)
			before := snapshot(t, d.Path())
			_, err := SetupWildcard(setupCtx(t), d, b.wildOpts())
			return d.Path(), before, err
		}, ErrNoConfig},
		// Proves SPEC §6 ("The consumer's certificate"): a machine with keys but no account gets no second account.
		{"keys only", func(t *testing.T) (string, map[string]string, error) {
			d := newState(t)
			if _, err := Init(d); err != nil {
				t.Fatal(err)
			}
			b := startFakeAuthority(t, secondAddr, false)
			before := snapshot(t, d.Path())
			_, err := SetupWildcard(setupCtx(t), d, b.wildOpts())
			return d.Path(), before, err
		}, ErrNoConfig},
		// Proves SPEC §6 ("The consumer's certificate"): a second account at the first authority is refused.
		{"same authority", func(t *testing.T) (string, map[string]string, error) {
			a, p := prepared(t)
			before := snapshot(t, p)
			_, err := SetupWildcard(setupCtx(t), reopen(t, p), a.wildOpts())
			return p, before, err
		}, ErrSameAuthority},
		// Proves SPEC §6 ("The consumer's certificate"): an authority whose certificates the library would keep with the first's (the same host and path) is the same authority.
		{"same storage", func(t *testing.T) (string, map[string]string, error) {
			a, p := prepared(t)
			o := a.wildOpts()
			o.Authority.DirectoryURL += "?second"
			before := snapshot(t, p)
			_, err := SetupWildcard(setupCtx(t), reopen(t, p), o)
			return p, before, err
		}, ErrSameAuthority},
		// Proves SPEC §6 ("The consumer's certificate"): once a second account is opened, another authority is refused.
		{"other authority after", func(t *testing.T) (string, map[string]string, error) {
			_, p := prepared(t)
			b := startFakeAuthority(t, secondAddr, false)
			if _, err := SetupWildcard(setupCtx(t), reopen(t, p), b.wildOpts()); err != nil {
				t.Fatal(err)
			}
			c := startFakeAuthority(t, "https://fake-ca3.example.test/acct/3", false)
			before := snapshot(t, p)
			_, err := SetupWildcard(setupCtx(t), reopen(t, p), c.wildOpts())
			return p, before, err
		}, ErrWildcardDiffers},
		// Proves SPEC §6 ("The consumer's certificate"): once a second account is opened, the same authority with another profile is refused.
		{"other profile after", func(t *testing.T) (string, map[string]string, error) {
			_, p := prepared(t)
			b := startFakeAuthority(t, secondAddr, false)
			if _, err := SetupWildcard(setupCtx(t), reopen(t, p), b.wildOpts()); err != nil {
				t.Fatal(err)
			}
			o := b.wildOpts()
			o.Authority.Profile = "shortlived"
			before := snapshot(t, p)
			_, err := SetupWildcard(setupCtx(t), reopen(t, p), o)
			return p, before, err
		}, ErrWildcardDiffers},
		// Proves SPEC §6 ("The consumer's certificate"): a profile the second authority's directory does not offer is refused before any account is asked for.
		{"profile not offered", func(t *testing.T) (string, map[string]string, error) {
			_, p := prepared(t)
			b := startFakeAuthority(t, secondAddr, false)
			b.profiles = map[string]string{"classic": "the default"}
			o := b.wildOpts()
			o.Authority.Profile = "shortlived"
			before := snapshot(t, p)
			_, err := SetupWildcard(setupCtx(t), reopen(t, p), o)
			b.mu.Lock()
			if b.accounts != 0 {
				t.Error("an account was asked for")
			}
			b.mu.Unlock()
			return p, before, err
		}, ErrProfile},
		// Proves SPEC §6 ("The consumer's certificate") and AGENTS.md rule 2: an account address the line cannot carry is refused, and not repeated.
		{"bad address", func(t *testing.T) (string, map[string]string, error) {
			_, p := prepared(t)
			b := startFakeAuthority(t, "http://fake-ca2.example.test/acct/2", false)
			before := snapshot(t, p)
			_, err := SetupWildcard(setupCtx(t), reopen(t, p), b.wildOpts())
			if err != nil && strings.Contains(err.Error(), "fake-ca2") {
				t.Error("the error repeats the address")
			}
			// The key made before the account was asked for stays, for a
			// second run to use; nothing else is written.
			_ = os.Remove(filepath.Join(p, keysDir, wildcardKeyFile))
			return p, before, err
		}, ErrAccountAddress},
		// Proves SPEC §6 ("The consumer's certificate"): an authority that gives the first account's address again is not a second account.
		{"first address again", func(t *testing.T) (string, map[string]string, error) {
			_, p := prepared(t)
			b := startFakeAuthority(t, firstAddr, false)
			before := snapshot(t, p)
			_, err := SetupWildcard(setupCtx(t), reopen(t, p), b.wildOpts())
			_ = os.Remove(filepath.Join(p, keysDir, wildcardKeyFile))
			return p, before, err
		}, ErrSameAuthority},
		// Proves SPEC §6 ("The consumer's certificate"): the second authority's directory address is a plain https address.
		{"http authority", func(t *testing.T) (string, map[string]string, error) {
			_, p := prepared(t)
			before := snapshot(t, p)
			_, err := SetupWildcard(setupCtx(t), reopen(t, p), WildcardOptions{Authority: Authority{DirectoryURL: "http://ca2.example.test/dir"}, AgreeTOS: true})
			return p, before, err
		}, ErrAuthorityURL},
	}
	for _, r := range rows {
		t.Run(r.what, func(t *testing.T) {
			p, before, err := r.run(t)
			if !errors.Is(err, r.want) {
				t.Fatalf("%v; want %v", err, r.want)
			}
			sameSnapshot(t, before, snapshot(t, p))
		})
	}
}

// reopen opens a state directory again by its path.
func reopen(t *testing.T, p string) *state.Dir {
	t.Helper()
	d, err := state.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Proves SPEC §6 ("The consumer's certificate"): a run that stopped after making the second account's key finds the same account again with that key, and never makes another.
func TestSetupWildcardAfterCrashKeepsKey(t *testing.T) {
	a := startFakeAuthority(t, firstAddr, false)
	b := startFakeAuthority(t, "http://not-carried.example.test/acct/2", false)
	dir := newState(t)
	if _, err := Setup(setupCtx(t), dir, newInvite(t), a.opts()); err != nil {
		t.Fatal(err)
	}
	// The first run makes the key and then fails on the address.
	if _, err := SetupWildcard(setupCtx(t), dir, b.wildOpts()); !errors.Is(err, ErrAccountAddress) {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir.Path(), keysDir, wildcardKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6 ("The consumer's certificate"): blue does not start with the second account's key and no record.
	if _, err := loadPrivate(dir); !errors.Is(err, ErrWildcardHalf) {
		t.Fatalf("%v; want ErrWildcardHalf", err)
	}
	b.location = secondAddr
	if _, err := SetupWildcard(setupCtx(t), dir, b.wildOpts()); err != nil {
		t.Fatal(err)
	}
	again, err := os.ReadFile(filepath.Join(dir.Path(), keysDir, wildcardKeyFile))
	if err != nil || string(again) != string(key) {
		t.Fatal("the key was replaced")
	}
	if _, err := loadPrivate(dir); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): blue refuses to start with the second account's record and not its key, or its key and not its record.
func TestSecondAccountHalfRefused(t *testing.T) {
	for _, gone := range []string{filepath.Join(keysDir, wildcardKeyFile), wildcardAccountFile} {
		_, _, p, _ := twoAuthorities(t)
		if err := os.Remove(filepath.Join(p, gone)); err != nil {
			t.Fatal(err)
		}
		d := reopen(t, p)
		if _, err := loadPrivate(d); !errors.Is(err, ErrWildcardHalf) {
			t.Fatalf("without %s: %v; want ErrWildcardHalf", gone, err)
		}
		_, err := New(Config{
			State: d, TunnelAddr: testTunnel + ":443", TunnelName: mustName(t, testTunnel), AdminKey: newAdmin(t).Public(),
			Authority: Authority{DirectoryURL: "https://127.0.0.1:1/dir"},
		})
		if !errors.Is(err, ErrWildcardHalf) {
			t.Fatalf("without %s, New: %v", gone, err)
		}
	}
}

// Proves SPEC §6 ("The consumer's certificate"): the terms of service address is the directory's, given only when it is plain printable text.
func TestAuthorityTerms(t *testing.T) {
	// The ACME library keeps each directory it has read: a fake authority
	// for each case.
	for _, c := range []struct{ terms, want string }{
		{"", ""},
		{"https://ca2.example.test/terms.pdf", "https://ca2.example.test/terms.pdf"},
		{"https://ca2.example.test/\x1b[2Jterms", ""},
		{"https://ca2.example.test/a terms", ""},
	} {
		b := startFakeAuthority(t, secondAddr, false)
		b.terms = c.terms
		got, err := AuthorityTerms(setupCtx(t), b.wildOpts().Authority)
		if c.want == "" && !errors.Is(err, ErrNoTerms) || c.want != "" && (err != nil || got != c.want) {
			t.Errorf("terms %q: %q, %v", c.terms, got, err)
		}
	}
}
