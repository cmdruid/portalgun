package registry

import (
	"crypto/rand"
	"errors"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

const (
	wcAuthority = "ca2.example.test"
	wcAccount   = "https://ca2.example.test/acct/1"
	wcAccount2  = "https://ca2.example.test/acct/2"
)

func randomLabel(t *testing.T, n int) string {
	t.Helper()
	l, err := names.RandomLabel(rand.Reader, n)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// Proves SPEC §6 ("The consumer's certificate"): the wildcard's account is set for a machine that exists, with an authority of two labels and an account address, is never an account another machine or the machine itself has, is a no-op when repeated, and replaces the one set when no wildcard is held.
func TestSetWildcardAccount(t *testing.T) {
	r := wildReg(t)
	b2 := addBlue(t, r, "blue2", "red1")
	b1, _ := r.GetBlue("blue1")
	for _, c := range []struct {
		proof, blue, authority, account string
		want                            error
	}{
		{"a machine that is not registered", "nope", wcAuthority, wcAccount, ErrNotFound},
		{"an authority of one label", "blue1", "localhost", wcAccount, ErrInvalid},
		{"an account that is not an address", "blue1", wcAuthority, "acct 1", ErrInvalid},
		{"the machine's own first account", "blue1", wcAuthority, b1.Pair.Account, ErrExists},
		{"another machine's first account", "blue1", wcAuthority, b2.Account, ErrExists},
	} {
		if err := r.SetWildcardAccount(c.blue, c.authority, c.account); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.proof, err)
		}
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount); err != nil {
		t.Fatal(err)
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount); err != nil {
		t.Fatalf("again: %v", err)
	}
	if err := r.SetWildcardAccount("blue2", wcAuthority, wcAccount); !errors.Is(err, ErrExists) {
		t.Fatalf("another machine's wildcard account: %v", err)
	}
	// A machine cannot be paired with an account that is a wildcard's.
	p := newPair(t)
	p.Account = wcAccount
	if err := r.AddBlueAt("blue3", "red1", p, 1); !errors.Is(err, ErrExists) {
		t.Fatalf("pair: %v", err)
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount2); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if b, _ := r.GetBlue("blue1"); b.WildcardAccount != wcAccount2 || !b.OwnAuthority() || b.WildcardPair().Account != wcAccount2 || b.WildcardPair().Authority != wcAuthority || b.Pair.Account != b1.Pair.Account {
		t.Fatalf("%+v", b)
	}
	// While a wildcard is held: the same values are a no-op, others refused, and removing the wildcard frees it.
	if err := r.AddWildcard(wName, "blue1", 10); err != nil {
		t.Fatal(err)
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount2); err != nil {
		t.Fatalf("same, held: %v", err)
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount); !errors.Is(err, ErrInvalid) {
		t.Fatalf("held: %v", err)
	}
	if err := r.RemoveName(wName, 20); err != nil {
		t.Fatal(err)
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount); err != nil {
		t.Fatalf("after removal: %v", err)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): the rule for names under a wildcard with an authority of its own is pure: a fixed name must be an unlisted name.
func TestCheckOwnAuthorityRules(t *testing.T) {
	if err := CheckOwnAuthorityFixed(true); err != nil {
		t.Errorf("an unlisted name: %v", err)
	}
	if err := CheckOwnAuthorityFixed(false); !errors.Is(err, ErrInvalid) {
		t.Errorf("a fixed name that is no unlisted: %v", err)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): the registry enforces them where names are added, and a machine with no wildcard account is not bound by them.
func TestOwnAuthorityWildcardNames(t *testing.T) {
	r := wildReg(t)
	addBlue(t, r, "blue2", "red1")
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount); err != nil {
		t.Fatal(err)
	}
	if err := r.AddWildcard(wName, "blue1", 10); err != nil {
		t.Fatal(err)
	}
	if err := r.AddFixed("www.apps.example.test", grant.AccessOpen, 8080, 12); !errors.Is(err, ErrInvalid) {
		t.Fatalf("typed fixed: %v", err)
	}
	unlisted := randomLabel(t, names.UnlistedNameLen) + ".apps.example.test"
	if err := r.AddFixedWith(unlisted, NameOptions{Access: grant.AccessRestricted, Port: 8081, Unlisted: true}, 13); err != nil {
		t.Fatalf("unlisted: %v", err)
	}
	// Activation records the wildcard's account in the history, a static name's the first.
	if err := r.AddName("shop.example.test", "blue1", grant.AccessOpen, 9000, 14); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{wName, "shop.example.test"} {
		if err := r.ActivateName(n, 20); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := r.GetBlue("blue1")
	for n, want := range map[string]string{wName: wcAccount, "shop.example.test": b.Pair.Account} {
		if h, err := r.History(n); err != nil || len(h) != 1 || h[0].Account != want {
			t.Fatalf("%s: %+v %v", n, h, err)
		}
	}
	// A machine without a wildcard account takes typed fixed names as before.
	if err := r.AddWildcard("*.other.example.test", "blue2", 10); err != nil {
		t.Fatalf("no wildcard account: %v", err)
	}
	if err := r.AddFixed("www.other.example.test", grant.AccessOpen, 8080, 12); err != nil {
		t.Fatalf("no wildcard account, fixed: %v", err)
	}
}
