package registry

import (
	"errors"
	"testing"
)

func TestKeyOnOneMachineOnly(t *testing.T) {
	r := credReg(t)
	a := credKey(t, "k.example.test", credID('1'))
	if err := r.AddCredential(a); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6 ("Keys"): a key listed on a portal of one machine is refused on a portal of another, which would see it in clear and could use it on the first; nothing is added.
	b := credKey(t, "m.example.test", credID('2'))
	b.Hash = a.Hash
	if err := r.AddCredential(b); !errors.Is(err, ErrKeyOtherMachine) || !errors.Is(err, ErrExists) {
		t.Fatalf("the same key on a second machine: %v", err)
	}
	var taken *KeyTaken
	if errors.As(r.AddCredential(b), &taken) {
		t.Fatal("the refusal names the other machine's key")
	}
	if creds, err := r.Credentials("blue2"); err != nil || len(creds) != 0 {
		t.Fatalf("the second machine's keys: %v %v", creds, err)
	}
	// Proves SPEC §6 ("Proposed for phase O"): a key already listed on a machine is refused there, on the same portal or another, naming its identifier.
	for _, name := range []string{"k.example.test", "lk.example.test"} {
		c := credKey(t, name, credID('3'))
		c.Hash = a.Hash
		var taken *KeyTaken
		if err := r.AddCredential(c); !errors.Is(err, ErrExists) || !errors.As(err, &taken) || taken.ID != a.ID {
			t.Fatalf("the same key again on %s: %v", name, err)
		}
	}
	// Proves SPEC §6 ("Keys"): once the key has left the first machine it may be listed on another.
	if _, err := r.RemoveCredentials("k.example.test", CredentialKey, []string{a.ID}); err != nil {
		t.Fatal(err)
	}
	if err := r.AddCredential(b); err != nil {
		t.Fatalf("the key on a second machine once the first no longer lists it: %v", err)
	}
}
