package registry

import (
	"errors"
	"testing"
)

func TestKeyUniqueForItsMachineOnly(t *testing.T) {
	r := credReg(t)
	a := credKey(t, "k.example.test", credID('1'))
	if err := r.AddCredential(a); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6 ("Proposed for phase O"): the same application key may be listed on two machines.
	b := credKey(t, "m.example.test", credID('2'))
	b.Hash = a.Hash
	if err := r.AddCredential(b); err != nil {
		t.Fatalf("the same key on a second machine: %v", err)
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
	c := credKey(t, "m.example.test", credID('4'))
	c.Hash = a.Hash
	var taken *KeyTaken
	if err := r.AddCredential(c); !errors.As(err, &taken) || taken.ID != b.ID {
		t.Fatalf("the same key again on the second machine: %v", err)
	}
}
