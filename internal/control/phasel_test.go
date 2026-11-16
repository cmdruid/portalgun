package control

import (
	"testing"
)

// Proves SPEC §9 ("Proposed for phase L"): each name's unlisted flag is
// optional (an older daemon's answer, without it, is accepted as it was)
// and validated when present.
func TestNamesUnlisted(t *testing.T) {
	old := `{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none"}]}`
	n, err := ParseNames([]byte(old))
	if err != nil || n.Names[0].Unlisted {
		t.Fatalf("an older daemon's answer: %v", err)
	}
	with := `{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none","unlisted":true}]}`
	n, err = ParseNames([]byte(with))
	if err != nil || !n.Names[0].Unlisted {
		t.Fatalf("an answer with the field: %v", err)
	}
	if again, _ := n.Marshal(); string(again) != with {
		t.Fatalf("spelled %s", again)
	}
	// Not spelled: false is left out, so a spelling with it is not the one.
	for _, in := range []string{
		`{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none","unlisted":false}]}`,
		`{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none","unlisted":"yes"}]}`,
	} {
		if _, err := ParseNames([]byte(in)); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
}
