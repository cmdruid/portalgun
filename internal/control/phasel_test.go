package control

import (
	"strings"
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

// Proves SPEC §9 ("Proposed for phase L"): the key-new answer's route path
// is optional (an older daemon's answer has none) and, when present, is
// checked with grant.PlainPath (L-25).
func TestKeyMadePath(t *testing.T) {
	if b, err := sampleKeyMade().Marshal(); err != nil || strings.Contains(string(b), "path") {
		t.Fatalf("an answer with no path: %s, %v", b, err)
	}
	for _, path := range []string{"/", "/v1/", "/hook", "/a/b-c_d.e"} {
		m := sampleKeyMade()
		m.Path = path
		b, err := m.Marshal()
		if err != nil {
			t.Errorf("%q: %v", path, err)
			continue
		}
		back, err := ParseKeyMade(b)
		if err != nil || back.Path != path {
			t.Errorf("%q does not come back: %v", path, err)
		}
	}
	for _, path := range []string{"hook", "//a", "/a//b", "/a/../b", "/a/./b", "/a?x=1", "/a#b", "/a%2e", `/a\b`, "/a b", "/é", "/a\x00", "/" + strings.Repeat("a", 256)} {
		m := sampleKeyMade()
		m.Path = path
		if _, err := m.Marshal(); err == nil {
			t.Errorf("wrote the path %q", path)
		}
	}
	for _, in := range []string{
		`{"id":"` + sampleID + `","key":"` + sampleToken + `","expires":0,"path":""}`,
		`{"id":"` + sampleID + `","key":"` + sampleToken + `","expires":0,"path":"x"}`,
		`{"id":"` + sampleID + `","key":"` + sampleToken + `","expires":0,"path":"/a/../b"}`,
		`{"path":"/a","id":"` + sampleID + `","key":"` + sampleToken + `","expires":0}`,
	} {
		if _, err := ParseKeyMade([]byte(in)); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
}
