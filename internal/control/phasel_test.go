package control

import (
	"bytes"
	"strings"
	"testing"
)

func samplePending() *Pending {
	return &Pending{Requests: []PendingInfo{
		{Name: "a.example.test", Port: 8080, Mode: ModeOpen, Expires: 1_800_604_800},
		{Name: "b.w.example.test", Port: 65535, Mode: ModeLink, Expires: 1_800_604_801},
	}}
}

// Proves SPEC §9 ("Proposed for phase L"): the request for the caller's own
// pending requests (L-24) is accepted in its one spelling, exactly
// {"request":"pending"}, and in no other.
func TestPendingRequestSpelling(t *testing.T) {
	r, err := ParseRequest(PendingListRequest())
	if err != nil || r.Kind != RequestPending || !r.Name.IsZero() {
		t.Fatalf("the one spelling: %+v, %v", r, err)
	}
	if string(PendingListRequest()) != `{"request":"pending"}` {
		t.Fatalf("spelled %q", PendingListRequest())
	}
	for _, in := range []string{
		`{"request": "pending"}`,
		`{"request":"pending" }`,
		`{"request":"pending"}` + "\n",
		`{"request":"pending","name":"wiki.example.test"}`,
		`{"request":"pending","request":"pending"}`,
		`{"request":"pendin` + `\` + `u0067"}`,
		`{"request":"Pending"}`,
		`{"name":"wiki.example.test","request":"pending"}`,
		`{"request":"pending"}{"request":"names"}`,
	} {
		if _, err := ParseRequest([]byte(in)); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): a pending answer is written in
// one spelling with its requests ascending by name, at most sixteen, each
// with a valid name, a port, a mode of open or link and a lapse time; one
// that is not is refused whole, and an empty list is written as [] (L-24).
func TestPendingAnswer(t *testing.T) {
	b, err := samplePending().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"requests":[{"name":"a.example.test","port":8080,"mode":"open","expires":1800604800},` +
		`{"name":"b.w.example.test","port":65535,"mode":"link","expires":1800604801}]}`
	if string(b) != want {
		t.Fatalf("spelled %s", b)
	}
	p, err := ParsePending(b)
	if err != nil || len(p.Requests) != 2 {
		t.Fatalf("parse: %v", err)
	}
	empty, err := (&Pending{Requests: []PendingInfo{}}).Marshal()
	if err != nil || string(empty) != `{"requests":[]}` {
		t.Fatalf("empty: %s, %v", empty, err)
	}
	if _, err := ParsePending(empty); err != nil {
		t.Fatalf("empty does not parse: %v", err)
	}
	if _, err := (&Pending{}).Marshal(); err == nil {
		t.Fatal("a nil list was written")
	}
	one := func(f func(*PendingInfo)) *Pending {
		q := PendingInfo{Name: "a.example.test", Port: 8080, Mode: ModeOpen, Expires: 1}
		f(&q)
		return &Pending{Requests: []PendingInfo{q}}
	}
	many := &Pending{Requests: []PendingInfo{}}
	for i := 0; i < MaxPending+1; i++ {
		many.Requests = append(many.Requests, PendingInfo{Name: strings.Repeat("a", i+1) + ".example.test", Port: 8080, Mode: ModeOpen, Expires: 1})
	}
	for what, p := range map[string]*Pending{
		"nil":            nil,
		"too many":       many,
		"name not valid": one(func(q *PendingInfo) { q.Name = "A.example.test" }),
		"name empty":     one(func(q *PendingInfo) { q.Name = "" }),
		"port 0":         one(func(q *PendingInfo) { q.Port = 0 }),
		"port 65536":     one(func(q *PendingInfo) { q.Port = 65536 }),
		"mode key":       one(func(q *PendingInfo) { q.Mode = ModeKey }),
		"mode empty":     one(func(q *PendingInfo) { q.Mode = "" }),
		"lapse 0":        one(func(q *PendingInfo) { q.Expires = 0 }),
		"not ascending": {Requests: []PendingInfo{
			{Name: "b.example.test", Port: 8080, Mode: ModeOpen, Expires: 1},
			{Name: "a.example.test", Port: 8080, Mode: ModeOpen, Expires: 1},
		}},
		"twice": {Requests: []PendingInfo{
			{Name: "a.example.test", Port: 8080, Mode: ModeOpen, Expires: 1},
			{Name: "a.example.test", Port: 8081, Mode: ModeOpen, Expires: 1},
		}},
	} {
		if _, err := p.Marshal(); err == nil {
			t.Errorf("%s: written", what)
		}
	}
	// Sixteen are the most, and fit.
	sixteen := &Pending{Requests: many.Requests[:MaxPending]}
	if b, err := sixteen.Marshal(); err != nil || len(b) > MaxAnswer {
		t.Fatalf("sixteen: %v", err)
	}
	for _, in := range []string{
		`{"requests":null}`,
		`{"requests":[]} `,
		`{"requests":[],"extra":1}`,
		`{"requests":[{"name":"a.example.test","port":8080,"mode":"open","expires":1,"id":"x"}]}`,
		`{"requests":[{"port":8080,"name":"a.example.test","mode":"open","expires":1}]}`,
		`{"refused":"no answer"}`,
		``,
	} {
		if _, err := ParsePending([]byte(in)); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
	if _, err := ParsePending(bytes.Repeat([]byte(" "), MaxAnswer+1)); err == nil {
		t.Error("accepted an answer over the limit")
	}
}

// Proves SPEC §9 ("Proposed for phase L"), AGENTS.md rule 2: a pending
// answer, whatever its bytes, never makes the parser panic; one accepted
// is byte for byte what Marshal writes, ascending, and at most sixteen.
func FuzzParsePending(f *testing.F) {
	b, _ := samplePending().Marshal()
	f.Add(b)
	f.Add([]byte(`{"requests":[]}`))
	f.Add([]byte(`{"requests":null}`))
	f.Add([]byte(`{"requests":[{"name":"a.example.test","port":0,"mode":"open","expires":1}]}`))
	f.Add([]byte(`{"requests":[{"name":"b.example.test","port":1,"mode":"key","expires":1}]}`))
	f.Add([]byte(`{"refused":"no answer"}`))
	for _, s := range pendingSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParsePending(b)
		if err != nil {
			return
		}
		again, err := p.Marshal()
		if err != nil || !bytes.Equal(again, b) || len(p.Requests) > MaxPending {
			t.Fatal("accepted an answer Marshal would not write")
		}
		for i := 1; i < len(p.Requests); i++ {
			a, c := p.Requests[i-1], p.Requests[i]
			if a.Name > c.Name || (a.Name == c.Name && a.ID >= c.ID) {
				t.Fatal("accepted requests that are not ascending")
			}
		}
	})
}

// Proves SPEC §9 ("Proposed for phase L"): the names answer's zone and each
// name's unlisted flag are optional (an older daemon's answer, without
// them, is accepted as it was) and validated when present: a zone is a
// valid name in its one spelling (L-27).
func TestNamesZoneAndUnlisted(t *testing.T) {
	old := `{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none"}]}`
	n, err := ParseNames([]byte(old))
	if err != nil || n.Zone != "" || n.Names[0].Unlisted {
		t.Fatalf("an older daemon's answer: %v", err)
	}
	with := `{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none","unlisted":true}],"zone":"example.test"}`
	n, err = ParseNames([]byte(with))
	if err != nil || n.Zone != "example.test" || !n.Names[0].Unlisted {
		t.Fatalf("an answer with the fields: %v", err)
	}
	if again, _ := n.Marshal(); string(again) != with {
		t.Fatalf("spelled %s", again)
	}
	// Not spelled: false and empty are left out, so a spelling with them is not the one.
	for _, in := range []string{
		`{"tunnel":"up","grant":null,"names":[],"zone":""}`,
		`{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none","unlisted":false}]}`,
		`{"tunnel":"up","grant":null,"names":[],"zone":"Example.Test"}`,
		`{"tunnel":"up","grant":null,"names":[],"zone":"example..test"}`,
		`{"tunnel":"up","grant":null,"names":[],"zone":"example.test."}`,
		`{"tunnel":"up","grant":null,"names":[],"zone":"example.test","zone":"example.test"}`,
		`{"tunnel":"up","grant":null,"names":[],"zone":5}`,
		`{"tunnel":"up","grant":null,"names":[{"name":"a.example.test","mode":"link","port":8080,"served":true,"certificate":"none","unlisted":"yes"}]}`,
	} {
		if _, err := ParseNames([]byte(in)); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
	if _, err := (&Names{Tunnel: TunnelUp, Names: []Name{}, Zone: "not a name"}).Marshal(); err == nil {
		t.Error("wrote an invalid zone")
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
