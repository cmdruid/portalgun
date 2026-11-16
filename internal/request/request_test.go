package request

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

func mustName(t testing.TB, s string) names.Name {
	t.Helper()
	n, err := names.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// counter is a source of random bytes that counts up, so that each
// identifier differs and the test can tell them apart.
type counter struct{ n uint64 }

func (c *counter) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 0
	}
	c.n++
	if len(b) >= 8 {
		binary.BigEndian.PutUint64(b[len(b)-8:], c.n)
	}
	return len(b), nil
}

// failing is a source of random bytes that fails.
type failing struct{}

func (failing) Read([]byte) (int, error) { return 0, errors.New("no bytes") }

// repeating gives the same bytes every time.
type repeating struct{}

func (repeating) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 7
	}
	return len(b), nil
}

// t0 is the test's time.
func t0() time.Time { return time.Unix(1_800_000_000, 0) }

func svc() grant.Account { return grant.Account{Name: "svc", UID: 1001} }

func TestAddRefusals(t *testing.T) {
	n := mustName(t, "a.example.test")
	for _, tc := range []struct {
		what  string
		asker grant.Account
		port  int
		mode  grant.Mode
		now   time.Time
		want  error
	}{
		// Proves SPEC §6: a request's mode is open or link and nothing else.
		{"mode empty", svc(), 8080, "", t0(), ErrMode},
		// Proves SPEC §6: a request's mode is open or link, in that spelling.
		{"mode capital", svc(), 8080, "Link", t0(), ErrMode},
		// Proves SPEC §6: a privileged port is refused (below 1024).
		{"port 1023", svc(), 1023, grant.ModeLink, t0(), ErrPort},
		// Proves SPEC §6: port 0 is refused.
		{"port 0", svc(), 0, grant.ModeLink, t0(), ErrPort},
		// Proves SPEC §6: a port above 65535 is refused.
		{"port 65536", svc(), 65536, grant.ModeOpen, t0(), ErrPort},
		// Proves SPEC §6: root cannot be a name's account, by number.
		{"uid 0", grant.Account{Name: "svc", UID: 0}, 8080, grant.ModeLink, t0(), ErrAccount},
		// Proves SPEC §6: nobody cannot be a name's account, by number.
		{"uid 65534", grant.Account{Name: "svc", UID: 65534}, 8080, grant.ModeLink, t0(), ErrAccount},
		// Proves SPEC §6: root cannot be a name's account, by name.
		{"name root", grant.Account{Name: "root", UID: 1001}, 8080, grant.ModeLink, t0(), ErrAccount},
		// Proves SPEC §6: nobody cannot be a name's account, by name.
		{"name nobody", grant.Account{Name: "nobody", UID: 1001}, 8080, grant.ModeLink, t0(), ErrAccount},
		// Proves SPEC §6: an account name outside the pattern is refused.
		{"name capital", grant.Account{Name: "Svc", UID: 1001}, 8080, grant.ModeLink, t0(), ErrAccount},
		// Proves SPEC §6: an empty account name is refused.
		{"name empty", grant.Account{Name: "", UID: 1001}, 8080, grant.ModeLink, t0(), ErrAccount},
		// Proves SPEC §10: a request is made at a time of at least 1.
		{"time 0", svc(), 8080, grant.ModeLink, time.Unix(0, 0), ErrTime},
	} {
		s := NewStore()
		if _, err := s.Add(tc.asker, n, tc.port, tc.mode, tc.now, &counter{}); err != tc.want {
			t.Errorf("%s: err %v; want %v", tc.what, err, tc.want)
		}
		if s.Len() != 0 {
			t.Errorf("%s: a refused request was kept", tc.what)
		}
	}
	// Proves SPEC §6: the lowest and highest ports allowed are accepted.
	for _, port := range []int{1024, 65535} {
		if _, err := NewStore().Add(svc(), n, port, grant.ModeOpen, t0(), &counter{}); err != nil {
			t.Errorf("port %d: %v", port, err)
		}
	}
	// Proves SPEC §6: no request is made without random bytes.
	if _, err := NewStore().Add(svc(), n, 8080, grant.ModeLink, t0(), failing{}); err != ErrRandom {
		t.Errorf("no random bytes: %v", err)
	}
	// Proves SPEC §6: the zero name is refused.
	if _, err := NewStore().Add(svc(), names.Name{}, 8080, grant.ModeLink, t0(), &counter{}); err != ErrName {
		t.Errorf("zero name: %v", err)
	}
}

// Proves SPEC §6: a request's identifier is 128 random bits as 32
// lower-case hex digits, and is never one already in the store.
func TestAddIdentifier(t *testing.T) {
	s := NewStore()
	q, err := s.Add(svc(), mustName(t, "a.example.test"), 8080, grant.ModeLink, t0(), rand.Reader)
	if err != nil || !lowerHex32(q.ID) {
		t.Fatalf("%+v, %v", q, err)
	}
	want := grant.Request{ID: q.ID, Name: "a.example.test", Port: 8080, Mode: grant.ModeLink, Account: svc(), Made: t0().Unix()}
	if q != want {
		t.Fatalf("got %+v; want %+v", q, want)
	}
	r := NewStore()
	if _, err := r.Add(svc(), mustName(t, "a.example.test"), 8080, grant.ModeLink, t0(), repeating{}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Add(svc(), mustName(t, "b.example.test"), 8080, grant.ModeLink, t0(), repeating{}); err != ErrRandom {
		t.Fatalf("a repeated identifier: %v", err)
	}
	if r.Len() != 1 {
		t.Fatal("a request with a used identifier was kept")
	}
}

func TestAddLimits(t *testing.T) {
	s := NewStore()
	rnd := &counter{}
	add := func(acct grant.Account, name string) error {
		_, err := s.Add(acct, mustName(t, name), 8080, grant.ModeLink, t0(), rnd)
		return err
	}
	if err := add(svc(), "a.example.test"); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6: one request for a name at a time, whoever asked.
	if err := add(grant.Account{Name: "other", UID: 1002}, "a.example.test"); err != ErrNameAsked {
		t.Fatalf("a second request for the name by another: %v", err)
	}
	// Proves SPEC §6: one request for a name at a time, by the same asker too.
	if err := add(svc(), "a.example.test"); err != ErrNameAsked {
		t.Fatalf("a second request for the name: %v", err)
	}
	for i := 1; i < MaxPerAccount; i++ {
		if err := add(svc(), fmt.Sprintf("a%d.example.test", i)); err != nil {
			t.Fatal(err)
		}
	}
	// Proves SPEC §6: an account has at most four pending requests; the fifth is refused.
	if err := add(svc(), "e.example.test"); err != ErrAccountFull {
		t.Fatalf("the fifth: %v", err)
	}
	// Proves SPEC §6: the count is by number, whatever name the account goes by.
	if err := add(grant.Account{Name: "renamed", UID: svc().UID}, "e.example.test"); err != ErrAccountFull {
		t.Fatalf("the fifth under another name: %v", err)
	}
	for u := uint32(2000); s.Len() < MaxPending; u++ {
		for i := 0; i < MaxPerAccount && s.Len() < MaxPending; i++ {
			if err := add(grant.Account{Name: "u" + fmt.Sprint(u), UID: u}, fmt.Sprintf("n%d-%d.example.test", u, i)); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Proves SPEC §6: a machine holds at most sixteen pending requests; the seventeenth is refused.
	if err := add(grant.Account{Name: "late", UID: 3000}, "late.example.test"); err != ErrFull {
		t.Fatalf("the seventeenth: %v", err)
	}
	if s.Len() != MaxPending {
		t.Fatalf("%d pending", s.Len())
	}
}

func TestCancel(t *testing.T) {
	n := mustName(t, "a.example.test")
	fresh := func() *Store {
		s := NewStore()
		if _, err := s.Add(svc(), n, 8080, grant.ModeLink, t0(), &counter{}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	// Proves SPEC §6: an account can withdraw its own request.
	if s := fresh(); !ok(s.Cancel(n, svc().UID, false)) || s.Len() != 0 {
		t.Fatal("the asker could not withdraw its request")
	}
	// Proves SPEC §6: another account cannot withdraw it.
	if s := fresh(); ok(s.Cancel(n, 1002, false)) || s.Len() != 1 {
		t.Fatal("a bystander withdrew the request")
	}
	// Proves SPEC §6: root and blue's own account can withdraw anyone's.
	if s := fresh(); !ok(s.Cancel(n, 0, true)) || s.Len() != 0 {
		t.Fatal("a privileged caller could not withdraw the request")
	}
	// Proves SPEC §6: a name with no request withdraws nothing.
	if s := fresh(); ok(s.Cancel(mustName(t, "b.example.test"), svc().UID, false)) || s.Len() != 1 {
		t.Fatal("withdrew a request that does not exist")
	}
}

func ok(_ grant.Request, b bool) bool { return b }

// Proves SPEC §6: a request lapses seven days after it was made, exactly,
// and not a second before.
func TestPrune(t *testing.T) {
	s := NewStore()
	if _, err := s.Add(svc(), mustName(t, "a.example.test"), 8080, grant.ModeLink, t0(), &counter{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(svc(), mustName(t, "b.example.test"), 8080, grant.ModeLink, t0().Add(time.Hour), &counter{n: 9}); err != nil {
		t.Fatal(err)
	}
	if gone := s.Prune(t0().Add(Lapse - time.Second)); len(gone) != 0 {
		t.Fatalf("lapsed early: %v", gone)
	}
	gone := s.Prune(t0().Add(Lapse))
	if len(gone) != 1 || gone[0].Name != "a.example.test" || s.Len() != 1 {
		t.Fatalf("at seven days: %v, %d left", gone, s.Len())
	}
}

// Proves SPEC §6: a grant that holds a name drops its request, whoever's it
// is, and leaves the others.
func TestDrop(t *testing.T) {
	s := NewStore()
	rnd := &counter{}
	for _, n := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		if _, err := s.Add(svc(), mustName(t, n), 8080, grant.ModeLink, t0(), rnd); err != nil {
			t.Fatal(err)
		}
	}
	gone := s.Drop([]names.Name{mustName(t, "a.example.test"), mustName(t, "c.example.test"), mustName(t, "z.example.test")})
	if len(gone) != 2 || s.Len() != 1 || s.List()[0].Name != "b.example.test" {
		t.Fatalf("dropped %v, left %v", gone, s.List())
	}
}

// Proves SPEC §10: the requests are listed in ascending order of
// identifier, never nil, and a clone shares nothing.
func TestListAndClone(t *testing.T) {
	s := NewStore()
	if l := s.List(); l == nil || len(l) != 0 {
		t.Fatalf("empty list %v", l)
	}
	for i := 0; i < 5; i++ {
		if _, err := s.Add(grant.Account{Name: "u", UID: uint32(1000 + i)}, mustName(t, fmt.Sprintf("n%d.example.test", i)), 8080, grant.ModeOpen, t0(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	l := s.List()
	if !slices.IsSortedFunc(l, func(a, b grant.Request) int { return strings.Compare(a.ID, b.ID) }) {
		t.Fatal("not in order")
	}
	c := s.Clone()
	c.Drop([]names.Name{mustName(t, "n0.example.test")})
	if s.Len() != 5 || c.Len() != 4 {
		t.Fatal("the clone shares its requests")
	}
}

func goodState(t testing.TB) string {
	s := NewStore()
	if _, err := s.Add(svc(), mustName(t, "a.example.test"), 8080, grant.ModeLink, t0(), &counter{}); err != nil {
		t.Fatal(err)
	}
	b, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEncodeDecode(t *testing.T) {
	good := goodState(t)
	// Proves SPEC §6: the requests file holds the request as a report does, in one spelling.
	want := `{"version":1,"requests":[{"id":"00000000000000000000000000000001","name":"a.example.test","port":8080,"mode":"link","account":{"name":"svc","uid":1001},"made":1800000000}]}`
	if good != want {
		t.Fatalf("encoded %s", good)
	}
	s, err := Decode([]byte(good))
	if err != nil || s.Len() != 1 {
		t.Fatalf("%v", err)
	}
	if again, _ := s.Encode(); string(again) != good {
		t.Fatalf("again %s", again)
	}
	q := `{"id":"00000000000000000000000000000001","name":"a.example.test","port":8080,"mode":"link","account":{"name":"svc","uid":1001},"made":1800000000}`
	q2 := strings.Replace(q, "0001", "0002", 1)
	for _, tc := range []struct{ what, in string }{
		// Proves AGENTS.md rule 2: a file that is not JSON is refused.
		{"garbage", "garbage"},
		// Proves AGENTS.md rule 2: trailing bytes are refused.
		{"trailing", good + "x"},
		// Proves AGENTS.md rule 2: an unknown field is refused.
		{"unknown", strings.Replace(good, `"version":1`, `"version":1,"x":1`, 1)},
		// Proves AGENTS.md rule 2: an unknown field inside a request is refused.
		{"unknown inner", strings.Replace(good, `"made"`, `"x":1,"made"`, 1)},
		// Proves AGENTS.md rule 2: another version is refused.
		{"version", strings.Replace(good, `"version":1`, `"version":2`, 1)},
		// Proves AGENTS.md rule 2: no list is refused.
		{"null list", `{"version":1,"requests":null}`},
		// Proves SPEC §10: an identifier in capitals is refused.
		{"id capitals", strings.Replace(good, `"id":"00000000000000000000000000000001"`, `"id":"0000000000000000000000000000000A"`, 1)},
		// Proves SPEC §10: an identifier twice is refused.
		{"id twice", `{"version":1,"requests":[` + q + `,` + strings.Replace(q, "a.example", "b.example", 1) + `]}`},
		// Proves SPEC §10: requests out of order are refused.
		{"order", `{"version":1,"requests":[` + strings.Replace(q2, "a.example", "b.example", 1) + `,` + q + `]}`},
		// Proves SPEC §6: one name asked for twice is refused.
		{"name twice", `{"version":1,"requests":[` + q + `,` + q2 + `]}`},
		// Proves SPEC §10: a name not in its one spelling is refused.
		{"name capitals", strings.Replace(good, "a.example", "A.example", 1)},
		// Proves SPEC §6: a privileged port is refused.
		{"port", strings.Replace(good, "8080", "80", 1)},
		// Proves SPEC §6: a mode other than open or link is refused.
		{"mode", strings.Replace(good, `"link"`, `"wild"`, 1)},
		// Proves SPEC §6: root as the asker is refused.
		{"root", strings.Replace(good, `"uid":1001`, `"uid":0`, 1)},
		// Proves SPEC §6: nobody as the asker is refused.
		{"nobody", strings.Replace(good, `"svc"`, `"nobody"`, 1)},
		// Proves SPEC §10: made below 1 is refused.
		{"made", strings.Replace(good, "1800000000", "0", 1)},
		// Proves AGENTS.md rule 2: a file over the limit is refused.
		{"large", good + strings.Repeat(" ", MaxState)},
	} {
		if _, err := Decode([]byte(tc.in)); err != ErrState {
			t.Errorf("%s: %v", tc.what, err)
		} else if strings.Contains(err.Error(), "example") {
			t.Errorf("%s: the error repeats the input", tc.what)
		}
	}
	// Proves SPEC §6: a file with five requests from one number is refused.
	var many []string
	for i := 1; i <= 5; i++ {
		many = append(many, strings.Replace(strings.Replace(q, "0001", fmt.Sprintf("000%d", i), 1), "a.example", fmt.Sprintf("a%d.example", i), 1))
	}
	if _, err := Decode([]byte(`{"version":1,"requests":[` + strings.Join(many, ",") + `]}`)); err != ErrState {
		t.Errorf("five from one number: %v", err)
	}
}

// reportOf is a report that holds requests and is otherwise valid.
func reportOf(t testing.TB, key string, qs []grant.Request) *grant.Report {
	return &grant.Report{Format: grant.NewestFormat, PortalKey: key, Time: 1, StateCreated: 1,
		Certificates: []grant.Certificate{}, Links: []grant.LinkCount{}, Requests: qs, Served: []grant.Served{}, Mapped: []grant.Mapped{}}
}

func portalKey(t testing.TB) string {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.Ed25519Signer(k)
	if err != nil {
		t.Fatal(err)
	}
	return s.Public().String()
}

// Proves SPEC §6 and §10: whatever sequence of asking, withdrawing,
// lapsing and arriving a store goes through, what it lists always makes a
// report that passes the report's rules, and its saved form reads back the
// same.
func FuzzOperations(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	f.Add(bytes.Repeat([]byte{0, 0, 0, 0}, 40))
	f.Add(bytes.Repeat([]byte{0, 7, 3, 9, 0, 2, 200}, 30))
	f.Add([]byte{1, 2, 3, 4, 255, 255, 255, 255, 3, 3, 3})
	key := portalKey(f)
	accounts := []grant.Account{
		{Name: "svc", UID: 1001}, {Name: "other", UID: 1002}, {Name: "renamed", UID: 1001},
		{Name: "root", UID: 1003}, {Name: "x", UID: 0}, {Name: "y", UID: 65534}, {Name: "Bad", UID: 1004},
		{Name: "u5", UID: 1005}, {Name: "u6", UID: 1006}, {Name: "u7", UID: 1007},
	}
	ports := []int{0, 80, 1023, 1024, 8080, 65535, 65536}
	modes := []grant.Mode{grant.ModeOpen, grant.ModeLink, "", "static"}
	sockets := []string{"", "svc", "svc-api", "other", "u5-x", "Bad", "svc-"}
	allModes := []grant.Mode{grant.ModeOpen, grant.ModeLink, grant.ModeKey, grant.ModeLinkKey, ""}
	f.Fuzz(func(t *testing.T, ops []byte) {
		s := NewStore()
		now := t0()
		rnd := &counter{}
		next := func() int {
			if len(ops) == 0 {
				return 0
			}
			b := int(ops[0])
			ops = ops[1:]
			return b
		}
		name := func() names.Name { return mustName(t, fmt.Sprintf("n%d.example.test", next()%24)) }
		for len(ops) > 0 {
			switch next() % 5 {
			case 0:
				a := accounts[next()%len(accounts)]
				q, err := s.Add(a, name(), ports[next()%len(ports)], modes[next()%len(modes)], now, rnd)
				if err == nil && (!ValidAsker(a) || q.Made != now.Unix()) {
					t.Fatalf("accepted %+v", q)
				}
			case 1:
				s.Cancel(name(), accounts[next()%len(accounts)].UID, next()%2 == 0)
			case 2:
				now = now.Add(time.Duration(next()) * time.Hour)
				s.Prune(now)
			case 3:
				s.Drop([]names.Name{name(), name()})
			case 4:
				// A source that repeats an identifier.
				s.Add(accounts[next()%len(accounts)], name(), 8080, grant.ModeLink, now, &counter{n: uint64(next() % 4)})
			}
			// Requests of the new shapes.
			if len(ops) > 0 && ops[0]%3 == 0 {
				a := accounts[next()%len(accounts)]
				spec := Spec{Port: ports[next()%len(ports)], Socket: sockets[next()%len(sockets)], Mode: allModes[next()%len(allModes)]}
				if next()%2 == 0 {
					spec.Name = name()
				}
				if next()%2 == 0 {
					spec.Route = &grant.Route{Path: "/", Methods: []string{"GET"}}
				}
				if q, err := s.AddSpec(a, spec, now, rnd); err == nil && (!ValidAsker(a) || q.Made != now.Unix()) {
					t.Fatalf("accepted %+v", q)
				}
				s.CancelByID(fmt.Sprintf("%032x", next()), a.UID, next()%2 == 0)
			}
			if err := reportOf(t, key, s.List()).Validate(); err != nil {
				t.Fatalf("the store makes a report that is not valid: %v", err)
			}
			if s.Len() > MaxPending {
				t.Fatal("more than sixteen")
			}
			b, err := s.Encode()
			if err != nil {
				t.Fatal(err)
			}
			d, err := Decode(b)
			if err != nil {
				t.Fatalf("saved form refused: %v", err)
			}
			if !reflect.DeepEqual(d.List(), s.List()) {
				t.Fatal("saved form reads back otherwise")
			}
		}
	})
}

// Proves AGENTS.md rule 2: Decode never panics, and what it accepts is
// saved again as bytes that Decode accepts and saves the same, and makes a
// valid report.
func FuzzDecode(f *testing.F) {
	good := goodState(f)
	f.Add([]byte(good))
	f.Add([]byte(`{"version":2,"requests":[{"id":"00000000000000000000000000000002","name":"","port":0,"socket":"svc-api","mode":"link,key","route":{"path":"/hook","methods":["POST"],"max_body":1048576},"account":{"name":"svc","uid":1001},"made":1800000000}]}`))
	f.Add([]byte(`{"version":2,"requests":[{"id":"00000000000000000000000000000002","name":"","port":8080,"mode":"link","account":{"name":"svc","uid":1001},"made":1800000000}]}`))
	f.Add([]byte(`{"version":2,"requests":[{"id":"00000000000000000000000000000002","name":"","port":8080,"mode":"open","account":{"name":"svc","uid":1001},"made":1800000000}]}`))
	f.Add([]byte(`{"version":2,"requests":[{"id":"00000000000000000000000000000002","name":"","port":0,"socket":"other","mode":"key","account":{"name":"svc","uid":1001},"made":1800000000}]}`))
	f.Add([]byte(`{"version":1,"requests":[]}`))
	f.Add([]byte(`{"version":1,"requests":null}`))
	f.Add([]byte(good + "x"))
	f.Add([]byte(strings.Replace(good, "8080", "80", 1)))
	f.Add([]byte(``))
	f.Add(bytes.Repeat([]byte("["), 100))
	key := portalKey(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Decode(b)
		if err != nil {
			if err != ErrState {
				t.Fatalf("error %v", err)
			}
			return
		}
		if err := reportOf(t, key, s.List()).Validate(); err != nil {
			t.Fatalf("accepted a store whose report is not valid: %v", err)
		}
		e1, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		s2, err := Decode(e1)
		if err != nil {
			t.Fatalf("re-encoded state refused: %v", err)
		}
		e2, _ := s2.Encode()
		if !bytes.Equal(e1, e2) {
			t.Fatal("encoding is not stable")
		}
	})
}
