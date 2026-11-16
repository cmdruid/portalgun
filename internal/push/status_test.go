package push

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

// portalKeys returns n distinct machine keys in ascending order of their text,
// with a signer for each.
func portalKeys(t testing.TB, n int) ([]string, map[string]signed.Signer) {
	t.Helper()
	signers := make(map[string]signed.Signer, n)
	var keys []string
	for len(keys) < n {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := signed.Ed25519Signer(priv)
		if err != nil {
			t.Fatal(err)
		}
		k := s.Public().String()
		if _, dup := signers[k]; dup {
			continue
		}
		signers[k] = s
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, signers
}

// envelope seals a payload of n bytes as a report by s.
func envelope(t testing.TB, s signed.Signer, n int) []byte {
	t.Helper()
	env, err := signed.Seal(signed.Report, bytes.Repeat([]byte{'x'}, n), s)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// fakeEnvelope is a JSON object of exactly n bytes.
func fakeEnvelope(n int) []byte {
	const head, tail = `{"payload":"`, `"}`
	return []byte(head + strings.Repeat("A", n-len(head)-len(tail)) + tail)
}

func goodStatus(t testing.TB) *Status {
	t.Helper()
	keys, signers := portalKeys(t, 3)
	return &Status{
		Format: StatusFormat,
		Time:   1_700_000_000,
		Portals: []PortalStatus{
			{PortalKey: keys[0], Connected: true, LastConnected: 1_700_000_000, Displaced: 2, Report: envelope(t, signers[keys[0]], 40)},
			{PortalKey: keys[1], LastConnected: 1_699_999_000},
			{PortalKey: keys[2]},
		},
	}
}

// Proves SPEC §9: the status document is the one accepted spelling, with its
// fields in order, a report embedded as the object it is, and nothing else.
func TestStatusMarshalSpelling(t *testing.T) {
	s := goodStatus(t)
	b, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"format":1,"time":1700000000,"portals":[{"portal_key":"` + s.Portals[0].PortalKey +
		`","connected":true,"last_connected":1700000000,"displaced":2,"report":` + string(s.Portals[0].Report) +
		`},{"portal_key":"` + s.Portals[1].PortalKey + `","connected":false,"last_connected":1699999000,"displaced":0},` +
		`{"portal_key":"` + s.Portals[2].PortalKey + `","connected":false,"last_connected":0,"displaced":0}]}`
	if string(b) != want {
		t.Fatalf("spelling:\n got %s\nwant %s", b, want)
	}
	got, err := ParseStatus(b)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := got.Marshal(); !bytes.Equal(again, b) {
		t.Error("parse then marshal changed the bytes")
	}
	empty := &Status{Format: 1, Time: 1, Portals: []PortalStatus{}}
	if b, err := empty.Marshal(); err != nil || string(b) != `{"format":1,"time":1,"portals":[]}` {
		t.Errorf("empty list: %s %v", b, err)
	}
}

// Proves SPEC §9: the longest report a status document embeds is the envelope
// of a payload of grant.MaxReport bytes.
func TestMaxReportEnvelope(t *testing.T) {
	_, signers := portalKeys(t, 1)
	for _, s := range signers {
		if n := len(envelope(t, s, grant.MaxReport)); n != MaxReportEnvelope {
			t.Errorf("an envelope of a largest payload is %d bytes, MaxReportEnvelope is %d", n, MaxReportEnvelope)
		}
	}
}

// Proves SPEC §9: each rule of the status document's fields has a row; the
// parser and Marshal refuse a document that breaks one.
func TestStatusRules(t *testing.T) {
	keys, signers := portalKeys(t, 3)
	env := envelope(t, signers[keys[0]], 10)
	with := func(f func(s *Status)) *Status {
		s := &Status{Format: 1, Time: 5, Portals: []PortalStatus{
			{PortalKey: keys[0], Connected: true, LastConnected: 5, Report: env},
			{PortalKey: keys[1], LastConnected: 3},
		}}
		f(s)
		return s
	}
	many := make([]PortalStatus, MaxStatusPortals+1)
	manyKeys, _ := portalKeys(t, MaxStatusPortals+1)
	for i := range many {
		many[i] = PortalStatus{PortalKey: manyKeys[i]}
	}
	cases := []struct {
		name string
		s    *Status
		want error
	}{
		{"valid", with(func(*Status) {}), nil},
		// Proves SPEC §9: the format is 1.
		{"format 2", with(func(s *Status) { s.Format = 2 }), ErrFormat},
		{"format 0", with(func(s *Status) { s.Format = 0 }), ErrFormat},
		// Proves SPEC §9: time is at least 1.
		{"time 0", with(func(s *Status) { s.Time = 0 }), ErrInvalid},
		{"time negative", with(func(s *Status) { s.Time = -1 }), ErrInvalid},
		// Proves SPEC §9: the list is never nil, at most 4096 entries.
		{"nil list", with(func(s *Status) { s.Portals = nil }), ErrInvalid},
		{"4096 entries", &Status{Format: 1, Time: 1, Portals: many[:MaxStatusPortals]}, nil},
		{"4097 entries", &Status{Format: 1, Time: 1, Portals: many}, ErrInvalid},
		// Proves SPEC §9: a machine key is an Ed25519 public key in its accepted form.
		{"key empty", with(func(s *Status) { s.Portals[0].PortalKey = "" }), ErrInvalid},
		{"key garbage", with(func(s *Status) { s.Portals[0].PortalKey = "not a key" }), ErrInvalid},
		{"key padded", with(func(s *Status) { s.Portals[1].PortalKey += "=" }), ErrInvalid},
		{"key of the wrong algorithm", with(func(s *Status) { s.Portals[0].PortalKey = strings.Repeat("A", 91) }), ErrInvalid},
		// Proves SPEC §9: keys are in ascending order, none twice.
		{"keys descending", with(func(s *Status) { s.Portals[0], s.Portals[1] = s.Portals[1], s.Portals[0] }), ErrInvalid},
		{"key twice", with(func(s *Status) { s.Portals[1].PortalKey = s.Portals[0].PortalKey }), ErrInvalid},
		// Proves SPEC §9: last_connected is 0 or more; connected needs at least 1.
		{"last negative", with(func(s *Status) { s.Portals[1].LastConnected = -1 }), ErrInvalid},
		{"never seen", with(func(s *Status) { s.Portals[1].LastConnected = 0 }), nil},
		{"connected at 0", with(func(s *Status) { s.Portals[0].LastConnected = 0 }), ErrInvalid},
		// Proves SPEC §9: displaced is 0 to 1 000 000 000.
		{"displaced negative", with(func(s *Status) { s.Portals[0].Displaced = -1 }), ErrInvalid},
		{"displaced at the limit", with(func(s *Status) { s.Portals[0].Displaced = MaxDisplaced }), nil},
		{"displaced over", with(func(s *Status) { s.Portals[0].Displaced = MaxDisplaced + 1 }), ErrInvalid},
		// Proves SPEC §9: a report is an embedded JSON object of at most the
		// size of an envelope of a grant.MaxReport payload.
		{"report a string", with(func(s *Status) { s.Portals[0].Report = json.RawMessage(`"x"`) }), ErrInvalid},
		{"report an array", with(func(s *Status) { s.Portals[0].Report = json.RawMessage(`[]`) }), ErrInvalid},
		{"report null", with(func(s *Status) { s.Portals[0].Report = json.RawMessage(`null`) }), ErrInvalid},
		{"report not JSON", with(func(s *Status) { s.Portals[0].Report = json.RawMessage(`{"a":`) }), ErrInvalid},
		{"report at the limit", with(func(s *Status) { s.Portals[0].Report = fakeEnvelope(MaxReportEnvelope) }), nil},
		{"report over", with(func(s *Status) { s.Portals[0].Report = fakeEnvelope(MaxReportEnvelope + 1) }), ErrInvalid},
	}
	for _, c := range cases {
		b, err := c.s.Marshal()
		if !errors.Is(err, c.want) && !(c.want == nil && err == nil) {
			t.Errorf("%s: Marshal %v, want %v", c.name, err, c.want)
			continue
		}
		if c.want != nil {
			// The parser refuses the same document spelled by hand.
			raw, jerr := json.Marshal(c.s)
			if jerr != nil {
				continue
			}
			if _, perr := ParseStatus(raw); perr == nil {
				t.Errorf("%s: ParseStatus accepted it", c.name)
			}
			continue
		}
		if _, err := ParseStatus(b); err != nil {
			t.Errorf("%s: ParseStatus refused its own document: %v", c.name, err)
		}
	}
}

// Proves SPEC §9: the parser takes only one spelling and no unknown field,
// reads nothing past the size limit, and its errors repeat nothing.
func TestParseStatusRefusals(t *testing.T) {
	good, err := goodStatus(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	s := string(good)
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"valid", good, nil},
		{"empty", nil, ErrSpelling},
		{"not JSON", []byte("secret"), ErrSpelling},
		{"trailing newline", append(bytes.Clone(good), '\n'), ErrSpelling},
		{"trailing value", append(bytes.Clone(good), []byte(`{}`)...), ErrSpelling},
		{"leading space", append([]byte(" "), good...), ErrSpelling},
		{"space after colon", []byte(strings.Replace(s, `"format":1`, `"format": 1`, 1)), ErrSpelling},
		{"space inside the report", []byte(strings.Replace(s, `{"payload"`, `{ "payload"`, 1)), ErrSpelling},
		{"unknown field", []byte(strings.Replace(s, `"format":1,`, `"format":1,"extra":1,`, 1)), ErrSpelling},
		{"unknown field in a machine", []byte(strings.Replace(s, `"displaced":2,`, `"displaced":2,"extra":1,`, 1)), ErrSpelling},
		{"fields reordered", []byte(strings.Replace(s, `"format":1,"time":1700000000`, `"time":1700000000,"format":1`, 1)), ErrSpelling},
		{"number as float", []byte(strings.Replace(s, `"displaced":2`, `"displaced":2.0`, 1)), ErrSpelling},
		{"number as exponent", []byte(strings.Replace(s, `"time":1700000000`, `"time":17e8`, 1)), ErrSpelling},
		{"machines null", []byte(`{"format":1,"time":1,"portals":null}`), ErrInvalid},
		{"machines missing", []byte(`{"format":1,"time":1}`), ErrInvalid},
		{"format 2", []byte(strings.Replace(s, `"format":1`, `"format":2`, 1)), ErrFormat},
		{"a string where a number goes", []byte(strings.Replace(s, `"time":1700000000`, `"time":"1"`, 1)), ErrSpelling},
		{"too long", make([]byte, MaxStatus+1), ErrSize},
	}
	for _, c := range cases {
		got, err := ParseStatus(c.in)
		if c.want == nil {
			if err != nil || got == nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: %v %v, want %v", c.name, got, err, c.want)
		}
		if err != nil && (strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "extra")) {
			t.Errorf("%s: the error repeats the input: %v", c.name, err)
		}
	}
	// A document of exactly the limit is judged by its content, not its size.
	if _, err := ParseStatus(bytes.Repeat([]byte{' '}, MaxStatus)); errors.Is(err, ErrSize) {
		t.Error("a document of exactly MaxStatus bytes was refused for size")
	}
}

// Proves SPEC §9: when the document would exceed 16 MB, reports are left out,
// largest first, until it fits; the rest of each machine's entry stays.
func TestFitStatus(t *testing.T) {
	keys, _ := portalKeys(t, 60)
	s := &Status{Format: 1, Time: 9, Portals: make([]PortalStatus, len(keys))}
	sizes := make([]int, len(keys))
	for i, k := range keys {
		n := MaxReportEnvelope - i*1000 // each a little smaller than the one before
		if i == 30 {
			n = MaxReportEnvelope // a large one late in the list
		}
		sizes[i] = n
		s.Portals[i] = PortalStatus{PortalKey: k, Connected: i%2 == 0, LastConnected: int64(i + 1), Displaced: i, Report: fakeEnvelope(n)}
	}
	if _, err := s.Marshal(); !errors.Is(err, ErrSize) {
		t.Fatalf("the test document should be too large: %v", err)
	}
	b, err := FitStatus(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > MaxStatus {
		t.Fatalf("%d bytes", len(b))
	}
	got, err := ParseStatus(b)
	if err != nil {
		t.Fatal(err)
	}
	smallestLeftOut, largestKept := 1<<30, 0
	var leftOut int
	for i, p := range got.Portals {
		if p.PortalKey != keys[i] || p.Displaced != i || p.LastConnected != int64(i+1) || p.Connected != (i%2 == 0) {
			t.Fatalf("machine %d changed", i)
		}
		if len(p.Report) == 0 {
			leftOut++
			smallestLeftOut = min(smallestLeftOut, sizes[i])
		} else {
			largestKept = max(largestKept, len(p.Report))
		}
	}
	if leftOut == 0 || leftOut > 12 {
		t.Errorf("%d reports left out", leftOut)
	}
	if smallestLeftOut < largestKept {
		t.Errorf("a report of %d bytes was left out while one of %d was kept", smallestLeftOut, largestKept)
	}
	if len(s.Portals[0].Report) == 0 {
		t.Error("FitStatus changed its argument")
	}
	// A document that fits is returned as Marshal writes it.
	small := goodStatus(t)
	want, _ := small.Marshal()
	if got, err := FitStatus(small); err != nil || !bytes.Equal(got, want) {
		t.Errorf("a small document changed: %v", err)
	}
}

// Proves SPEC §9: whatever the status parser accepts is exactly what Marshal
// writes, and the parser never panics.
func FuzzParseStatus(f *testing.F) {
	s := goodStatus(f)
	good, _ := s.Marshal()
	f.Add(good)
	f.Add([]byte(`{"format":1,"time":1,"portals":[]}`))
	f.Add([]byte(`{"format":1,"time":1,"portals":null}`))
	f.Add([]byte(``))
	f.Add([]byte(`{"format":1,"time":1,"portals":[{"portal_key":"x","connected":false,"last_connected":0,"displaced":0,"report":null}]}`))
	f.Add(append(bytes.Clone(good), '\n'))
	f.Fuzz(func(t *testing.T, in []byte) {
		st, err := ParseStatus(in)
		if err != nil {
			if st != nil {
				t.Fatal("a refusal that returns a document")
			}
			return
		}
		again, err := st.Marshal()
		if err != nil || !bytes.Equal(again, in) {
			t.Fatal("an accepted document does not marshal to its own bytes")
		}
	})
}
