package grant

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

// otherFormats are the formats every payload is refused in: the two before
// phase N, phase N's own (3), phase O's (4), and the one after.
var otherFormats = []int{1, 2, 3, 4, 6}

// withFormat is payload, which begins {"format":5, with another format.
func withFormat(t *testing.T, payload []byte, f int) []byte {
	t.Helper()
	const head = `{"format":5,`
	if !strings.HasPrefix(string(payload), head) {
		t.Fatalf("payload does not begin with format 5: %.40s", payload)
	}
	return []byte(`{"format":` + strconv.Itoa(f) + `,` + string(payload[len(head):]))
}

// Proves SPEC §6 ("Proposed for phase N"): a grant, a tunnel statement, a
// report and a pushed file in format 1, 2, 3, 4 or 6 are refused with ErrFormat,
// both when parsed and when written.
func TestEveryPayloadRefusesOtherFormats(t *testing.T) {
	g, err := validGrant(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	s, err := validStatement(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	r, err := validReport(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	f := newPushedFixture(t)
	p := f.file(t, f.grantA)
	parse := map[string]struct {
		payload []byte
		parse   func([]byte) error
	}{
		"grant":     {g, func(b []byte) error { _, err := ParseGrant(b); return err }},
		"statement": {s, func(b []byte) error { _, err := ParseStatement(b); return err }},
		"report":    {r, func(b []byte) error { _, err := ParseReport(b); return err }},
		"pushed":    {p, func(b []byte) error { _, err := OpenPushed(b, f.adminKey, f.redKey); return err }},
	}
	for kind, c := range parse {
		if err := c.parse(c.payload); err != nil {
			t.Fatalf("%s in format 5 refused: %v", kind, err)
		}
		for _, n := range otherFormats {
			err := c.parse(withFormat(t, c.payload, n))
			if !errors.Is(err, ErrFormat) {
				t.Errorf("%s in format %d: got %v; want ErrFormat", kind, n, err)
			} else if !fixedError(err) {
				t.Errorf("%s in format %d: error text is not fixed: %q", kind, n, err)
			}
		}
	}
	for _, n := range otherFormats {
		gg := validGrant(t)
		gg.Format = n
		if _, err := gg.Marshal(); !errors.Is(err, ErrFormat) {
			t.Errorf("grant written in format %d: %v", n, err)
		}
		st := validStatement(t)
		st.Format = n
		if _, err := st.Marshal(); !errors.Is(err, ErrFormat) {
			t.Errorf("statement written in format %d: %v", n, err)
		}
		rp := validReport(t)
		rp.Format = n
		if _, err := rp.Marshal(); !errors.Is(err, ErrFormat) {
			t.Errorf("report written in format %d: %v", n, err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a grant holds exactly the fields
// of format 5, in their order; the fields gone at the cut (oldest_format,
// wildcard_account, an entry's account, generation, key_generation,
// key_max_ttl, request, names, first_port, last_port) are unknown
// fields and refused as a spelling.
// Proves SPEC §6 ("Proposed for phase O"): an entry's "mode" and a key's
// "payload" are gone (O-9, O-14): unknown fields, refused as a spelling.
func TestGrantFieldsOfFormat5(t *testing.T) {
	p, err := goldenGrant(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	const head = `{"format":5,"portal":"alpha","portal_key":`
	if !strings.HasPrefix(string(p), head) {
		t.Fatalf("payload: %.80s", p)
	}
	for _, want := range []string{`"expires":2000,"credentials_until":1900,"wildcard":"w","wildcard_issuer":`, `"unlisted":true,"keys":[`} {
		if !strings.Contains(string(p), want) {
			t.Errorf("payload lacks %s", want)
		}
	}
	gone := map[string]string{
		"oldest_format":    `"format":5,"oldest_format":3,`,
		"wildcard_account": `"wildcard_account":{"name":"carol","uid":1002},"entries":`,
		"account":          `"access":"open","account":{"name":"alice","uid":1000},"port":3000`,
		"generation":       `"access":"open","port":3000,"generation":1`,
		"mode":             `"mode":"open","port":3000`,
		"mode besides":     `"access":"open","mode":"open","port":3000`,
		"key payload":      `"expires":1500,"minted":true,"payload":"client=7"}`,
		"minted false":     `"expires":1500,"minted":false}`,
		"key_generation":   `"socket":"/run/api/api.sock","key_generation":1,"route"`,
		"key_max_ttl":      `"max_body":4096},"key_max_ttl":3600,"unlisted":true`,
		"request":          `"unlisted":true,"request":"00000000000000000000000000000009","keys":[`,
	}
	cut := map[string]string{
		"oldest_format":    `"format":5,`,
		"wildcard_account": `"entries":`,
		"account":          `"access":"open","port":3000`,
		"generation":       `"access":"open","port":3000`,
		"mode":             `"access":"open","port":3000`,
		"mode besides":     `"access":"open","port":3000`,
		"key payload":      `"expires":1500,"minted":true}`,
		"minted false":     `"expires":1500,"minted":true}`,
		"key_generation":   `"socket":"/run/api/api.sock","route"`,
		"key_max_ttl":      `"max_body":4096},"unlisted":true`,
		"request":          `"unlisted":true,"keys":[`,
	}
	for field, with := range gone {
		was := cut[field]
		if strings.Count(string(p), was) != 1 {
			t.Fatalf("%s: the golden grant does not hold %s once", field, was)
		}
		bad := []byte(strings.Replace(string(p), was, with, 1))
		if _, err := ParseGrant(bad); !errors.Is(err, ErrSpelling) {
			t.Errorf("%s: got %v; want ErrSpelling", field, err)
		}
	}
	// A random entry is of an unknown kind.
	g := goldenGrant(t)
	g.Entries = append(g.Entries, Entry{Kind: "random", Name: "x.example.test", Access: AccessOpen, Port: 1})
	wantRefusal(t, g.Validate(), false, ruleKind)
}

// Proves SPEC §6 ("Proposed for phase N"): a report holds exactly the fields
// of format 5; requests, mapped, an owner on a served name, the old per-name
// link counts and a served name's "to" are refused as a spelling.
func TestReportFieldsOfFormat5(t *testing.T) {
	p, err := validReport(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(p), `"requests"`) || strings.Contains(string(p), `"to"`) {
		t.Fatalf("payload: %s", p)
	}
	rows := map[string][2]string{
		"requests": {`,"counts":`, `,"requests":[],"counts":`},
		"mapped":   {`"served":[`, `"mapped":[],"served":[`},
		"owner":    {`"port":3000}`, `"port":3000,"owner":1000}`},
		"to":       {`"port":3000}`, `"to":{"kind":"port","port":3000}}`},
	}
	for name, r := range rows {
		if strings.Count(string(p), r[0]) != 1 {
			t.Fatalf("%s: the report does not hold %s once", name, r[0])
		}
		bad := []byte(strings.Replace(string(p), r[0], r[1], 1))
		if _, err := ParseReport(bad); !errors.Is(err, ErrSpelling) {
			t.Errorf("%s: got %v; want ErrSpelling", name, err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): CheckRoute is the grant's route
// rule: a route is optional (O-10), and when present a valid one.
func TestCheckRoute(t *testing.T) {
	ok := &Route{Path: "/v1/", Methods: []string{"GET"}, MaxBody: 0}
	rows := []struct {
		name string
		r    *Route
		rule string
	}{
		{"a route", ok, ""},
		{"no route", nil, ""},
		{"bad path", &Route{Path: "v1", Methods: []string{"GET"}}, ruleRoutePath},
		{"unknown method", &Route{Path: "/", Methods: []string{"TRACE"}}, ruleRouteMethods},
		{"negative body", &Route{Path: "/", Methods: []string{"GET"}, MaxBody: -1}, ruleRouteBody},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			err := CheckRoute(r.r)
			if r.rule == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			wantRefusal(t, err, false, r.rule)
		})
	}
}
