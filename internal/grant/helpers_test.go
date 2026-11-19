package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/signed"
)

// allRules lists every fixed rule text, so a test can tell that an error is
// one of the package's fixed texts and holds no input.
func allRules() []string {
	return []string{
		ruleNil, rulePortal, ruleKey, ruleTunnel, ruleSerial,
		ruleSigned, ruleExpires, ruleWildcard, ruleWildcardRsvd, ruleWildcardZone,
		ruleEntriesNil, ruleKind, ruleStaticName, ruleStaticRsvd, ruleStaticWild,
		ruleFixedNoWild, ruleFixedName, ruleAccess, rulePort,
		ruleNamesDup, ruleOrder,
		ruleReportTime, ruleHeldSerial, ruleHeldHash, ruleCertsNil, ruleCertsMany, ruleCertName,
		ruleCertNumber, ruleCertError, ruleCertDup, ruleCertOrder, ruleRefusalWhat,
		ruleRefusalSerial, ruleRefusalReason, ruleRefusalTime, ruleLinksNil,
		ruleLinksReported, ruleLinkRowID, ruleLinkCount, ruleLinkDup, ruleLinkOrder, ruleLinksFrom,
		ruleTunnelStmt, rulePortalKeyDup, ruleStmtKey, ruleNameHeld,
		ruleOtherPush,
		ruleServedNil, ruleServedMany, ruleServedName, ruleServedDup,
		ruleServedOrder, ruleServedDest, ruleServedPort, ruleServedSocket,
		ruleTooManyNames, ruleDestOne, ruleSocketPath, ruleServedPath, ruleStateWord,
		ruleRoutePath, ruleRouteMethods, ruleRouteBody, ruleUnlisted,
		ruleIssuerNoWild, ruleIssuerForm, ruleIssuerUnlistedOnly,
		ruleUnlistedOpen,
		ruleCredentialsUntil,
		ruleCredentialIDDup, ruleCredentialHashDup, ruleCredentialID, ruleCredentialHash,
		ruleKeysPlace, ruleLinksPlace, ruleKeysMany, ruleLinksGrant, ruleLinksMany, ruleKeysOrder, ruleLinksOrder,
		ruleKeyExpires, rulePayload, ruleLinkSince, ruleLinkExpires, ruleLinkWindow,
		ruleLinkUses, ruleLinkSession, ruleLinkIdle,
		ruleWildportName, ruleWildportRsvd, ruleWildportWild, ruleWildportStatic, ruleWildportOpen,
		ruleWildportRoute, ruleWildportUnlisted, ruleWildportKeys, ruleWildportLinks, ruleWildportIssuer,
		ruleIssuerPlace, ruleAuthoritiesMany, ruleAuthorityName, ruleAuthoritiesOrder, ruleNetworkWord,
	}
}

// fixedError reports whether err's text is one of the package's fixed texts.
func fixedError(err error) bool {
	text := err.Error()
	for _, e := range []error{ErrSize, ErrSpelling, ErrFormat} {
		if text == e.Error() {
			return true
		}
	}
	for _, r := range allRules() {
		if text == ErrInvalid.Error()+": "+r {
			return true
		}
	}
	return false
}

// wantRefusal checks that err is the refusal expected: ErrFormat, or ErrInvalid
// with exactly the rule text; and that its text is fixed.
func wantRefusal(t *testing.T, err error, format bool, rule string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; want refusal %q", rule)
	}
	if !fixedError(err) {
		t.Fatalf("error text is not a fixed text: %q", err.Error())
	}
	if format {
		if !errors.Is(err, ErrFormat) {
			t.Fatalf("got %v; want ErrFormat", err)
		}
		return
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v; want ErrInvalid", err)
	}
	if err.Error() != ErrInvalid.Error()+": "+rule {
		t.Fatalf("got %q; want rule %q", err.Error(), rule)
	}
}

func newEd25519(t testing.TB) signed.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.Ed25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newAdmin(t testing.TB) signed.Signer {
	t.Helper()
	pem, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.ECDSASignerFromPEM(pem)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newKeyText(t testing.TB) string {
	t.Helper()
	return newEd25519(t).Public().String()
}

func validGrant(t testing.TB) *Grant {
	t.Helper()
	return &Grant{
		Format:           Format,
		Portal:           "alpha",
		PortalKey:        newKeyText(t),
		Tunnel:           "tunnel.example.test",
		Serial:           7,
		Signed:           1000,
		Expires:          2000,
		CredentialsUntil: 2000,
		Wildcard:         "w",
		Entries: []Entry{
			{Kind: KindFixed, Name: "a.w.example.test", Access: AccessRestricted, Port: 8080},
			{Kind: KindStatic, Name: "app.example.test", Access: AccessOpen, Port: 3000},
			{Kind: KindFixed, Name: "b.w.example.test", Access: AccessOpen, Port: 8081},
			{Kind: KindStatic, Name: "web.example.test", Access: AccessRestricted, Port: 3001},
		},
	}
}

func validStatement(t testing.TB) *Statement {
	t.Helper()
	return &Statement{
		Format:    Format,
		Tunnel:    "tunnel.example.test",
		TunnelKey: newKeyText(t),
		Serial:    3,
		Signed:    1000,
		Expires:   2000,
	}
}

func hexID(n int) string {
	return fmt.Sprintf("%032x", n)
}

func validReport(t testing.TB) *Report {
	t.Helper()
	return &Report{
		Format:       Format,
		PortalKey:    newKeyText(t),
		Time:         1500,
		StateCreated: 500,
		Grant:        &Held{Serial: 7, Hash: Hash([]byte("a grant"))},
		Statement:    &Held{Serial: 3, Hash: Hash([]byte("a statement"))},
		Certificates: []Certificate{
			{Name: "app.example.test", NotAfter: 9000, LastAttempt: 800},
			{Name: "w.example.test", Wildcard: true, LastAttempt: 900, Failures: 2, LastError: "challenge timed out"},
		},
		LastRefusal: &Refusal{What: "grant", Serial: 2, Reason: "serial too old", Time: 1400},
		Links: []LinkUse{
			{ID: hexID(10), Used: 1, Sessions: 2},
			{ID: hexID(11)},
		},
		LinksFrom: 4,
		Counts:    Counts{GrantsRefused: 1, Displacements: 2, Alarms: 3},
		Served: []Served{
			{Name: "a.w.example.test", Port: 8080, Connect: WordOK},
			{Name: "app.example.test", Port: 3000},
			{Name: "s.w.example.test", Socket: "/run/svc/svc.sock", Path: WordOK, Connect: WordNothingListening},
			{Name: "web.example.test", Port: 3001},
		},
	}
}

// backslashU builds a JSON unicode escape without typing a backslash-u.
func backslashU(hex string) string { return string(rune(92)) + "u" + hex }

// spellingVariants returns payloads, each a valid payload spelled another way.
// esc is a substring of the payload whose first letter may be escaped.
func spellingVariants(valid []byte, esc string, nullVariant []byte) map[string][]byte {
	p := string(valid)
	const head = `{"format":5,`
	if !strings.HasPrefix(p, head) {
		panic("payload does not start with format")
	}
	rest := p[len(head):]
	cut := strings.Index(rest, `,"`)
	second, tail := rest[:cut], rest[cut:]
	escaped := strings.Replace(p, esc, backslashU(fmt.Sprintf("%04x", esc[0]))+esc[1:], 1)
	v := map[string][]byte{
		"trailing newline":    []byte(p + "\n"),
		"leading space":       []byte(" " + p),
		"space after colon":   []byte(strings.Replace(p, `":`, `": `, 1)),
		"swapped fields":      []byte("{" + second + `,"format":5` + tail),
		"repeated same":       []byte(head + `"format":5,` + rest),
		"repeated different":  []byte(`{"format":2,"format":5,` + rest),
		"unknown field":       []byte(head + `"zzz":1,` + rest),
		"unicode escape":      []byte(escaped),
		"number 3.0":          []byte(strings.Replace(p, `"format":5,`, `"format":5.0,`, 1)),
		"number 3e0":          []byte(strings.Replace(p, `"format":5,`, `"format":5e0,`, 1)),
		"second value":        []byte(p + p),
		"second value spaced": []byte(p + " {}"),
		"empty input":         {},
		"null":                []byte("null"),
		"array":               []byte("[" + p + "]"),
		"empty array":         []byte("[]"),
		"number":              []byte("1"),
		"deeply nested":       []byte(`{"format":` + strings.Repeat("[", 100000)),
		"unterminated":        []byte(p[:len(p)-1]),
		"overflowing number":  []byte(strings.Replace(p, `"format":5,`, `"format":99999999999999999999999,`, 1)),
		"negative number":     []byte(strings.Replace(p, `"format":5,`, `"format":-3,`, 1)),
		"capitalised field":   []byte(strings.Replace(p, `"format":`, `"Format":`, 1)),
	}
	if nullVariant != nil {
		v["null list"] = nullVariant
	}
	return v
}

func checkRefused(t *testing.T, name string, err error, want error, input []byte) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: accepted", name)
	}
	if !errors.Is(err, want) {
		t.Fatalf("%s: got %v; want %v", name, err, want)
	}
	if !fixedError(err) {
		t.Fatalf("%s: error text is not fixed: %q", name, err.Error())
	}
	if len(input) > 8 && strings.Contains(err.Error(), string(input[:8])) {
		t.Fatalf("%s: error repeats the input", name)
	}
}

// variantWant is the error a spelling variant is refused with. Most are
// ErrSpelling; the size limit and the validation rules come first where the
// contract's order puts them: a null list fails Validate (ErrInvalid) and a
// negative format is not a format (ErrFormat).
func variantWant(name string, in []byte, limit int) error {
	switch {
	case len(in) > limit:
		return ErrSize
	case name == "null list":
		return ErrInvalid
	case name == "negative number":
		return ErrFormat
	}
	return ErrSpelling
}

func equalBytes(t *testing.T, a, b []byte) {
	t.Helper()
	if !bytes.Equal(a, b) {
		t.Fatalf("bytes differ:\n%s\n%s", a, b)
	}
}
