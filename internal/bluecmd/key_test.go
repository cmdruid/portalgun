package bluecmd

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
)

func keyMadeAnswer(t *testing.T, expires int64) []byte {
	t.Helper()
	b, err := (&control.KeyMade{ID: stubID, Key: stubToken, Expires: expires}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Proves SPEC §6 ("Proposed for phase K", K-18, K-87): `key new` prints the
// key once, alone on a line of standard output; the identifier, the
// expiry ("until revoked" when none) and the advice go to standard error,
// which never holds the key.
func TestKeyNewPrintsKeyOnce(t *testing.T) {
	for _, c := range []struct {
		expires int64
		want    string
	}{
		{1_800_000_000, "2027-01-15T08:00:00Z"},
		{0, "until revoked"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return keyMadeAnswer(t, c.expires) })
		r := runMain(t, "key", "new", "api.example.test", "--control", path)
		if r.code != 0 || r.stdout != stubToken+"\n" {
			t.Fatalf("exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
		}
		if strings.Count(r.stdout+r.stderr, stubToken) != 1 {
			t.Fatalf("the key is not shown exactly once: %q %q", r.stdout, r.stderr)
		}
		wantErr := "key " + stubID + ", expires " + c.want + "\n"
		if !strings.HasPrefix(r.stderr, wantErr) || !strings.Contains(r.stderr, "https://api.example.test/") ||
			!strings.Contains(r.stderr, "X-Portalgun-Key") || !strings.Contains(r.stderr, "out of logs") {
			t.Fatalf("stderr %q", r.stderr)
		}
		if g := got(); len(g) != 1 || g[0].Kind != control.RequestKeyNew || g[0].Name.String() != "api.example.test" || g[0].TTL != 0 || g[0].Payload != "" {
			t.Fatalf("asked %+v", g)
		}
	}
}

// Proves SPEC §6 (K-71, K-23): `key new` sends --ttl in seconds and the
// payload, from --payload or --payload-file; a ttl beyond ten years, a bad
// duration, both payload flags, or a payload that cannot be carried is
// refused before anything is sent.
func TestKeyNewOptions(t *testing.T) {
	file := filepath.Join(t.TempDir(), "p")
	if err := os.WriteFile(file, []byte("ada\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args    []string
		stdin   string
		ttl     int64
		payload string
	}{
		{[]string{"--ttl", "2h"}, "", 7200, ""},
		{[]string{"--payload", "x y"}, "", 0, "x y"},
		{[]string{"--payload-file", file}, "", 0, "ada"},
		{[]string{"--payload-file", "-", "--ttl", "1d"}, "std\n", 86400, "std"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return keyMadeAnswer(t, 0) })
		r := runMainIn(t, c.stdin, append([]string{"key", "new", "api.example.test", "--control", path}, c.args...)...)
		g := got()
		if r.code != 0 || len(g) != 1 || g[0].TTL != c.ttl || g[0].Payload != c.payload {
			t.Errorf("%q: exit %d, sent %+v, stderr %q", c.args, r.code, g, r.stderr)
		}
	}
	for _, c := range []struct {
		args   []string
		stderr string
	}{
		{[]string{"--ttl", "3651d"}, "usage: " + formsKey + "\n"},
		{[]string{"--ttl", "1h30m"}, "usage: " + formsKey + "\n"},
		{[]string{"--payload", "a", "--payload-file", file}, "usage: " + formsKey + "\n"},
		{[]string{"--payload", strings.Repeat("a", 1025)}, "portal-blue: the payload must be at most 1024 bytes of printable ASCII\n"},
		{[]string{"--payload-file", filepath.Join(t.TempDir(), "none")}, "portal-blue: the payload file cannot be read\n"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return keyMadeAnswer(t, 0) })
		r := runMain(t, append([]string{"key", "new", "api.example.test", "--control", path}, c.args...)...)
		if r.code != 2 || r.stdout != "" || r.stderr != c.stderr || len(got()) != 0 {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", c.args[0], r.code, r.stdout, r.stderr)
		}
	}
}

// Proves SPEC §6 and AGENTS.md rule 2: each refusal of a key command is a
// fixed sentence, exit 1, nothing on standard output, and a hostile answer
// is not repeated.
func TestKeyRefusals(t *testing.T) {
	for _, c := range []struct{ reason, want string }{
		{control.ReasonNotAllowed, "portal-blue: this account may not manage keys for that portal\n"},
		{control.ReasonNotLinkName, "portal-blue: that portal does not have key access in force\n"},
		{control.ReasonNotSaved, "portal-blue: the service could not make the key, so none was made\n"},
		{control.ReasonOptionsNotAllowed, "portal-blue: the service refused the options: --ttl at most the longest life the name allows, --payload at most 1024 bytes of printable ASCII not beginning or ending with a space\n"},
		{control.ReasonTooManyKeys, "portal-blue: the portal has the most keys it may have; revoke one first\n"},
		{control.ReasonNoSuchKey, "portal-blue: the portal has no key with that identifier\n"},
		{control.ReasonNotAdmitted, "portal-blue: the service refused: caller not admitted\n"},
	} {
		b := refusalBytes(t, c.reason)
		path, _ := stubLinks(t, func(control.Request) []byte { return b })
		for _, args := range [][]string{
			{"key", "new", "api.example.test"},
			{"key", "list", "api.example.test"},
			{"key", "revoke", "api.example.test", stubID},
			{"key", "revoke", "api.example.test", "--all"},
		} {
			r := runMain(t, append(args, "--control", path)...)
			want := c.want
			if c.reason == control.ReasonNotSaved && args[1] == "revoke" {
				continue // told as the revocation's own line, below
			}
			if r.code != 1 || r.stdout != "" || r.stderr != want {
				t.Errorf("%s %v: exit %d, stdout %q, stderr %q", c.reason, args[1], r.code, r.stdout, r.stderr)
			}
		}
	}
	for _, answer := range [][]byte{
		[]byte(`{"id":"` + stubID + `","key":"short","expires":0}`),
		[]byte(`{"refused":"SECRET \u001b[2J"}`),
	} {
		path, _ := stubLinks(t, func(control.Request) []byte { return answer })
		r := runMain(t, "key", "new", "api.example.test", "--control", path)
		if r.code != 1 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || strings.Contains(r.stderr, "\x1b") {
			t.Errorf("exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
		}
	}
}

// Proves SPEC §6 (K-87): `key list` prints a line for each key with its
// identifier, when it was made, its expiry and its payload, and never a key.
func TestKeyListLines(t *testing.T) {
	b, err := (&control.KeyList{Keys: []control.KeyInfo{
		{ID: listID1, Made: 1_800_000_000, Expires: 1_800_003_600, Payload: "ada lovelace"},
		{ID: listID2, Made: 1_800_000_100, Expires: 0, Payload: ""},
	}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path, got := stubLinks(t, func(control.Request) []byte { return b })
	r := runMain(t, "key", "list", "api.example.test", "--control", path)
	want := "key\t" + listID1 + "\tmade 2027-01-15T08:00:00Z\texpires 2027-01-15T09:00:00Z\tpayload ada lovelace\n" +
		"key\t" + listID2 + "\tmade 2027-01-15T08:01:40Z\texpires until revoked\tpayload \n"
	if r.code != 0 || r.stdout != want || r.stderr != "" || strings.Contains(r.stdout, stubToken) {
		t.Fatalf("exit %d\nstdout %q\nwant   %q\nstderr %q", r.code, r.stdout, want, r.stderr)
	}
	if g := got(); len(g) != 1 || g[0].Kind != control.RequestKeyList {
		t.Fatalf("asked %+v", g)
	}
	path, _ = stubLinks(t, func(control.Request) []byte { return []byte(`{"keys":[]}`) })
	if r := runMain(t, "key", "list", "api.example.test", "--control", path); r.code != 0 || r.stdout != "" || r.stderr != "" {
		t.Fatalf("empty: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
}

// Proves SPEC §6: `key revoke` sends the identifier or asks for all, prints
// what was revoked, and says so, with exit 1, when the revocation could not
// be saved; a bad identifier or both forms is a usage error.
func TestKeyRevoke(t *testing.T) {
	ok1, _ := (&control.KeysRevoked{Revoked: 1, Saved: true}).Marshal()
	ok3, _ := (&control.KeysRevoked{Revoked: 3, Saved: true}).Marshal()
	unsaved, _ := (&control.KeysRevoked{Revoked: 2, Saved: false}).Marshal()
	for _, c := range []struct {
		args   []string
		answer []byte
		kind   control.RequestKind
		code   int
		stdout string
		stderr string
	}{
		{[]string{"api.example.test", stubID}, ok1, control.RequestKeyRevoke, 0, "revoked 1 key\n", ""},
		{[]string{"api.example.test", "--all"}, ok3, control.RequestKeyRevokeAll, 0, "revoked 3 keys\n", ""},
		{[]string{"--all", "api.example.test"}, ok3, control.RequestKeyRevokeAll, 0, "revoked 3 keys\n", ""},
		{[]string{"api.example.test", "--all"}, unsaved, control.RequestKeyRevokeAll, 1, "revoked 2 keys\n", "portal-blue: " + keyNotSavedInForce + "\n"},
		{[]string{"api.example.test", "--all"}, refusalBytes(t, control.ReasonNotSaved), control.RequestKeyRevokeAll, 1, "", "portal-blue: " + keyNotSavedInForce + "\n"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return c.answer })
		r := runMain(t, append([]string{"key", "revoke", "--control", path}, c.args...)...)
		g := got()
		if r.code != c.code || r.stdout != c.stdout || r.stderr != c.stderr || len(g) != 1 || g[0].Kind != c.kind {
			t.Errorf("%q: exit %d, stdout %q, stderr %q, sent %+v", c.args, r.code, r.stdout, r.stderr, g)
		}
	}
	for _, args := range [][]string{
		{"key", "revoke"},
		{"key", "revoke", "api.example.test"},
		{"key", "revoke", "api.example.test", "SECRET"},
		{"key", "revoke", "api.example.test", stubID, "--all"},
		{"key", "new"},
		{"key", "list"},
		{"key"},
		{"key", "SECRET"},
	} {
		r := runMain(t, args...)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || !strings.HasPrefix(r.stderr, "usage: ") {
			t.Errorf("%q: exit %d, stderr %q", args, r.code, r.stderr)
		}
	}
}

// Proves SPEC §6: each error of blue's key requests maps to the fixed
// reason of its link counterpart, and an unknown error gets no answer.
func TestKeyRefusalFor(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{blue.ErrKeyNotAllowed, control.ReasonNotAllowed},
		{blue.ErrNotKeyName, control.ReasonNotLinkName},
		{blue.ErrKeyNotMade, control.ReasonNotSaved},
		{blue.ErrKeyOptions, control.ReasonOptionsNotAllowed},
		{blue.ErrKeysFull, control.ReasonTooManyKeys},
		{blue.ErrNoSuchKey, control.ReasonNoSuchKey},
	} {
		got, err := control.ParseRefusal(keyRefusalFor(c.err))
		if err != nil || got.Refused != c.want {
			t.Errorf("%v: %v %v; want %q", c.err, got, err, c.want)
		}
	}
	if keyRefusalFor(errors.New("SECRET")) != nil {
		t.Fatal("an unknown error was answered")
	}
}

const (
	selfAcct  = 500
	ownerAcct = 1000
	otherAcct = 1001
)

// Proves SPEC §6 (K-56): a door name is shown only to root, to blue's own
// account and to the name's account; any other name to every caller.
func TestShowsName(t *testing.T) {
	door := blue.NameState{Name: "d.example.test", Door: true, HasOwner: true, OwnerUID: ownerAcct}
	plain := blue.NameState{Name: "p.example.test", HasOwner: true, OwnerUID: ownerAcct}
	unowned := blue.NameState{Name: "u.example.test", Door: true}
	for _, c := range []struct {
		what   string
		caller uint32
		s      blue.NameState
		want   bool
	}{
		{"root, door", 0, door, true},
		{"blue's account, door", selfAcct, door, true},
		{"the name's account, door", ownerAcct, door, true},
		{"another account, door", otherAcct, door, false},
		{"root, not a door", 0, plain, true},
		{"blue's account, not a door", selfAcct, plain, true},
		{"the name's account, not a door", ownerAcct, plain, true},
		{"another account, not a door", otherAcct, plain, true},
		{"another account, door without owner", otherAcct, unowned, false},
		{"root, door without owner", 0, unowned, true},
		{"uid 0 owner is not everyone", otherAcct, blue.NameState{Door: true, HasOwner: true, OwnerUID: 0}, false},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal with an account of its own (ownerAcct) is not shown to the wildcard's account (otherAcct).
		{"the wildcard's account, another account's unlisted portal", otherAcct, door, false},
	} {
		if got := showsName(c.caller, selfAcct, c.s); got != c.want {
			t.Errorf("%s: %v; want %v", c.what, got, c.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the names answer the wildcard's
// account gets on a machine where another account owns an unlisted portal
// under the wildcard is byte for byte the answer it gets where that portal
// does not exist; the portal's own account, root and blue's own account see
// it.
func TestNamesHideUnlistedFromWildcard(t *testing.T) {
	const wildAcct = otherAcct
	with := overviewForNames()
	without := overviewForNames()
	without.Names = without.Names[:len(without.Names)-1]
	if !with.Names[len(with.Names)-1].Door || with.Names[len(with.Names)-1].OwnerUID != ownerAcct {
		t.Fatal("the overview's last name is not the unlisted portal of ownerAcct")
	}
	marshal := func(o blue.Overview, caller uint32) string {
		b, err := namesAnswer(o, caller).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if a, b := marshal(with, wildAcct), marshal(without, wildAcct); a != b {
		t.Fatalf("the wildcard's account sees a difference:\n%s\n%s", a, b)
	}
	for _, caller := range []uint32{ownerAcct, 0, selfAcct} {
		if !strings.Contains(marshal(with, caller), with.Names[len(with.Names)-1].Name) {
			t.Errorf("%d does not see the unlisted portal", caller)
		}
	}
}

func overviewForNames() blue.Overview {
	return blue.Overview{
		TunnelUp: true,
		Grant:    &blue.GrantSummary{Serial: 3, Signed: 1_800_000_000, Expires: 1_802_592_000},
		Self:     selfAcct,
		Zone:     "example.test",
		Names: []blue.NameState{
			{Name: "a.example.test", Mode: grant.ModeOpen, Port: 8080, Served: true, HasOwner: true, OwnerUID: ownerAcct},
			{Name: "b.example.test", Mode: grant.ModeKey, Socket: "api", Served: true, HasOwner: true, OwnerUID: ownerAcct},
			{Name: "c.example.test", Mode: grant.ModeLinkKey, Port: 8081, HasOwner: true, OwnerUID: ownerAcct},
			{Name: "d.example.test", Mode: grant.ModeLink, Port: 8082, HasOwner: true, OwnerUID: ownerAcct},
			{Name: "zdoorzdoorzdoorzdoorzdoorz.example.test", Mode: grant.ModeKey, Socket: "hidden", Door: true, Served: true, HasOwner: true, OwnerUID: ownerAcct},
		},
	}
}

// namesAs runs `portal-blue portals` against a control socket whose handler
// answers as the service does (namesAnswer), for a caller with account
// number uid.
func namesAs(t *testing.T, uid uint32) result {
	t.Helper()
	path := sockPath(t)
	s, err := control.Listen(control.Config{
		Path:   path,
		Caller: func(*net.UnixConn) (control.Caller, bool) { return control.Caller{UID: uid}, true },
		Handler: func(c control.Caller, r control.Request) []byte {
			switch r.Kind {
			case control.RequestNames:
				return answer(namesAnswer(overviewForNames(), c.UID).Marshal())
			case control.RequestPending:
				return answer(pendingAnswer(nil).Marshal())
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return runMain(t, "portals", "--control", path)
}

// Proves SPEC §6 (K-56): `portals` leaves an unlisted portal out of the
// answer for every caller but root, blue's own account and the portal's
// account, with no blank row; the four access words and a socket
// destination are shown, and the unlisted portal is marked as such.
func TestPortalsUnlistedAndDestinations(t *testing.T) {
	for _, c := range []struct {
		uid  uint32
		door bool
	}{{0, true}, {selfAcct, true}, {ownerAcct, true}, {otherAcct, false}} {
		r := namesAs(t, c.uid)
		if r.code != 0 {
			t.Fatalf("uid %d: exit %d: %s", c.uid, r.code, r.stderr)
		}
		if got := strings.Contains(r.stdout, "zdoor"); got != c.door {
			t.Errorf("uid %d: door shown %v; want %v\n%s", c.uid, got, c.door, r.stdout)
		}
		if strings.Contains(r.stdout, "unlisted") != c.door {
			t.Errorf("uid %d: the unlisted mark is wrong\n%s", c.uid, r.stdout)
		}
		if strings.Contains(r.stdout, "hidden") != c.door {
			t.Errorf("uid %d: the door's socket is told wrongly\n%s", c.uid, r.stdout)
		}
		lines := strings.Count(strings.TrimRight(r.stdout, "\n"), "\n") + 1
		want := 3 + 5 // tunnel, grant, header, and the names shown
		if !c.door {
			want--
		}
		if lines != want {
			t.Errorf("uid %d: %d lines, want %d\n%s", c.uid, lines, want, r.stdout)
		}
		flat := strings.Join(strings.Fields(r.stdout), " ")
		for _, w := range []string{"DESTINATION", "a.example.test public 8080 yes", "b.example.test key socket api yes", "c.example.test link+key 8081 no", "d.example.test link 8082 no"} {
			if !strings.Contains(flat, w) {
				t.Errorf("uid %d: output lacks %q\n%s", c.uid, w, r.stdout)
			}
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): when the answer to a key request
// carries the route's path, `key new` prints the whole address
// https://<name>/<key><path> alone on the first line of standard output, and
// the identifier, expiry and the warning that the address is the credential
// on standard error, which does not hold the key (L-25).
func TestKeyNewPrintsTheWholeAddress(t *testing.T) {
	for _, path := range []string{"/v1/hook", "/", "/v1/"} {
		b, err := (&control.KeyMade{ID: stubID, Key: stubToken, Expires: 1_800_000_000, Path: path}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		stub, got := stubLinks(t, func(control.Request) []byte { return b })
		r := runMain(t, "key", "new", "api.example.test", "--control", stub)
		want := "https://api.example.test/" + stubToken + path + "\n"
		if r.code != 0 || r.stdout != want {
			t.Fatalf("%q: exit %d, stdout %q, stderr %q", path, r.code, r.stdout, r.stderr)
		}
		if strings.Contains(r.stderr, stubToken) || !strings.HasPrefix(r.stderr, "key "+stubID+", expires 2027-01-15T08:00:00Z\n") ||
			!strings.Contains(r.stderr, "the address is the credential") || !strings.Contains(r.stderr, "out of logs") {
			t.Fatalf("%q: stderr %q", path, r.stderr)
		}
		if g := got(); len(g) != 1 || g[0].Kind != control.RequestKeyNew {
			t.Fatalf("asked %+v", g)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): a route path in the answer that
// is not a plain path is refused by validation: nothing is printed, a key
// that is not shown cannot leak, and the line is the fixed one (L-25).
func TestKeyNewRefusesAPathThatIsNotPlain(t *testing.T) {
	for _, path := range []string{"v1", "/a/../b", "/a?x", "/a//b", "/a%2fb", "/" + strings.Repeat("a", 300)} {
		raw := `{"id":"` + stubID + `","key":"` + stubToken + `","expires":0,"path":"` + path + `"}`
		stub, _ := stubLinks(t, func(control.Request) []byte { return []byte(raw) })
		r := runMain(t, "key", "new", "api.example.test", "--control", stub)
		if r.code != 1 || r.stdout != "" || r.stderr != "portal-blue: the service's answer is not in the accepted form\n" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", path, r.code, r.stdout, r.stderr)
		}
	}
}
