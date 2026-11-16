package blue

import (
	"strconv"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
)

func TestAccountNamed(t *testing.T) {
	for _, tc := range []struct {
		what   string
		passwd string
		uid    uint32
		want   string
	}{
		// Proves SPEC §6: a number carried by exactly one entry is that entry's name.
		{"one entry", passwdSample, 1001, "svc"},
		// Proves SPEC §6: a number with no entry has no name.
		{"no entry", passwdSample, 1500, ""},
		// Proves SPEC §6: a number carried by two entries has no name.
		{"two entries", passwdSample + "twin:x:1001:1001::/:/bin/sh\n", 1001, ""},
		// Proves SPEC §6: an entry whose name appears twice has no name.
		{"name twice", passwdSample + "svc:x:1009:1009::/:/bin/sh\n", 1001, ""},
		// Proves SPEC §6: a malformed line carrying the number does not count.
		{"malformed line", passwdSample + "bad:x:+1001\n", 1001, "svc"},
		// Proves SPEC §6: an empty file names nobody.
		{"empty", "", 1001, ""},
	} {
		got, ok := accountNamed([]byte(tc.passwd), tc.uid)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: %q, %v", tc.what, got, ok)
		}
	}
}

// ownerPasswd is the account file of the owner tests: svc (1001) and other
// (1002) as in passwdSample; nobody; accounts whose numbers or names appear
// twice or are outside the pattern; blue itself (900); and 13 more.
func ownerPasswd() string {
	s := passwdSample + "nobody:x:65534:65534::/:/bin/false\n" +
		"one:x:1600:1600::/:/bin/sh\ntwo:x:1600:1600::/:/bin/sh\n" +
		"twin:x:1700:1700::/:/bin/sh\ntwin:x:1701:1701::/:/bin/sh\n" +
		"Bad:x:1800:1800::/:/bin/sh\n" +
		"blue:x:900:900::/:/bin/sh\n"
	for i := 1; i <= 13; i++ {
		s += "u" + itoa(i) + ":x:" + itoa(2000+i) + ":1::/:/bin/sh\n"
	}
	return s
}

func itoa(i int) string { return strconv.Itoa(i) }

// ownerWorld is a blue with the owner tests' accounts, serving
// app.example.test.
type ownerWorld struct {
	*fixture
	sink *alarmSink
}

func ownerConfig(w *ownerWorld) func(*Config) {
	return func(c *Config) {
		c.UID = func() uint32 { return selfUID }
		c.AccountFile = func() ([]byte, error) { return []byte(ownerPasswd()), nil }
		withAlarm(w.sink)(c)
		c.ReportSoon = 10 * time.Millisecond
		c.LinksEvery = 10 * time.Millisecond
	}
}

func startOwners(t *testing.T, more func(*fixtureOpts)) *ownerWorld {
	t.Helper()
	w := &ownerWorld{sink: newSink(false)}
	o := fixtureOpts{config: ownerConfig(w)}
	if more != nil {
		more(&o)
	}
	w.fixture = startFixture(t, o)
	w.sendGrant(static(linkHost, grant.ModeLink, 8080))
	w.waitServing(linkHost)
	return w
}
