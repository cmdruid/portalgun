package blue

import (
	"strconv"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
)

func itoa(i int) string { return strconv.Itoa(i) }

// ownerWorld is a blue with the owner tests' accounts, serving
// app.example.test.
type ownerWorld struct {
	*fixture
	sink *alarmSink
}

func ownerConfig(w *ownerWorld) func(*Config) {
	return func(c *Config) {
		c.OwnUID = selfUID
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
	w.sendGrant(static(linkHost, grant.AccessRestricted, 8080))
	w.waitServing(linkHost)
	return w
}
