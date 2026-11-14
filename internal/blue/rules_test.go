package blue

import (
	"net/http"
	"testing"
	"time"
)

func TestRemovedRequestHeader(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		// Proves SPEC §11: blue removes Forwarded.
		{"Forwarded", true},
		// Proves SPEC §11: the name is compared in lower case.
		{"FORWARDED", true},
		// Proves SPEC §11: blue removes X-Real-IP.
		{"X-Real-Ip", true},
		// Proves SPEC §11: an underscore is read as a hyphen in X-Real-IP.
		{"x_real_ip", true},
		// Proves SPEC §11: blue removes every name beginning x-forwarded-.
		{"X-Forwarded-For", true},
		// Proves SPEC §11: blue removes X-Forwarded-Host.
		{"X-Forwarded-Host", true},
		// Proves SPEC §11: blue removes X-Forwarded-Proto.
		{"X-Forwarded-Proto", true},
		// Proves SPEC §11: a name beginning x-forwarded- with anything after it is removed.
		{"X-Forwarded-Anything-At-All", true},
		// Proves SPEC §11: an underscore is read as a hyphen in x-forwarded-.
		{"X_Forwarded_For", true},
		// Proves SPEC §11: mixed hyphens and underscores are read alike.
		{"x-forwarded_for", true},
		// Proves SPEC §6: blue removes every name beginning x-portalgun-.
		{"X-Portalgun-Payload", true},
		// Proves SPEC §6: capitals do not hide a name beginning x-portalgun-.
		{"X-PORTALGUN-LINK", true},
		// Proves SPEC §6: an underscore is read as a hyphen in x-portalgun-.
		{"X-Portalgun_Payload", true},
		// Proves SPEC §6: underscores throughout are read as hyphens.
		{"x_portalgun_session", true},
		// Proves SPEC §11: x-forwardedfor does not begin x-forwarded- and is passed.
		{"X-Forwardedfor", false},
		// Proves SPEC §11: x-forwarded alone does not begin x-forwarded- and is passed.
		{"X-Forwarded", false},
		// Proves SPEC §6: xportalgun- does not begin x-portalgun- and is passed.
		{"Xportalgun-Payload", false},
		// Proves SPEC §6: x-portalgun without the hyphen after it is passed.
		{"X-Portalgun", false},
		// Proves SPEC §6: x-portalgunpayload does not begin x-portalgun- and is passed.
		{"X-Portalgunpayload", false},
		// Proves SPEC §11: forwarded-for is not forwarded and is passed.
		{"Forwarded-For", false},
		// Proves SPEC §11: x-real-ip-not is not x-real-ip and is passed.
		{"X-Real-Ip-Not", false},
		// Proves SPEC §11: an ordinary header is passed.
		{"Authorization", false},
	}
	for _, c := range cases {
		if got := removedRequestHeader(c.name); got != c.want {
			t.Errorf("removedRequestHeader(%q) = %v; want %v", c.name, got, c.want)
		}
	}
}

func TestUpgradeOf(t *testing.T) {
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			out.Add(kv[i], kv[i+1])
		}
		return out
	}
	cases := []struct {
		name         string
		method       string
		major, minor int
		header       http.Header
		want         upgrade
	}{
		// Proves SPEC §11: a request without an Upgrade header asks for no upgrade.
		{"none", "GET", 1, 1, h("Connection", "upgrade"), upgradeNone},
		// Proves SPEC §11: a GET over HTTP/1.1 upgrading to websocket, with Connection naming upgrade, is a WebSocket upgrade.
		{"websocket", "GET", 1, 1, h("Upgrade", "websocket", "Connection", "Upgrade"), upgradeWebSocket},
		// Proves SPEC §11: the word websocket is compared without regard to case.
		{"capitals", "GET", 1, 1, h("Upgrade", "WebSocket", "Connection", "keep-alive, Upgrade"), upgradeWebSocket},
		// Proves SPEC §11: an upgrade to another protocol is refused.
		{"h2c", "GET", 1, 1, h("Upgrade", "h2c", "Connection", "Upgrade, HTTP2-Settings"), upgradeRefused},
		// Proves SPEC §11: an Upgrade header naming websocket among others is refused.
		{"list", "GET", 1, 1, h("Upgrade", "websocket, foo", "Connection", "Upgrade"), upgradeRefused},
		// Proves SPEC §11: two Upgrade headers are refused.
		{"two headers", "GET", 1, 1, h("Upgrade", "websocket", "Upgrade", "websocket", "Connection", "Upgrade"), upgradeRefused},
		// Proves SPEC §11: an upgrade by a method other than GET is refused.
		{"post", "POST", 1, 1, h("Upgrade", "websocket", "Connection", "Upgrade"), upgradeRefused},
		// Proves SPEC §11: an upgrade over HTTP/1.0 is refused.
		{"http/1.0", "GET", 1, 0, h("Upgrade", "websocket", "Connection", "Upgrade"), upgradeRefused},
		// Proves SPEC §11: HTTP/2 offers no upgrade.
		{"http/2", "GET", 2, 0, h("Upgrade", "websocket", "Connection", "Upgrade"), upgradeRefused},
		// Proves SPEC §11: an Upgrade header without Connection naming upgrade is refused.
		{"no connection", "GET", 1, 1, h("Upgrade", "websocket"), upgradeRefused},
		// Proves SPEC §11: Connection must name upgrade as a token, not within another.
		{"connection near miss", "GET", 1, 1, h("Upgrade", "websocket", "Connection", "upgrades"), upgradeRefused},
		// Proves SPEC §11: only ASCII letters are compared without case: a Kelvin sign is not a k.
		{"kelvin", "GET", 1, 1, h("Upgrade", "websocKet", "Connection", "Upgrade"), upgradeRefused},
		// Proves SPEC §11: an empty Upgrade header is refused.
		{"empty", "GET", 1, 1, h("Upgrade", "", "Connection", "Upgrade"), upgradeRefused},
	}
	for _, c := range cases {
		if got := upgradeOf(c.method, c.major, c.minor, c.header); got != c.want {
			t.Errorf("%s: upgradeOf = %v; want %v", c.name, got, c.want)
		}
	}
}

func TestRequestShape(t *testing.T) {
	ws := http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}}
	cases := []struct {
		name   string
		method string
		major  int
		header http.Header
		up     upgrade
		code   int
	}{
		// Proves SPEC §11: CONNECT is refused with 405 over HTTP/1.1.
		{"connect", "CONNECT", 1, nil, upgradeNone, 405},
		// Proves SPEC §11: CONNECT is refused with 405 over HTTP/2.
		{"connect h2", "CONNECT", 2, nil, upgradeNone, 405},
		// Proves SPEC §11: the extended CONNECT of HTTP/2 is refused with 405.
		{"extended connect", "CONNECT", 2, http.Header{":protocol": {"websocket"}}, upgradeNone, 405},
		// Proves SPEC §11: an upgrade that is not a WebSocket's is refused with 400.
		{"other upgrade", "GET", 1, http.Header{"Upgrade": {"h2c"}, "Connection": {"Upgrade"}}, upgradeRefused, 400},
		// Proves SPEC §11: a WebSocket upgrade passes.
		{"websocket", "GET", 1, ws, upgradeWebSocket, 0},
		// Proves SPEC §11: an ordinary request passes.
		{"plain", "POST", 2, http.Header{"Content-Type": {"text/plain"}}, upgradeNone, 0},
	}
	for _, c := range cases {
		up, code := requestShape(c.method, c.major, 1-c.major/2, c.header)
		if up != c.up || code != c.code {
			t.Errorf("%s: requestShape = %v, %d; want %v, %d", c.name, up, code, c.up, c.code)
		}
	}
}

func TestIsWebSocketAnswer(t *testing.T) {
	cases := []struct {
		name   string
		header http.Header
		want   bool
	}{
		// Proves SPEC §10: a service's switch to websocket is a WebSocket's answer.
		{"websocket", http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}}, true},
		// Proves SPEC §10: a service's switch to another protocol is not a WebSocket's answer.
		{"h2c", http.Header{"Upgrade": {"h2c"}, "Connection": {"Upgrade"}}, false},
		// Proves SPEC §10: a 101 without an Upgrade header is not a WebSocket's answer.
		{"no upgrade", http.Header{"Connection": {"Upgrade"}}, false},
		// Proves SPEC §10: a 101 whose Connection does not name upgrade is not a WebSocket's answer.
		{"no connection", http.Header{"Upgrade": {"websocket"}}, false},
	}
	for _, c := range cases {
		if got := isWebSocketAnswer(c.header); got != c.want {
			t.Errorf("%s: isWebSocketAnswer = %v; want %v", c.name, got, c.want)
		}
	}
}

func TestVisitor(t *testing.T) {
	cases := []struct {
		remote, want string
		ok           bool
	}{
		// Proves SPEC §11: X-Forwarded-For holds the visitor's IPv4 address without its port.
		{"192.0.2.7:50123", "192.0.2.7", true},
		// Proves SPEC §11: X-Forwarded-For holds the visitor's IPv6 address in its canonical form.
		{"[2001:0db8:0:0::5]:443", "2001:db8::5", true},
		// Proves SPEC §11: an IPv4 address mapped into IPv6 is given as IPv4.
		{"[::ffff:192.0.2.9]:1", "192.0.2.9", true},
		// Proves SPEC §11: no address, no X-Forwarded-For.
		{"tunnel", "", false},
	}
	for _, c := range cases {
		got, ok := visitor(c.remote)
		if got != c.want || ok != c.ok {
			t.Errorf("visitor(%q) = %q, %v; want %q, %v", c.remote, got, ok, c.want, c.ok)
		}
	}
}

func TestBodyStep(t *testing.T) {
	const w = 30 * time.Second
	const need = 30000
	type state struct {
		waited time.Duration
		got    int64
	}
	cases := []struct {
		name   string
		before state
		d      time.Duration
		n      int64
		after  state
		broken bool
	}{
		// Proves SPEC §11: a read that returns at once costs the client nothing.
		{"at once", state{0, 0}, 0, 4096, state{0, 4096}, false},
		// Proves SPEC §11: waiting within the window is added up.
		{"within", state{10 * time.Second, 100}, 5 * time.Second, 100, state{15 * time.Second, 200}, false},
		// Proves SPEC §11: thirty seconds of waiting that brought fewer than 30 kB end the request.
		{"too slow", state{29 * time.Second, 29999}, time.Second, 1, state{w, 29999}, true},
		// Proves SPEC §11: thirty seconds of waiting that brought 30 kB do not; the next window begins.
		{"enough", state{29 * time.Second, 30000}, 2 * time.Second, 10, state{time.Second, 10}, false},
		// Proves SPEC §11: a whole window that brought nothing ends the request, however much the one before brought.
		{"stalled after enough", state{29 * time.Second, 90000}, 31 * time.Second, 0, state{w, 0}, true},
		// Proves SPEC §11: time measured backwards counts as none.
		{"negative", state{time.Second, 5}, -time.Second, 5, state{time.Second, 10}, false},
	}
	for _, c := range cases {
		wt, got, broken := bodyStep(c.before.waited, c.before.got, c.d, c.n, w, need)
		if (state{wt, got}) != c.after || broken != c.broken {
			t.Errorf("%s: bodyStep = %v, %d, %v; want %v, %d, %v", c.name, wt, got, broken, c.after.waited, c.after.got, c.broken)
		}
	}
}

func TestBodyAllowance(t *testing.T) {
	const w = 30 * time.Second
	cases := []struct {
		name   string
		waited time.Duration
		got    int64
		want   time.Duration
	}{
		// Proves SPEC §11: a read may wait for the rest of a window that has not yet brought enough.
		{"short", 10 * time.Second, 100, 20 * time.Second},
		// Proves SPEC §11: once a window has brought enough, a read may also wait for the whole next one.
		{"enough", 10 * time.Second, 30000, 50 * time.Second},
	}
	for _, c := range cases {
		if got := bodyAllowance(c.waited, c.got, w, 30000); got != c.want {
			t.Errorf("%s: bodyAllowance = %v; want %v", c.name, got, c.want)
		}
	}
}

// Proves SPEC §11: each limit is configurable by name, and one left at zero
// takes the value of the table.
func TestLimitsDefaults(t *testing.T) {
	got := Config{}.limits()
	want := limits{
		handshake: 15 * time.Second, header: 15 * time.Second, idle: 2 * time.Minute,
		maxHeaderBytes: 64 << 10, serviceWait: 120 * time.Second, bodyRate: 1000, bodyWindow: 30 * time.Second,
		challengeHandshake: 5 * time.Second, maxStreams: 100, writeStall: 30 * time.Second, pingTimeout: 15 * time.Second,
		maxRequests: 1000, confirmAfter: time.Second, maxKeyRequests: 250,
	}
	if got != want {
		t.Fatalf("defaults %+v; want %+v", got, want)
	}
	set := Config{
		HandshakeLimit: 1, HeaderLimit: 2, IdleLimit: 3, MaxHeaderBytes: 4, ServiceWait: 5, BodyRate: 6, BodyWindow: 7,
		ChallengeHandshakeLimit: 8, MaxStreams: 9, WriteStall: 10, PingTimeout: 11, MaxRequests: 12, ConfirmAfter: 13, MaxKeyRequests: 14,
	}.limits()
	if set != (limits{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}) {
		t.Fatalf("set %+v", set)
	}
	if got := (Config{}).sendTimeout(); got != 10*time.Second {
		t.Fatalf("send timeout %v", got)
	}
	if got := (Config{SendTimeout: 13}).sendTimeout(); got != 13 {
		t.Fatalf("send timeout %v", got)
	}
}
