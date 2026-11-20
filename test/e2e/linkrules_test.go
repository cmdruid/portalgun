package e2e

import (
	"bufio"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const (
	rulesLink = "rules.example.test"
	rulesOpen = "rulesopen.example.test"
)

// rulesService records the Cookie lines of every request it receives, and
// answers /cookies with Set-Cookie lines of blue's name beside its own,
// /answer with X-Portalgun-Answer, /policy with a content policy of its
// own, and anything else plainly.
type rulesService struct {
	mu      sync.Mutex
	cookies [][]string
	paths   []string
}

// rulesCookies are the Set-Cookie lines of /cookies, in order; those marked
// true would set a cookie of blue's.
func rulesCookies() []struct {
	line  string
	blues bool
} {
	return []struct {
		line  string
		blues bool
	}{
		{"own=1; Path=/", false},
		{"__Host-portalgun.session=evil; Path=/; Secure; HttpOnly", true},
		{"__HOST-portalgun.Session=evil", true},
		{"=__Host-portalgun.session=evil", true},
		{"own2=2", false},
	}
}

func (s *rulesService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.cookies = append(s.cookies, slices.Clone(r.Header["Cookie"]))
	s.paths = append(s.paths, r.URL.Path)
	s.mu.Unlock()
	switch r.URL.Path {
	case "/cookies":
		for _, c := range rulesCookies() {
			w.Header().Add("Set-Cookie", c.line)
		}
	case "/answer":
		w.Header().Set("X-Portalgun-Answer", "session-required")
	case "/policy":
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
	}
	_, _ = io.WriteString(w, "service")
}

func (s *rulesService) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.paths)
}

func (s *rulesService) lastCookies() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cookies[len(s.cookies)-1]
}

// rawExchange sends one HTTP/1.1 request, written out with exactly the
// header lines given, on a new connection to host, and reads the answer.
func rawExchange(t *testing.T, w *world, host, method, path string, lines ...string) (*http.Response, string) {
	t.Helper()
	c, err := w.dialTLS(host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	req := method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n"
	for _, l := range lines {
		req += l + "\r\n"
	}
	if method == "POST" {
		req += "Content-Length: 0\r\n"
	}
	if _, err := io.WriteString(c, req+"\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

// newListedLink makes a link as the admin does, with the default options,
// first listed by the grant of serial since and made at made: its listing
// and its token.
func newListedLink(t *testing.T, since, made int64) (grant.Link, string) {
	t.Helper()
	tok, err := link.NewToken(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := link.NewID(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	o := link.DefaultOptions()
	return grant.Link{
		ID: string(id), Hash: tok.Hash().Text(), Since: since, Expires: made + int64(o.TTL/time.Second),
		Uses: o.Uses, Session: int64(o.Session / time.Second), Idle: int64(o.Idle / time.Second),
	}, tok.Reveal()
}

// Proves SPEC §6 ("What the service receives", "What protects a link and
// its session"; "Before phase B is built", item 7), end to end through red
// and blue: on a link name the service never receives blue's cookie and
// receives its own cookies unchanged and in order; it cannot set a cookie
// of blue's, while its own beside them arrive; its X-Portalgun-Answer is
// removed; each of its answers carries blue's frame-ancestors line beside
// its own policy; and a request another site caused never reaches it, so
// sets no cookie. On an open name none of this is done.
func TestLinkRulesEndToEnd(t *testing.T) {
	svc := &rulesService{}
	service := httptest.NewServer(svc)
	t.Cleanup(service.Close)
	w := startWorld(t, appName, withBlueConfig(func(c *blue.Config) { c.ConfirmAfter = quickConfirm }))
	port := service.Listener.Addr().(*net.TCPAddr).Port
	now := w.adminNow()
	// The link, made as the admin makes one and listed in the grant (SPEC
	// §6, "Proposed for phase N").
	l, token := newListedLink(t, now+1, now)
	g := &grant.Grant{Format: grant.Format, Portal: "private",
		PortalKey: w.keys.Portal.String(), Tunnel: tunnelName, Serial: now + 1, Signed: now, Expires: now + 30*24*3600,
		CredentialsUntil: grant.CredentialsUntil(now, now+30*24*3600), Authorities: testAuthorities(),
		Entries: []grant.Entry{
			{Kind: grant.KindStatic, Name: rulesLink, Access: grant.AccessRestricted, Port: port, Links: []grant.Link{l}},
			{Kind: grant.KindStatic, Name: rulesOpen, Access: grant.AccessOpen, Port: port},
		}}
	payload, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	env, err := signed.Seal(signed.Grant, payload, w.admin)
	if err != nil {
		t.Fatal(err)
	}
	w.push(env)
	testutil.Eventually(t, 90*time.Second, "both names to be served", func() bool {
		s := w.blue.Serving()
		return slices.Contains(s, mustName(t, rulesLink)) && slices.Contains(s, mustName(t, rulesOpen))
	})
	// The page, read; then the confirmation as a browser posts it.
	c, err := w.dialTLS(rulesLink)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = io.WriteString(c, "GET /.portalgun/link?t="+token+" HTTP/1.1\r\nHost: "+rulesLink+"\r\n\r\n")
	presp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	c.Close()
	if err != nil || presp.StatusCode != http.StatusOK {
		t.Fatalf("opening: %v", err)
	}
	c, err = w.dialTLS(rulesLink)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	body := "t=" + token
	_, _ = io.WriteString(c, "POST /.portalgun/link HTTP/1.1\r\nHost: "+rulesLink+"\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: navigate\r\n"+
		"Sec-Fetch-Dest: document\r\nOrigin: null\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
	cresp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "POST"})
	c.Close()
	if err != nil || cresp.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirming: %v", err)
	}
	var cookie string
	for _, ck := range cresp.Cookies() {
		if ck.Name == link.CookieName {
			cookie = ck.Value
		}
	}
	if len(cookie) != link.SecretLen {
		t.Fatal("no session cookie")
	}
	session := "Cookie: " + link.CookieName + "=" + cookie

	// Proves SPEC §6: the service never receives blue's cookie, and receives its own unchanged and in order.
	resp, _ := rawExchange(t, w, rulesLink, "GET", "/plain", "Cookie: a=1; "+link.CookieName+"="+cookie+"; b=2", "Cookie: c=3")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("with the session: %d", resp.StatusCode)
	}
	if got := svc.lastCookies(); !slices.Equal(got, []string{"a=1; b=2", "c=3"}) {
		t.Fatalf("the service received the cookies %q", got)
	}
	if strings.Contains(strings.Join(svc.lastCookies(), ";"), cookie) {
		t.Fatal("the service received the session cookie's value")
	}

	// Proves SPEC §6: a service's Set-Cookie of blue's name, in another case or with an empty name, is removed; its own cookies beside them arrive in order.
	var own []string
	for _, c := range rulesCookies() {
		if !c.blues {
			own = append(own, c.line)
		}
	}
	resp, _ = rawExchange(t, w, rulesLink, "GET", "/cookies", session)
	if got := resp.Header.Values("Set-Cookie"); !slices.Equal(got, own) {
		t.Fatalf("Set-Cookie on the link name %q; want %q", got, own)
	}
	// Proves SPEC §6 ("Proposed for phase O"): on an open name too a service's Set-Cookie of blue's name, in any form, is removed; its own cookies arrive in order.
	resp, _ = rawExchange(t, w, rulesOpen, "GET", "/cookies")
	if got := resp.Header.Values("Set-Cookie"); !slices.Equal(got, own) {
		t.Fatalf("Set-Cookie on the open name %q; want %q", got, own)
	}

	// Proves SPEC §6 ("Proposed for phase O"): a service's X-Portalgun-Answer is removed on a link name and on an open name.
	resp, _ = rawExchange(t, w, rulesLink, "GET", "/answer", session)
	if got := resp.Header.Values("X-Portalgun-Answer"); resp.StatusCode != http.StatusOK || len(got) != 0 {
		t.Fatalf("X-Portalgun-Answer on the link name: %d %q", resp.StatusCode, got)
	}
	resp, _ = rawExchange(t, w, rulesOpen, "GET", "/answer")
	if got := resp.Header.Values("X-Portalgun-Answer"); resp.StatusCode != http.StatusOK || len(got) != 0 {
		t.Fatalf("X-Portalgun-Answer on the open name: %d %q", resp.StatusCode, got)
	}

	// Proves SPEC §6 ("Before phase B is built", item 7): every service answer on a link name carries a frame-ancestors line of blue's beside the service's own policy; none is added on an open name.
	for _, c := range []struct {
		host, path string
		want       []string
	}{
		{rulesLink, "/policy", []string{"default-src 'self'", "frame-ancestors 'self'"}},
		{rulesLink, "/plain", []string{"frame-ancestors 'self'"}},
		{rulesOpen, "/policy", []string{"default-src 'self'"}},
		{rulesOpen, "/plain", nil},
	} {
		lines := []string{session}
		if c.host == rulesOpen {
			lines = nil
		}
		resp, _ = rawExchange(t, w, c.host, "GET", c.path, lines...)
		if got := resp.Header.Values("Content-Security-Policy"); !slices.Equal(got, c.want) {
			t.Fatalf("%s%s: content policy %q; want %q", c.host, c.path, got, c.want)
		}
	}

	// Proves SPEC §6: a request a sibling's page caused never reaches the service, and so sets no cookie.
	before := svc.count()
	resp, page := rawExchange(t, w, rulesLink, "GET", "/cookies", session,
		"Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty", "Origin: https://"+appName)
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Portalgun-Answer") != "refused" ||
		!strings.Contains(page, "This request came from another site") || len(resp.Header.Values("Set-Cookie")) != 0 {
		t.Fatalf("a request from a sibling: %d %q", resp.StatusCode, resp.Header)
	}
	if svc.count() != before {
		t.Fatal("the service received a refused request")
	}
}
