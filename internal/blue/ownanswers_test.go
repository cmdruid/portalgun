package blue

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
	"golang.org/x/net/http2"
)

// Proves SPEC §6 ("Proposed for phase K"): on an open name, blue's own answers (421 for another name, 405 for CONNECT), stalled, hold no place in the machine's limit; a request to the service is still served.
func TestOwnAnswersHoldNoPortalPlaceOpen(t *testing.T) {
	f, _ := startData(t, func(c *Config) { c.MaxRequests = 4 }, okHandler())
	c := f.rawH2With(t, zeroWindow)
	for i := range 2 {
		c.request(uint32(1+2*i), [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "www.example.test"}, {":path", "/"}}, nil)
	}
	for i := 2; i < 4; i++ {
		c.request(uint32(1+2*i), [][2]string{{":method", "CONNECT"}, {":authority", "app.example.test"}}, nil)
	}
	c.waitHeads(1, 3, 5, 7)
	res, body := get(t, f.client("app.example.test", true), "https://app.example.test/", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("a request to the service while blue's own answers stall: %d %q", res.StatusCode, body)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): requests being forwarded still hold the machine's places, a stalled one included; the next forwarded request gets blue's fixed 503 with blue's own headers on a restricted portal, and requests without a credential are still answered.
func TestForwardedRequestsHoldPortalPlaces(t *testing.T) {
	w := startKeysWith(t, func(c *Config) { c.MaxRequests = 4 })
	k := w.newKey(t, keyPort, 0)
	c := w.h2To(t, keyPort, zeroWindow)
	for i := range 4 {
		c.request(uint32(1+2*i), [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", keyPort}, {":path", portRoute}, {"authorization", "Bearer " + k.Key}}, nil)
	}
	// The service has answered each, and no body can be sent.
	c.waitHeads(1, 3, 5, 7)
	cl := w.client(keyPort, true)
	res, body := getRaw(t, cl, keyPort, portRoute, bearerHeader(k.Key))
	if res.StatusCode != http.StatusServiceUnavailable || body != bodyClosing || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("the fifth forwarded request: %d %q %v", res.StatusCode, body, res.Header)
	}
	if res, body := getRaw(t, cl, keyPort, portRoute, nil); res.StatusCode != http.StatusUnauthorized || body != wantNoSession {
		t.Fatalf("a request without a key: %d %q", res.StatusCode, body)
	}
	// The browser goes; the places come back.
	c.tc.Close()
	testutil.Eventually(t, within, "a place given back", func() bool {
		req, _ := http.NewRequest("GET", "https://"+keyPort+"/", nil)
		req.URL.Opaque = portRoute
		req.Header = bearerHeader(k.Key)
		res, err := cl.Do(req)
		if err != nil {
			return false
		}
		res.Body.Close()
		return res.StatusCode == http.StatusOK
	})
}

// Proves SPEC §6 ("Proposed for phase K"): an answer blue writes itself to a browser that takes nothing is abandoned after ownStall (2 s), not WriteStall (30 s): the stream is reset.
func TestOwnAnswerShortStall(t *testing.T) {
	w := startKeys(t)
	c := w.h2To(t, keyPort, zeroWindow)
	c.request(1, [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", keyPort}, {":path", "/v1/{x}"}}, nil)
	_ = c.tc.SetDeadline(time.Now().Add(ownStall + within))
	for {
		fr, err := c.fr.ReadFrame()
		if err != nil {
			t.Fatalf("the stream was not reset: %v", err)
		}
		switch fr := fr.(type) {
		case *http2.HeadersFrame:
			_, _ = c.dec.DecodeFull(fr.HeaderBlockFragment())
		case *http2.DataFrame:
			if len(fr.Data()) > 0 {
				t.Fatal("a body was written with no window")
			}
		case *http2.RSTStreamFrame:
			if fr.StreamID == 1 {
				return
			}
		}
	}
}

// stallTimers is an afterFunc that keeps the length of each timer asked
// for, and fires none.
type stallTimers struct {
	mu sync.Mutex
	ds []time.Duration
}

func (s *stallTimers) after(d time.Duration, _ func()) func() bool {
	s.mu.Lock()
	s.ds = append(s.ds, d)
	s.mu.Unlock()
	return func() bool { return true }
}

func (s *stallTimers) last() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ds[len(s.ds)-1]
}

// Proves SPEC §6 ("Proposed for phase K"): blue's own answers are timed by ownStall, a forwarded answer by WriteStall, by the stall writer's clock; a WriteStall shorter than ownStall is kept for both.
func TestOwnStallTimesOwnAnswers(t *testing.T) {
	if got := ownStallOf(30 * time.Second); got != ownStall || ownStall != 2*time.Second {
		t.Fatalf("ownStallOf(30s) = %v", got)
	}
	if got := ownStallOf(time.Second); got != time.Second {
		t.Fatalf("ownStallOf(1s) = %v", got)
	}
	st := &stallTimers{}
	clk := testutil.NewClock(time.Now())
	sw := newStallWriter(newDeadlineWriter(false), ownStallOf(30*time.Second), clk.Now, st.after)
	if _, err := sw.Write([]byte("x")); err != nil || st.last() != ownStall {
		t.Fatalf("blue's own answer: %v, timed %v", err, st.last())
	}
	sw.setStall(30 * time.Second)
	if _, err := sw.Write([]byte("x")); err != nil || st.last() != 30*time.Second {
		t.Fatalf("a forwarded answer: %v, timed %v", err, st.last())
	}
}

// okHandler answers every request with a short body.
func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 16)))
	})
}
