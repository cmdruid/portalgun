package blue

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// trailerService records the trailers of every request it receives, read
// once the body is.
type trailerService struct {
	mu  sync.Mutex
	got []http.Header
}

func (s *trailerService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	s.mu.Lock()
	s.got = append(s.got, r.Trailer.Clone())
	s.mu.Unlock()
}

// Proves SPEC §6 ("Proposed for phase N"): X-Portalgun-* and the other
// names blue removes from a request's headers reach the service in no
// trailer either, announced or not, over HTTP/1.1 and HTTP/2: neither a
// value nor the name.
func TestRequestTrailersCarryNothingOfBlues(t *testing.T) {
	svc := &trailerService{}
	f, _ := startData(t, nil, svc)
	forged := []string{"X-Portalgun-Key", "X-Portalgun-Payload", "X-Portalgun-Link", "X-Portalgun-Session", "X-Forwarded-For"}
	for _, h2 := range []bool{false, true} {
		req, _ := http.NewRequest("POST", "https://app.example.test/x", io.NopCloser(strings.NewReader("body")))
		req.ContentLength = -1
		req.Trailer = http.Header{"X-Other": {"kept"}}
		for _, k := range forged {
			req.Trailer.Set(k, "forged")
		}
		if resp, _ := do(t, f.client("app.example.test", h2), req); resp.StatusCode != http.StatusOK {
			t.Fatalf("h2 %v: %d", h2, resp.StatusCode)
		}
	}
	// Unannounced, in a chunked HTTP/1.1 body.
	rc := f.rawTo(t, "app.example.test")
	rc.write("POST /x HTTP/1.1\r\nHost: app.example.test\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\nX-Portalgun-Key: forged\r\nX-Other: kept\r\n\r\n")
	if resp, _ := rc.response("POST"); resp.StatusCode != http.StatusOK {
		t.Fatalf("unannounced: %d", resp.StatusCode)
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.got) != 3 {
		t.Fatalf("the service received %d requests; want 3", len(svc.got))
	}
	for i, tr := range svc.got {
		for k, v := range tr {
			if removedRequestHeader(k) || strings.Contains(strings.Join(v, ","), "forged") {
				t.Errorf("request %d: the service received the trailer %s", i, k)
			}
		}
	}
	// The trailers' names announced are forwarded as such: the rule above
	// looked at something.
	if _, ok := svc.got[0]["X-Other"]; !ok {
		t.Error("an announced trailer of another name did not reach the service")
	}
}
